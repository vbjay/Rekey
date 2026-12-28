using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CredRemediation.Core.Bundles;

/// <summary>
/// The encrypted part of a bundle: pieces of up to 64 KB, each its own AES-256-GCM message, so nothing is used before it is checked and only one piece is in memory.
/// The nonce is the piece's number and whether it is the last one, so pieces can't be left out, repeated, swapped or cut off. That is safe because every bundle has a new key.
/// Each is bound to the header. A piece is stored as its length (4 bytes, the highest bit marks the last one), the encrypted bytes and the 16-byte tag.
/// </summary>
internal static class BundlePieces
{
    public const int Size = 64 * 1024, TagSize = 16;
    private const uint LastBit = 0x8000_0000;

    public static byte[] NewBuffer() => new byte[4 + Size + TagSize];

    public static byte[] Nonce(ulong number, bool last)
    {
        var nonce = new byte[12];
        nonce[0] = last ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), number);
        return nonce;
    }

    public static void SetLength(byte[] piece, int length, bool last) => BinaryPrimitives.WriteUInt32BigEndian(piece, (uint)length | (last ? LastBit : 0));

    /// <summary>Reads one piece as it is stored. Returns the length of its contents.</summary>
    public static (int Length, bool Last) Read(Stream file, byte[] piece)
    {
        try
        {
            file.ReadExactly(piece, 0, 4);
            var n = BinaryPrimitives.ReadUInt32BigEndian(piece);
            var (length, last) = (n & ~LastBit, (n & LastBit) != 0);
            if (length > Size) throw new InvalidDataException("The bundle is damaged: a piece of it has an impossible length.");
            file.ReadExactly(piece, 4, (int)length + TagSize);
            return ((int)length, last);
        }
        catch (EndOfStreamException ex) { throw new InvalidDataException("The bundle is incomplete: its end is missing.", ex); }
    }
}

/// <summary>Encrypts what is written to it. Without <see cref="Finish"/> the result can't be read.</summary>
internal sealed class EncryptingStream(Stream to, byte[] key, byte[] header, IncrementalHash written) : WriteOnlyStream
{
    private readonly AesGcm _aes = new(key, BundlePieces.TagSize);
    private readonly byte[] _plain = new byte[BundlePieces.Size], _piece = BundlePieces.NewBuffer();
    private int _filled;
    private ulong _number;

    public override void Write(ReadOnlySpan<byte> data)
    {
        while (data.Length > 0)
        {
            if (_filled == _plain.Length) Send(last: false); // only when there is more, because the last one is marked
            var n = Math.Min(data.Length, _plain.Length - _filled);
            data[..n].CopyTo(_plain.AsSpan(_filled));
            _filled += n;
            data = data[n..];
        }
    }

    public void Finish() => Send(last: true);

    private void Send(bool last)
    {
        BundlePieces.SetLength(_piece, _filled, last);
        _aes.Encrypt(BundlePieces.Nonce(_number++, last), _plain.AsSpan(0, _filled), _piece.AsSpan(4, _filled), _piece.AsSpan(4 + _filled, BundlePieces.TagSize), header);
        var all = _piece.AsSpan(0, 4 + _filled + BundlePieces.TagSize);
        to.Write(all);
        written.AppendData(all);
        _filled = 0;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _aes.Dispose(); CryptographicOperations.ZeroMemory(_plain); }
        base.Dispose(disposing);
    }
}

/// <summary>Gives the decrypted contents. A changed piece ends it with an error before any of that piece is seen.</summary>
internal sealed class DecryptingStream(Stream from, byte[] key, byte[] header, IncrementalHash read) : ReadOnlyStream
{
    private readonly AesGcm _aes = new(key, BundlePieces.TagSize);
    private readonly byte[] _plain = new byte[BundlePieces.Size], _piece = BundlePieces.NewBuffer();
    private int _length, _at;
    private ulong _number;
    private bool _last;

    public override int Read(Span<byte> buffer)
    {
        while (_at == _length)
        {
            if (_last || buffer.Length == 0) return 0;
            (var length, _last) = BundlePieces.Read(from, _piece);
            read.AppendData(_piece, 0, 4 + length + BundlePieces.TagSize);
            _aes.Decrypt(BundlePieces.Nonce(_number++, _last), _piece.AsSpan(4, length), _piece.AsSpan(4 + length, BundlePieces.TagSize), _plain.AsSpan(0, length), header);
            (_length, _at) = (length, 0);
        }
        var n = Math.Min(buffer.Length, _length - _at);
        _plain.AsSpan(_at, n).CopyTo(buffer);
        _at += n;
        return n;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { _aes.Dispose(); CryptographicOperations.ZeroMemory(_plain); }
        base.Dispose(disposing);
    }
}

internal abstract class OneWayStream : Stream
{
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}

internal abstract class WriteOnlyStream : OneWayStream
{
    public override bool CanRead => false;
    public override bool CanWrite => true;
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public abstract override void Write(ReadOnlySpan<byte> buffer);
    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
}

internal abstract class ReadOnlyStream : OneWayStream
{
    public override bool CanRead => true;
    public override bool CanWrite => false;
    public abstract override int Read(Span<byte> buffer);
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
