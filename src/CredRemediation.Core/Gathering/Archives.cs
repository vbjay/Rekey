using System.Buffers.Binary;
using System.Text;

namespace CredRemediation.Core.Gathering;

public enum ArchiveKind { Zip, Gzip, Tar }

/// <summary>An archive reached one of its limits. Nothing more of it is read.</summary>
internal sealed class ArchiveLimitException(string message) : Exception(message);

/// <summary>
/// What may still be read of one archive, together with all the archives inside it. An archive says itself how large its files are, and one made to exhaust a
/// computer lies about that, so only what really comes out counts.
/// </summary>
internal sealed class ArchiveBudget(ScanOptions options)
{
    /// <summary>A zip file inside another archive has to be in memory, because its list of files is at the end. This is for all that are open at once.</summary>
    public const int MemoryBytes = 64 * 1024 * 1024;

    private long _bytes = options.ArchiveBytes;
    private int _entries = options.ArchiveEntries;
    private readonly Dictionary<string, (int Count, string First)> _problems = [];

    public int Memory { get; set; } = MemoryBytes;
    public int MostEntries => options.ArchiveEntries;
    public int Depth => options.ArchiveDepth;

    /// <summary>How much to ask for at once, so hardly anything beyond the limit is unpacked.</summary>
    public int AtMost(int wanted) => (int)Math.Min(wanted, Math.Max(_bytes, 0) + 1);

    public void TakeBytes(int n)
    {
        if ((_bytes -= n) < 0) throw new ArchiveLimitException($"Only searched in part: it unpacks to more than {options.ArchiveBytes / (1024 * 1024)} MB.");
    }

    public void TakeEntry() { if (--_entries < 0) throw TooMany(); }

    public ArchiveLimitException TooMany() => new($"Only searched in part: it holds more than {options.ArchiveEntries} files.");

    /// <summary>Notes a file that couldn't be searched. They are reported together, because one archive can hold very many.</summary>
    public void Problem(string why, string path) => _problems[why] = _problems.TryGetValue(why, out var p) ? (p.Count + 1, p.First) : (1, path);

    public IEnumerable<string> Problems => _problems.Select(p => $"{p.Value.Count} file(s) in it weren't searched: {p.Key}. The first: {p.Value.First}");
}

/// <summary>A stream to read once from start to end.</summary>
internal abstract class ForwardStream : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public abstract override int Read(Span<byte> buffer);
    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) => ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
    // Unpacking is work for the processor, so there is nothing to wait for.
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) { ct.ThrowIfCancellationRequested(); return ValueTask.FromResult(Read(buffer.Span)); }
}

/// <summary>What comes out of an archive, counted against its budget.</summary>
internal sealed class CountedStream(Stream unpacked, ArchiveBudget budget) : ForwardStream
{
    public override int Read(Span<byte> buffer)
    {
        var n = unpacked.Read(buffer[..budget.AtMost(buffer.Length)]);
        budget.TakeBytes(n);
        return n;
    }
}

/// <summary>Bytes that were read already, and then the rest.</summary>
internal sealed class RejoinedStream(ReadOnlyMemory<byte> start, Stream rest) : ForwardStream
{
    private int _at;

    public override int Read(Span<byte> buffer)
    {
        if (_at == start.Length) return rest.Read(buffer);
        var n = Math.Min(buffer.Length, start.Length - _at);
        start.Span.Slice(_at, n).CopyTo(buffer);
        _at += n;
        return n;
    }
}

/// <summary>
/// The file under a zip archive. .NET reads the archive's whole list of files into memory, whatever its length, so until <see cref="ListRead"/> only so much may be read.
/// </summary>
internal sealed class ZipListGuard(Stream zip, ArchiveBudget budget) : Stream
{
    private const int BytesPerFile = 200; // 46 and its name
    private long _left = Math.Max(1024 * 1024, (long)budget.MostEntries * BytesPerFile);
    private bool _listRead;

    public void ListRead() => _listRead = true;

    public override bool CanRead => true;
    public override bool CanSeek => true;
    public override bool CanWrite => false;
    public override long Length => zip.Length;
    public override long Position { get => zip.Position; set => zip.Position = value; }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => zip.Seek(offset, origin);
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        var n = zip.Read(buffer);
        if (!_listRead && (_left -= n) < 0) throw budget.TooMany();
        return n;
    }
}

/// <summary>
/// Reads the files of a tar archive one after another. .NET's own reader sets aside as much memory as a header asks for; here a name has a longest length.
/// Links, devices and folders have no content and are passed over.
/// </summary>
internal sealed class TarFiles(Stream tar)
{
    private const int Block = 512, LongestName = 64 * 1024, LongestAttributes = 1024 * 1024;

    private readonly byte[] _header = new byte[Block];
    private long _left; // of the current file, with what fills its last block
    private long _content;

    /// <summary>The next file, or null at the end.</summary>
    public (string Name, long Size, DateTimeOffset LastWrite)? Next(ArchiveBudget budget)
    {
        string? name = null;
        long? size = null;
        while (true)
        {
            Skip();
            var n = tar.ReadAtLeast(_header, Block, throwOnEndOfStream: false);
            if (n == 0 || n == Block && !_header.AsSpan().ContainsAnyExcept((byte)0)) return null;
            if (n < Block || !ChecksumFits()) throw new InvalidDataException("Not a tar header.");
            budget.TakeEntry();

            var type = (char)_header[156];
            var length = type is '0' or '\0' or '7' && size is { } s ? s : Number(124, 12);
            if (length is < 0 or > long.MaxValue - Block) throw new InvalidDataException("Not a size.");
            // Links have no content, even when they name the size of what they lead to.
            Begin(type is >= '1' and <= '6' ? 0 : length);
            switch (type)
            {
                case 'L':
                    name = Text(Whole(LongestName));
                    break;
                case 'x':
                    foreach (var (key, value) in Attributes(Whole(LongestAttributes)))
                        if (key == "path") name = value;
                        else if (key == "size" && long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var x)) size = x;
                    break;
                case '0' or '\0' or '7':
                    var prefix = Text(_header.AsSpan(345, 155));
                    name ??= (_header.AsSpan(257, 6).SequenceEqual("ustar\0"u8) && prefix.Length > 0 ? prefix + "/" : "") + Text(_header.AsSpan(0, 100));
                    if (name.EndsWith('/')) goto default; // how old programs write a folder
                    return (name, length, DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(Number(136, 12), 0, 253402300799)));
                case 'K' or 'g':
                    break; // about the next file, or all of them, but nothing that is needed here
                case 'S': // with holes; more headers can follow
                    for (var more = _header[482]; more != 0; more = _header[504])
                    {
                        budget.TakeEntry();
                        tar.ReadExactly(_header);
                    }
                    goto default;
                default:
                    (name, size) = (null, null);
                    break;
            }
        }
    }

    /// <summary>The content of the current file.</summary>
    public Stream Content => new Current(this);

    private sealed class Current(TarFiles files) : ForwardStream
    {
        public override int Read(Span<byte> buffer)
        {
            var wanted = (int)Math.Min(buffer.Length, files._content);
            if (wanted == 0) return 0;
            var n = files.tar.Read(buffer[..wanted]);
            if (n == 0) throw new EndOfStreamException();
            files._content -= n;
            files._left -= n;
            return n;
        }
    }

    private Stream tar { get; } = tar;

    private void Begin(long length) => (_content, _left) = (length, (length + Block - 1) / Block * Block);

    private void Skip()
    {
        var buffer = new byte[16 * 1024];
        while (_left > 0)
        {
            var n = tar.Read(buffer.AsSpan(0, (int)Math.Min(buffer.Length, _left)));
            if (n == 0) { if (_content > 0) throw new EndOfStreamException(); break; }
            _left -= n;
            _content -= Math.Min(n, _content);
        }
        (_left, _content) = (0, 0);
    }

    private byte[] Whole(int longest)
    {
        if (_content > longest) throw new InvalidDataException("A name in it is too long.");
        var bytes = new byte[_content];
        Content.ReadExactly(bytes);
        return bytes;
    }

    /// <summary>"25 path=some/file.config" and a line end, where the number is the length of the whole line.</summary>
    private static IEnumerable<(string Key, string Value)> Attributes(byte[] bytes)
    {
        for (var at = 0; at < bytes.Length;)
        {
            var space = Array.IndexOf(bytes, (byte)' ', at);
            if (space < 0 || !int.TryParse(Encoding.ASCII.GetString(bytes, at, space - at), out var length) || length <= space - at + 1 || length > bytes.Length - at) yield break;
            var pair = Encoding.UTF8.GetString(bytes, space + 1, at + length - space - 2).Split('=', 2);
            if (pair.Length == 2) yield return (pair[0], pair[1]);
            at += length;
        }
    }

    private static string Text(ReadOnlySpan<byte> field) => Encoding.UTF8.GetString(field.IndexOf((byte)0) is >= 0 and var end ? field[..end] : field);

    /// <summary>Octal digits, or for large numbers bytes with the first bit set.</summary>
    private long Number(int at, int length)
    {
        var field = _header.AsSpan(at, length);
        if ((field[0] & 0x80) != 0) return BinaryPrimitives.ReadInt64BigEndian(field[^8..]);
        long n = 0;
        foreach (var b in field)
            if (b is >= (byte)'0' and <= (byte)'7') n = n * 8 + b - '0';
            else if (b is not ((byte)' ' or 0)) throw new InvalidDataException("Not a number.");
        return n;
    }

    private bool ChecksumFits()
    {
        var sum = 0;
        for (var i = 0; i < Block; i++) sum += i is >= 148 and < 156 ? ' ' : _header[i];
        return Number(148, 8) == sum;
    }
}
