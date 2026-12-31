using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Core.Bundles;

/// <summary>
/// Decrypts, unpacks and reads a bundle one line at a time. A problem can turn up at any point, also at the very end, so whoever uses the parts must be able
/// to undo that: the store loads them in one transaction.
/// </summary>
public sealed class BundleReader : IDisposable
{
    private readonly BundleSerializer.Envelope _env;
    private readonly SecretHash _hashes;
    private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    private readonly DecryptingStream _pieces;
    private readonly GZipStream _json;
    private readonly IEnumerator<BundlePart> _parts;

    /// <summary>Everything but the lists.</summary>
    public GatherBundle Head { get; }

    internal BundleReader(Stream file, RSA? privateKey, BundleSerializer.Envelope checkedAs)
    {
        if (privateKey is null) throw new CryptographicException("This bundle is encrypted; a private key is required.");
        _hashes = SecretHash.For(privateKey);
        file.Position = 0;
        (_env, var header) = BundleSerializer.Header(file);
        _env = _env with { ContentHash = checkedAs.ContentHash };
        _hash.AppendData(header);
        var expected = BundleKeys.KeyId(privateKey);
        if (!string.Equals(expected, _env.KeyId, StringComparison.OrdinalIgnoreCase))
            throw new CryptographicException($"Bundle was encrypted for key {_env.KeyId}, but the private key given is {expected}.");
        var key = privateKey.Decrypt(Convert.FromBase64String(_env.EncryptedKey!), RSAEncryptionPadding.OaepSHA256);
        try { _pieces = new DecryptingStream(file, key, SHA256.HashData(header), _hash); }
        finally { CryptographicOperations.ZeroMemory(key); }
        _json = new GZipStream(_pieces, CompressionMode.Decompress);
        _parts = Lines().GetEnumerator();
        Head = _parts.MoveNext() && _parts.Current.Head is { } head ? head : throw new InvalidDataException("The bundle doesn't start with its head.");
        if (Head.BundleId != _env.BundleId) throw new InvalidDataException("Bundle id in the envelope does not match the payload.");
        if (Head.CheckIn != _env.CheckIn) throw new InvalidDataException("The envelope doesn't say correctly whether this is a check-in.");
        // The intake checks and logs the header before decrypting. The contents must be about the same machine and time.
        if (!string.Equals(Head.Host.MachineName, _env.Host, StringComparison.Ordinal) || _env.Fqdn is not null && _env.Fqdn != Head.Host.Fqdn || Head.GatheredAtUtc != _env.GatheredAtUtc)
            throw new InvalidDataException("The machine or time in the envelope does not match the payload.");
    }

    /// <summary>The rest, once. It only ends normally when the whole bundle was there and is the one that was checked.</summary>
    public IEnumerable<BundlePart> Parts()
    {
        while (_parts.MoveNext())
            yield return _parts.Current.Head is null ? _parts.Current : throw new InvalidDataException("The bundle has a second head.");
        var rest = new byte[4096];
        while (_pieces.Read(rest) > 0) { } // unpacking can stop before the last piece
        if (_env.ContentHash != Convert.ToHexStringLower(_hash.GetCurrentHash())) throw new InvalidDataException("The bundle changed while it was being read.");
    }

    private IEnumerable<BundlePart> Lines()
    {
        var buffer = new byte[64 << 10];
        int start = 0, looked = 0, end = 0;
        while (true)
        {
            var at = Array.IndexOf(buffer, (byte)'\n', looked, end - looked);
            if (at >= 0)
            {
                yield return Parse(buffer.AsSpan(start, at - start));
                start = looked = at + 1;
                continue;
            }
            looked = end;
            if (start > 0)
            {
                buffer.AsSpan(start, end - start).CopyTo(buffer);
                (start, looked, end) = (0, end - start, end - start);
            }
            if (end == buffer.Length)
            {
                if (buffer.Length >= BundleSerializer.MostPart) throw new InvalidDataException($"One entry of the bundle is larger than {BundleSerializer.MostPart >> 20} MB, so it was not read.");
                Array.Resize(ref buffer, buffer.Length * 2);
            }
            var n = _json.Read(buffer, end, buffer.Length - end);
            if (n == 0)
            {
                if (end > start) throw new InvalidDataException("The bundle's last entry is cut off.");
                yield break;
            }
            end += n;
        }
    }

    private BundlePart Parse(ReadOnlySpan<byte> line)
    {
        var part = JsonSerializer.Deserialize<BundlePart>(line, BundleSerializer.StrictOptions);
        var things = new object?[] { part?.Head, part?.File, part?.Error, part?.Log, part?.Said, part?.Dns, part?.Finding }.Count(x => x is not null);
        if (things != 1) throw new InvalidDataException("An entry of the bundle is empty or unknown.");
        if (part!.Finding is { } f && (f.Hash is null ? f.Length is not null : f.Length is not >= 0 || !_hashes.Made(f.Hash)))
            throw new InvalidDataException("The hash of a secret in the bundle wasn't made for this intake's key.");
        return part;
    }

    public void Dispose()
    {
        _parts.Dispose();
        _json.Dispose();
        _pieces.Dispose();
        _hash.Dispose();
    }
}
