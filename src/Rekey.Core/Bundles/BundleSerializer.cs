using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Core.Bundles;

/// <summary>
/// The gatherer's output (.credbundle), written and read as a stream, so a bundle can hold any number of findings and never has to fit in memory:
/// a line of JSON (the <see cref="Envelope"/>), the gzip-compressed contents in encrypted pieces (<see cref="BundlePieces"/>), and the seal: a line of JSON with the signature and timestamp.
/// The contents are one JSON line for each <see cref="BundlePart"/>.
/// Always encrypted: AES-256-GCM with a random key, that key wrapped with the analyst's RSA public key (OAEP-SHA256). Every piece is bound to the header, so tampering with any part fails.
/// There is deliberately no plaintext mode: a bundle is never readable on the machine that wrote it.
/// Even decrypted it holds no secrets, only their hashes (<see cref="SecretHash"/>).
/// </summary>
public static class BundleSerializer
{
    public const string FormatName = "rekey-bundle";
    public const int EnvelopeVersion = 3;
    public const string EncryptionRsaAesGcm = "rsa-oaep-sha256+aes-256-gcm";

    /// <summary>The most one line may hold: one finding, or what is known about one computer. There is no limit on how many lines there are.</summary>
    public const int MostHeader = 64 << 10;
    internal const int MostSeal = 256 << 10, MostPart = 16 << 20;

    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>For bundles from elsewhere: a null or nothing where a value belongs, or a kind that doesn't exist, is an error and not a surprise later.</summary>
    internal static readonly JsonSerializerOptions StrictOptions = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(namingPolicy: null, allowIntegerValues: false) },
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    /// <summary>What can be known about a bundle without its key.</summary>
    public sealed record Envelope
    {
        public string Format { get; init; } = FormatName;
        public int Version { get; init; } = EnvelopeVersion;
        public required string Encryption { get; init; }
        public string? KeyId { get; init; }
        public Guid BundleId { get; init; }
        public string? Host { get; init; }
        /// <summary>For the intake's part that takes uploads: it compares the sender with DNS, and can't decrypt anything.</summary>
        public string? Fqdn { get; init; }
        public DateTimeOffset GatheredAtUtc { get; init; }
        public string? EncryptedKey { get; init; }
        /// <summary>Which upload token signed the bundle.</summary>
        public string? TokenId { get; init; }
        /// <summary>See <see cref="GatherBundle.CheckIn"/>. Null for a bundle with findings.</summary>
        public bool? CheckIn { get; init; }

        /// <summary>From the seal: the signature (see <see cref="BundleSignature"/>). Null when unsigned.</summary>
        [JsonIgnore] public string? Signature { get; init; }
        /// <summary>From the seal: an RFC 3161 timestamp over everything else in the file (see <see cref="BundleTimestamp"/>). Null when no time server is set.</summary>
        [JsonIgnore] public string? Timestamp { get; init; }
        /// <summary>SHA-256 of the header and the encrypted pieces, as they are in the file. Null when only the header was read.</summary>
        [JsonIgnore] public string? ContentHash { get; init; }
        /// <summary>Where the seal starts.</summary>
        [JsonIgnore] public long ContentLength { get; init; }
        /// <summary>SHA-256 of the whole file, for checking it arrived unchanged.</summary>
        [JsonIgnore] public string FileHash { get; init; } = "";
    }

    private sealed record Seal(string? Signature, string? Timestamp);

    // ---------------------------------------------------------------- writing

    /// <param name="token">The config's upload token, which signs the bundle. Null when there is none (offline config or only a public key).</param>
    public static void Write(Stream to, GatherBundle bundle, RSA recipientPublicKey, string? token = null) =>
        Write(to, bundle, BundlePart.Of(bundle), recipientPublicKey, bundle.Host.MachineName, bundle.GatheredAtUtc, token);

    /// <summary>The header normally repeats the bundle's machine and time. Tests use this to forge a header that doesn't.</summary>
    internal static void Write(Stream to, GatherBundle head, IEnumerable<BundlePart> parts, RSA recipientPublicKey, string headerHost, DateTimeOffset headerTime, string? token = null)
    {
        ArgumentNullException.ThrowIfNull(recipientPublicKey);
        if (recipientPublicKey.KeySize < 3072) throw new CryptographicException("The recipient key must be RSA 3072 bits or larger.");
        var hashes = SecretHash.For(recipientPublicKey);
        hashes.Prepare(head.Findings);
        var key = RandomNumberGenerator.GetBytes(32);
        var env = new Envelope
        {
            Encryption = EncryptionRsaAesGcm, KeyId = BundleKeys.KeyId(recipientPublicKey), BundleId = head.BundleId, Host = headerHost, Fqdn = head.Host?.Fqdn, GatheredAtUtc = headerTime, CheckIn = head.CheckIn,
            EncryptedKey = Convert.ToBase64String(recipientPublicKey.Encrypt(key, RSAEncryptionPadding.OaepSHA256)),
            TokenId = token is null ? null : BundleSignature.TokenId(BundleSignature.TokenHash(token)),
        };
        byte[] header = [.. JsonSerializer.SerializeToUtf8Bytes(env, JsonOptions), (byte)'\n'];
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        to.Write(header);
        hash.AppendData(header);
        using (var pieces = new EncryptingStream(to, key, SHA256.HashData(header), hash))
        {
            using (var zip = new GZipStream(pieces, CompressionLevel.SmallestSize, leaveOpen: true))
                foreach (var part in parts.Prepend(new BundlePart { Head = head with { Files = [], Findings = [], DnsResolutions = [], Errors = [], AnalyzerLog = [], GathererLog = [] } }))
                {
                    JsonSerializer.Serialize(zip, part.Finding is { } f ? part with { Finding = hashes.Apply(f) } : part, JsonOptions);
                    zip.WriteByte((byte)'\n');
                }
            pieces.Finish();
        }
        CryptographicOperations.ZeroMemory(key);
        env = env with { ContentHash = Convert.ToHexStringLower(hash.GetHashAndReset()) };
        WriteSeal(to, token is null ? env : BundleSignature.Sign(env, token));
    }

    internal static void WriteSeal(Stream to, Envelope env) => JsonSerializer.Serialize(to, new Seal(env.Signature, env.Timestamp), JsonOptions);

    // ---------------------------------------------------------------- reading

    /// <summary>Only the header: quick, but nothing in it is checked yet.</summary>
    public static Envelope ReadHeader(string file)
    {
        using var s = File.OpenRead(file);
        return Header(s).Envelope;
    }

    public static Envelope ReadEnvelope(string file)
    {
        using var s = File.OpenRead(file);
        return ReadEnvelope(s);
    }

    /// <summary>Goes through the whole file once, for its hashes and the seal at its end. Keeps one piece in memory.</summary>
    public static Envelope ReadEnvelope(Stream file)
    {
        using var content = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var (env, header) = Header(file);
        content.AppendData(header);
        long length = header.Length;
        var piece = BundlePieces.NewBuffer();
        for (var last = false; !last;)
        {
            (var n, last) = BundlePieces.Read(file, piece);
            n += 4 + BundlePieces.TagSize;
            content.AppendData(piece, 0, n);
            length += n;
        }
        var contentHash = content.GetCurrentHash();

        var seal = new byte[MostSeal + 1];
        var size = file.ReadAtLeast(seal, seal.Length, throwOnEndOfStream: false);
        if (size > MostSeal) throw new InvalidDataException("The bundle is damaged: there is more after its end.");
        Seal s;
        try { s = JsonSerializer.Deserialize<Seal>(seal.AsSpan(0, size), JsonOptions) ?? throw new JsonException(); }
        catch (JsonException ex) { throw new InvalidDataException("The bundle is damaged or incomplete: its end can't be read.", ex); }
        content.AppendData(seal, 0, size); // the hash goes on, so it is now that of the whole file
        return env with { Signature = s.Signature, Timestamp = s.Timestamp, ContentHash = Convert.ToHexStringLower(contentHash), ContentLength = length, FileHash = Convert.ToHexStringLower(content.GetHashAndReset()) };
    }

    public static (Envelope Envelope, byte[] Bytes) Header(Stream file)
    {
        var line = new List<byte>(1024);
        for (int b; (b = file.ReadByte()) != '\n'; line.Add((byte)b))
            if (b < 0 || line.Count == MostHeader) throw new InvalidDataException("Not a credential bundle file.");
        line.Add((byte)'\n');
        var bytes = line.ToArray();
        Envelope? env;
        try { env = JsonSerializer.Deserialize<Envelope>(bytes, JsonOptions); }
        catch (JsonException ex) { throw new InvalidDataException("Not a credential bundle file.", ex); }
        if (env is null || env.Format != FormatName) throw new InvalidDataException("Not a credential bundle file.");
        if (env.Version != EnvelopeVersion) throw new InvalidDataException($"Unsupported bundle version {env.Version}. Gather again with the rekey-scan that belongs to this rekey.");
        if (env.Encryption != EncryptionRsaAesGcm) throw new InvalidDataException($"Unsupported bundle encryption '{env.Encryption}'. Only encrypted bundles are accepted.");
        if (string.IsNullOrWhiteSpace(env.Host) || string.IsNullOrEmpty(env.EncryptedKey) || !System.Buffers.Text.Base64.IsValid(env.EncryptedKey))
            throw new InvalidDataException("The bundle is damaged or incomplete: part of its header is missing or malformed.");
        return (env, bytes);
    }

    /// <summary>Opens a bundle with the analyst's private key, to read it part by part.</summary>
    /// <param name="checkedAs">What <see cref="ReadEnvelope(Stream)"/> found in this file. Reading fails when the file has changed since.</param>
    public static BundleReader Open(Stream file, RSA? privateKey, Envelope checkedAs) => new(file, privateKey, checkedAs);

    // ---------------------------------------------------------------- in memory, for tests

    internal static byte[] Write(GatherBundle bundle, RSA recipientPublicKey, string? token = null) => Write(bundle, recipientPublicKey, bundle.Host.MachineName, bundle.GatheredAtUtc, token);

    internal static byte[] Write(GatherBundle bundle, RSA recipientPublicKey, string headerHost, DateTimeOffset headerTime, string? token = null)
    {
        using var ms = new MemoryStream();
        Write(ms, bundle, BundlePart.Of(bundle), recipientPublicKey, headerHost, headerTime, token);
        return ms.ToArray();
    }

    internal static Envelope ReadEnvelope(byte[] file) => ReadEnvelope(new MemoryStream(file));

    internal static GatherBundle Read(byte[] file, RSA? privateKey)
    {
        using var reader = Open(new MemoryStream(file), privateKey, ReadEnvelope(file));
        var parts = reader.Parts().ToList();
        return reader.Head with
        {
            Files = [.. parts.Select(p => p.File).OfType<ScannedFile>()], Errors = [.. parts.Select(p => p.Error).OfType<GatherError>()],
            DnsResolutions = [.. parts.Select(p => p.Dns).OfType<DnsResolution>()], Findings = [.. parts.Select(p => p.Finding).OfType<Finding>()],
        };
    }

    internal static string FileHash(byte[] file) => Sha256Hex.Of(file);
}
