using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Bundles;

/// <summary>
/// The on-disk gatherer output (.credbundle). A small JSON envelope around the gzip-compressed bundle JSON.
/// Always encrypted: AES-256-GCM with a random key, that key wrapped with the analyst's RSA public key (OAEP-SHA256).
/// The envelope header is authenticated (GCM associated data), so tampering with any part fails decryption.
/// There is deliberately no plaintext mode: a bundle is never readable on the machine that wrote it.
/// </summary>
public static class BundleSerializer
{
    public const string FormatName = "credrem-bundle";
    public const int EnvelopeVersion = 1;
    public const string EncryptionRsaAesGcm = "rsa-oaep-sha256+aes-256-gcm";

    public static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>For bundles from elsewhere: a null where a value belongs is an error, not a surprise later.</summary>
    private static readonly JsonSerializerOptions StrictOptions = new(JsonOptions) { RespectNullableAnnotations = true };

    private static readonly JsonSerializerOptions IndentedOptions = new(JsonOptions) { WriteIndented = true };

    /// <summary>
    /// The most a bundle may hold, checked before anything is made from it: a few hundred bytes can unpack to gigabytes, and small JSON becomes
    /// objects many times its size. A real bundle of a large server is a few megabytes.
    /// </summary>
    public const int MaxDecompressedBytes = 128 << 20, MaxJsonTokens = 5_000_000, MaxFindings = 100_000;

    public sealed record Envelope
    {
        public string Format { get; init; } = FormatName;
        public int Version { get; init; } = EnvelopeVersion;
        public required string Encryption { get; init; }
        public string? KeyId { get; init; }
        public Guid BundleId { get; init; }
        public string? Host { get; init; }
        public DateTimeOffset GatheredAtUtc { get; init; }
        public string? EncryptedKey { get; init; }
        public string? Nonce { get; init; }
        public string? Tag { get; init; }
        /// <summary>Which upload token signed the bundle, and the signature (see <see cref="BundleSignature"/>). Null when unsigned.</summary>
        public string? TokenId { get; init; }
        public string? Signature { get; init; }
        /// <summary>RFC 3161 timestamp over everything else in the file (see <see cref="BundleTimestamp"/>). Null when no time server is set.</summary>
        public string? Timestamp { get; init; }
        /// <summary>Base64 of gzip(bundle JSON), encrypted unless Encryption is "none".</summary>
        public required string Payload { get; init; }
    }

    /// <param name="token">The config's upload token, which signs the bundle. Null when there is none (offline config or only a public key).</param>
    public static byte[] Write(GatherBundle bundle, RSA recipientPublicKey, string? token = null)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(bundle, JsonOptions);
        if (bundle.Findings.Count > MaxFindings || json.Length > MaxDecompressedBytes || Tokens(json) > MaxJsonTokens)
            throw new InvalidDataException($"This is too much for one bundle ({bundle.Findings.Count} findings, {json.Length >> 20} MB), and the intake would refuse it. Scan fewer folders at a time, with a run of credgather for each (--root).");
        return Write(bundle, recipientPublicKey, bundle.Host.MachineName, bundle.GatheredAtUtc, token);
    }

    /// <summary>The header normally repeats the bundle's machine and time. Tests use this to forge a header that doesn't.</summary>
    internal static byte[] Write(GatherBundle bundle, RSA recipientPublicKey, string headerHost, DateTimeOffset headerTime, string? token = null)
    {
        ArgumentNullException.ThrowIfNull(recipientPublicKey);
        if (recipientPublicKey.KeySize < 3072) throw new CryptographicException("The recipient key must be RSA 3072 bits or larger.");
        var compressed = Compress(JsonSerializer.SerializeToUtf8Bytes(bundle, JsonOptions));
        var key = RandomNumberGenerator.GetBytes(32);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[compressed.Length];
        var header = new Envelope
        {
            Encryption = EncryptionRsaAesGcm, KeyId = BundleKeys.KeyId(recipientPublicKey), BundleId = bundle.BundleId,
            Host = headerHost, GatheredAtUtc = headerTime, Payload = "",
        };
        using (var aes = new AesGcm(key, 16))
            aes.Encrypt(nonce, compressed, cipher, tag, AssociatedData(header));
        var env = header with
        {
            EncryptedKey = Convert.ToBase64String(recipientPublicKey.Encrypt(key, RSAEncryptionPadding.OaepSHA256)),
            Nonce = Convert.ToBase64String(nonce),
            Tag = Convert.ToBase64String(tag),
            Payload = Convert.ToBase64String(cipher),
        };
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(compressed);
        if (token is not null) env = BundleSignature.Sign(env, token);
        return Serialize(env);
    }

    internal static byte[] Serialize(Envelope env) => JsonSerializer.SerializeToUtf8Bytes(env, IndentedOptions);

    public static Envelope ReadEnvelope(byte[] fileBytes)
    {
        Envelope? env;
        try
        {
            env = JsonSerializer.Deserialize<Envelope>(fileBytes, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Not a credential bundle file.", ex);
        }
        if (env is null || env.Format != FormatName) throw new InvalidDataException("Not a credential bundle file.");
        if (env.Version != EnvelopeVersion) throw new InvalidDataException($"Unsupported bundle envelope version {env.Version}.");
        if (env.Encryption == EncryptionRsaAesGcm && !(HasBytes(env.EncryptedKey) && HasBytes(env.Nonce, 12) && HasBytes(env.Tag, 16) && HasBytes(env.Payload) && !string.IsNullOrWhiteSpace(env.Host)))
            throw new InvalidDataException("The bundle is damaged or incomplete: part of its header is missing or malformed.");
        return env;
    }

    private static bool HasBytes(string? base64, int? length = null) =>
        !string.IsNullOrEmpty(base64) && System.Buffers.Text.Base64.IsValid(base64, out var n) && n > 0 && (length is null || n == length);

    /// <summary>Reads (decrypts) a bundle with the analyst's private key.</summary>
    public static GatherBundle Read(byte[] fileBytes, RSA? privateKey)
    {
        var env = ReadEnvelope(fileBytes);
        byte[] compressed;
        if (env.Encryption == EncryptionRsaAesGcm)
        {
            if (privateKey is null) throw new CryptographicException("This bundle is encrypted; a private key is required.");
            var expected = BundleKeys.KeyId(privateKey);
            if (!string.Equals(expected, env.KeyId, StringComparison.OrdinalIgnoreCase))
                throw new CryptographicException($"Bundle was encrypted for key {env.KeyId}, but the private key given is {expected}.");
            var key = privateKey.Decrypt(Convert.FromBase64String(env.EncryptedKey!), RSAEncryptionPadding.OaepSHA256);
            var cipher = Convert.FromBase64String(env.Payload);
            compressed = new byte[cipher.Length];
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Decrypt(Convert.FromBase64String(env.Nonce!), cipher, Convert.FromBase64String(env.Tag!), compressed,
                    AssociatedData(env with { EncryptedKey = null, Nonce = null, Tag = null, Payload = "" }));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        else
        {
            throw new InvalidDataException($"Unsupported bundle encryption '{env.Encryption}'. Only encrypted bundles are accepted.");
        }

        var json = Decompress(compressed);
        if (Tokens(json) > MaxJsonTokens) throw TooLarge();
        var bundle = JsonSerializer.Deserialize<GatherBundle>(json, StrictOptions)
                     ?? throw new InvalidDataException("Bundle payload is empty.");
        if (bundle.Findings.Count > MaxFindings) throw TooLarge();
        if (bundle.BundleId != env.BundleId) throw new InvalidDataException("Bundle id in the envelope does not match the payload.");
        // The intake checks and logs the header before decrypting. The contents must be about the same machine and time.
        if (!string.Equals(bundle.Host.MachineName, env.Host, StringComparison.Ordinal) || bundle.GatheredAtUtc != env.GatheredAtUtc)
            throw new InvalidDataException("The machine or time in the envelope does not match the payload.");
        return bundle;
    }

    /// <summary>SHA-256 of the bundle file as written, for checking it arrived unchanged.</summary>
    public static string FileHash(byte[] fileBytes) => Sha256Hex.Of(fileBytes);

    private static byte[] AssociatedData(Envelope header) =>
        Encoding.UTF8.GetBytes($"{header.Format}|{header.Version}|{header.Encryption}|{header.KeyId}|{header.BundleId}|{header.Host}|{header.GatheredAtUtc:O}");

    private static byte[] Compress(byte[] data)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true)) gz.Write(data);
        return ms.ToArray();
    }

    private static InvalidDataException TooLarge() => new("The bundle holds more than an intake accepts, so it was not read. If it is real, gather again with fewer folders in each run.");

    /// <summary>Reads it twice: first only to measure it, so nothing larger than allowed is ever kept.</summary>
    private static byte[] Decompress(byte[] data)
    {
        var length = 0;
        using (var measure = new GZipStream(new MemoryStream(data), CompressionMode.Decompress))
        {
            var buffer = new byte[81920];
            int read;
            while ((read = measure.Read(buffer)) > 0)
                if ((length += read) > MaxDecompressedBytes) throw TooLarge();
        }
        var all = new byte[length];
        using var input = new GZipStream(new MemoryStream(data), CompressionMode.Decompress);
        input.ReadExactly(all);
        return all;
    }

    /// <summary>How many parts the JSON has, counted without making any of them.</summary>
    private static int Tokens(byte[] json)
    {
        var reader = new Utf8JsonReader(json);
        var n = 0;
        while (n <= MaxJsonTokens && reader.Read()) n++;
        return n;
    }
}
