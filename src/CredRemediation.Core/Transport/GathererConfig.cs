using System.Text.Json;
using System.Text.Json.Serialization;

namespace CredRemediation.Core.Transport;

/// <summary>
/// What a gatherer needs to send bundles back to an intake service. Made by 'credrem gatherer-config'.
/// Holds no secret that can read data: the public key only encrypts, and the token can only upload.
/// </summary>
public sealed record GathererConfig
{
    public const string FormatName = "credgather-config";
    public string Format { get; init; } = FormatName;
    public int Version { get; init; } = 1;
    /// <summary>Label of this config / upload token (for example an engagement or batch name).</summary>
    public string Name { get; init; } = "default";
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    /// <summary>Who made this config, and on which computer. It goes to every target inside credgather, and into every bundle.</summary>
    public Metadata.RunBy? CreatedBy { get; init; }
    /// <summary>https://host:port of the intake service. Null when bundles are carried by hand.</summary>
    public string? IntakeUrl { get; init; }
    /// <summary>Upload-only bearer token. The intake stores only its SHA-256.</summary>
    public string? UploadToken { get; init; }
    /// <summary>SHA-256 (hex) of the intake's TLS certificate. The gatherer accepts that certificate and no other.</summary>
    public string? ServerCertificateSha256 { get; init; }
    public required string PublicKeyPem { get; init; }
    public required string KeyId { get; init; }
    public List<string> DnsSuffixes { get; init; } = [];
    /// <summary>Folders to scan besides the usual places, as POSIX paths (see <see cref="Gathering.ExtraFolders"/>).</summary>
    public List<string> Folders { get; init; } = [];
    /// <summary>Time server that confirms each bundle's date (RFC 3161), or "public" for the well-known ones. Null when none is set.</summary>
    public string? TimestampUrl { get; init; }

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    public static GathererConfig Load(string path) => Parse(File.ReadAllText(path), path);

    /// <param name="source">What to call it in messages.</param>
    public static GathererConfig Parse(string json, string source)
    {
        var cfg = JsonSerializer.Deserialize<GathererConfig>(json, Json)
                  ?? throw new InvalidDataException("Empty gatherer config.");
        if (cfg.Format != FormatName) throw new InvalidDataException($"{source} is not a credgather config.");
        if (cfg.IntakeUrl is not null)
        {
            if (!Uri.TryCreate(cfg.IntakeUrl, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
                throw new InvalidDataException("intakeUrl must be an https:// address.");
            if (string.IsNullOrWhiteSpace(cfg.UploadToken) || string.IsNullOrWhiteSpace(cfg.ServerCertificateSha256))
                throw new InvalidDataException("A config with an intakeUrl needs uploadToken and serverCertificateSha256.");
        }
        return cfg;
    }
}
