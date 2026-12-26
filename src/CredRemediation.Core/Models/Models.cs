namespace CredRemediation.Core.Models;

/// <summary>What sort of credential a finding represents. Stored as text, so new values are safe to add.</summary>
public enum CredentialKind
{
    ConnectionStringPassword,
    StorageAccountKey,
    SharedAccessKey,
    ApiKey,
    Token,
    Password,
    ClientSecret,
    PrivateKey,
    UriCredential,
    MachineKeyValidationKey,
    MachineKeyDecryptionKey,
    ProtectedConfigSection,
    GenericSecret,
}

public enum Confidence { Low, Medium, High }

/// <summary>
/// A network endpoint plus login that a credential authenticates to (for example a SQL login on a server).
/// Used to link findings that are the same login spelled differently (IP vs DNS name, port vs default).
/// </summary>
public sealed record CredentialEndpoint
{
    /// <summary>Host exactly as written in the config (lower-cased), or the gathered machine's name when the config said ".", "(local)" or "localhost".</summary>
    public required string Host { get; init; }
    public int? Port { get; init; }
    public string? Instance { get; init; }
    public string? Login { get; init; }
    /// <summary>sqlserver, postgres, mysql, mongodb, redis, http, ... or null when unknown.</summary>
    public string? Service { get; init; }
    /// <summary>True when the config pointed at the local machine (".", "(local)", "localhost", 127.0.0.1).</summary>
    public bool IsLocal { get; init; }

    public int? EffectivePort => Port ?? (Instance is null ? DefaultPort(Service) : null);

    public static int? DefaultPort(string? service) => service switch
    {
        "sqlserver" => 1433,
        "postgres" => 5432,
        "mysql" => 3306,
        "mongodb" => 27017,
        "redis" => 6379,
        "oracle" => 1521,
        "amqp" => 5672,
        "http" => 80,
        "https" => 443,
        "ftp" => 21,
        "sftp" or "ssh" => 22,
        "ldap" => 389,
        "ldaps" => 636,
        "smtp" => 25,
        _ => null,
    };

    public override string ToString()
    {
        var hostPart = Instance is null ? Host : $"{Host}\\{Instance}";
        if (Port is not null) hostPart += $",{Port}";
        return Login is null ? hostPart : $"{Login} @ {hostPart}";
    }
}

/// <summary>One secret found in one place in one file.</summary>
public sealed record Finding
{
    public required string Analyzer { get; init; }
    public required string FilePath { get; init; }
    /// <summary>Where in the file, e.g. "configuration/connectionStrings/add[@name='Main']" or "ConnectionStrings:Default".</summary>
    public required string Location { get; init; }
    /// <summary>The setting's own name (connection string name, appSettings key, JSON property).</summary>
    public required string Name { get; init; }
    public required CredentialKind Kind { get; init; }
    /// <summary>The secret itself. Null for findings with no recoverable value (for example an encrypted config section).</summary>
    public string? Value { get; init; }
    /// <summary>
    /// Identity scope that makes two equal values different credentials (for example the same password used for two different SQL logins).
    /// Empty when the value alone identifies the credential (API keys, machine keys).
    /// </summary>
    public string Scope { get; init; } = "";
    public CredentialEndpoint? Endpoint { get; init; }
    /// <summary>Non-secret context: server, database, user, algorithm, provider name...</summary>
    public Dictionary<string, string> Metadata { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Confidence Confidence { get; init; } = Confidence.Medium;
    public string? Note { get; init; }
}

public sealed record HostInfo
{
    public required string MachineName { get; init; }
    public string? Fqdn { get; init; }
    public string? OsDescription { get; init; }
    public string? UserName { get; init; }
    public List<string> IpAddresses { get; init; } = [];
    /// <summary>The machine's DNS domain and search suffixes, used to expand short names like "somesql".</summary>
    public List<string> DnsSuffixes { get; init; } = [];
    /// <summary>Output of 'dotnet --list-sdks' on the machine (empty when no SDK), from the pre-scan probe.</summary>
    public List<string> DotnetSdks { get; init; } = [];
    /// <summary>Hashes that tell this computer from others (see MachineIdentity). Null from gatherers older than this check.</summary>
    public List<string>? Identity { get; init; }
    /// <summary>Which version of the parts list <see cref="Identity"/> was made with (MachineIdentity.PartsByVersion).</summary>
    public int IdentityVersion { get; init; } = 1;
}

public sealed record ScannedFile
{
    public required string Path { get; init; }
    public required string Analyzer { get; init; }
    public long Size { get; init; }
    public DateTimeOffset LastWriteUtc { get; init; }
    public string? Sha256 { get; init; }
    public int FindingCount { get; init; }
}

public sealed record GatherError(string Path, string Message);

/// <summary>A DNS lookup done on the gathered machine, so later linking uses that machine's view of DNS.</summary>
public sealed record DnsResolution
{
    public required string Name { get; init; }
    public List<string> Addresses { get; init; } = [];
    public string? Error { get; init; }
}

/// <summary>Everything one gatherer run produced. Serialized to JSON inside a (normally encrypted) bundle file.</summary>
public sealed record GatherBundle
{
    public const int CurrentFormatVersion = 1;
    public int FormatVersion { get; init; } = CurrentFormatVersion;
    public Guid BundleId { get; init; } = Guid.NewGuid();
    public DateTimeOffset GatheredAtUtc { get; init; } = DateTimeOffset.UtcNow;
    /// <summary>When reading began, by this computer's clock. <see cref="GatheredAtUtc"/> is when it ended.</summary>
    public DateTimeOffset? StartedAtUtc { get; init; }
    /// <summary>A time server's timestamp for this bundle's id, taken before the first file was read (see BundleTimestamp). Null when no time server is set.</summary>
    public string? StartTimestamp { get; init; }
    public string GathererVersion { get; init; } = typeof(GatherBundle).Assembly.GetName().Version?.ToString() ?? "0";
    public required HostInfo Host { get; init; }
    public List<string> Roots { get; init; } = [];
    public List<ScannedFile> Files { get; init; } = [];
    public List<Finding> Findings { get; init; } = [];
    public List<DnsResolution> DnsResolutions { get; init; } = [];
    public List<GatherError> Errors { get; init; } = [];
    /// <summary>Facts about the machine and the run, one section per metadata provider (system, network, gatherer...).</summary>
    public System.Text.Json.Nodes.JsonObject? Metadata { get; init; }
}
