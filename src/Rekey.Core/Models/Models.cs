namespace Rekey.Core.Models;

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
    /// <summary>A database login or user with its password (or password hash), as in CREATE LOGIN or sqlcmd -U -P.</summary>
    SqlLogin,
    /// <summary>No secret: a config file names a secret in a vault (Azure Key Vault, AWS Secrets Manager or Parameter Store), or the vault. See <see cref="Vaults.VaultPlace"/>.</summary>
    VaultReference,
}

/// <summary>The keys of <see cref="Finding.Metadata"/> that more than one part of the program uses.</summary>
public static class FindingKeys
{
    public const string User = "user";
    public const string Server = "server";
    public const string Database = "database";
    public const string Service = "service";
    public const string Provider = "provider";
    public const string Scheme = "scheme";
    /// <summary>Which part of a connection string the secret is.</summary>
    public const string Component = "component";
    /// <summary>The format it was recognized by.</summary>
    public const string Detector = "detector";
    /// <summary>The file that names the one it was found in.</summary>
    public const string LinkedFrom = "linkedFrom";
    public const string UserSecretsId = "userSecretsId";
    /// <summary>The secret is inside a JSON text or base64 in the setting. Remediation scripts can't change those.</summary>
    public const string Inside = "inside";
    /// <summary>The line it starts on.</summary>
    public const string Line = "line";
    /// <summary>The fingerprint of a private key's public half.</summary>
    public const string SshKey = "sshKey";
    /// <summary>One of <see cref="Vaults.VaultServices"/>.</summary>
    public const string VaultService = "vaultService";
    /// <summary>The vault's name, or the AWS region.</summary>
    public const string Vault = "vault";
    public const string VaultItem = "vaultItem";
    public const string VaultAccount = "vaultAccount";
    /// <summary>How a server gets into a cloud: the id of one of <see cref="Vaults.SignInWays"/>.</summary>
    public const string SignInWay = "signInWay";
}

/// <summary>Values of <see cref="CredentialEndpoint.Service"/>.</summary>
public static class Services
{
    public const string SqlServer = "sqlserver";
    public const string Postgres = "postgres";
    public const string MySql = "mysql";
    public const string MongoDb = "mongodb";
    public const string Redis = "redis";
    public const string Oracle = "oracle";
    public const string Amqp = "amqp";
    public const string Http = "http";
    public const string Https = "https";
    public const string Ftp = "ftp";
    public const string Sftp = "sftp";
    public const string Ssh = "ssh";
    public const string Ldap = "ldap";
    public const string Ldaps = "ldaps";
    public const string Smtp = "smtp";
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
        Services.SqlServer => 1433,
        Services.Postgres => 5432,
        Services.MySql => 3306,
        Services.MongoDb => 27017,
        Services.Redis => 6379,
        Services.Oracle => 1521,
        Services.Amqp => 5672,
        Services.Http => 80,
        Services.Https => 443,
        Services.Ftp => 21,
        Services.Sftp or Services.Ssh => 22,
        Services.Ldap => 389,
        Services.Ldaps => 636,
        Services.Smtp => 25,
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
    /// <summary>The secret itself, only in the gatherer's memory: it is never written anywhere. Null for findings with no recoverable value (for example an encrypted config section).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? Value { get; init; }
    /// <summary>What a bundle holds in its place (see <see cref="Detection.SecretHash"/>).</summary>
    public string? Hash { get; init; }
    /// <summary>How many characters the secret has. Null without a hash.</summary>
    public int? Length { get; init; }
    /// <summary>
    /// Identity scope that makes two equal values different credentials (for example the same password used for two different SQL logins).
    /// Empty when the value alone identifies the credential (API keys, machine keys).
    /// </summary>
    public string Scope { get; init; } = "";
    public CredentialEndpoint? Endpoint { get; init; }
    /// <summary>Non-secret context: server, database, user, algorithm, provider name...</summary>
    public Dictionary<string, string> Metadata { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    public Confidence Confidence { get; init; } = Confidence.Medium;
    /// <summary>Where it starts in the text that was analyzed, or -1. Only to put together what was found in the pieces of a large file.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public int Position { get; init; } = -1;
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
    public int FindingCount { get; init; }
}

public sealed record GatherError(string Path, string Message)
{
    /// <summary>The analyzer that ran into it. Null when the file couldn't be read at all.</summary>
    public string? Analyzer { get; init; }
}

/// <summary>Something an analyzer logged about a file, for the intake to put in its log. Secrets are masked before it gets here.</summary>
public sealed record AnalyzerLogEntry
{
    public DateTimeOffset AtUtc { get; init; }
    /// <summary>Information, Warning, Error or Fatal.</summary>
    public required string Level { get; init; }
    public required string Analyzer { get; init; }
    public required string Path { get; init; }
    public required string Message { get; init; }
    public Dictionary<string, string> Properties { get; init; } = [];
}

/// <summary>Something the gatherer itself said while it ran, for the intake to put in its log. Secrets are masked before it gets here.</summary>
public sealed record GathererLogEntry
{
    public DateTimeOffset AtUtc { get; init; }
    /// <summary>Information, Warning, Error or Fatal.</summary>
    public required string Level { get; init; }
    public required string Message { get; init; }
}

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
    /// <summary>True when this only says which computer wants to send: its name and fingerprint, sent before anything is read. Holds no findings.</summary>
    public bool? CheckIn { get; init; }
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
    public List<AnalyzerLogEntry> AnalyzerLog { get; init; } = [];
    public List<GathererLogEntry> GathererLog { get; init; } = [];
    /// <summary>Facts about the machine and the run, one section per metadata provider (system, network, gatherer...).</summary>
    public System.Text.Json.Nodes.JsonObject? Metadata { get; init; }
}
