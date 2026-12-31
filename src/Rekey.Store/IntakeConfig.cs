using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;


namespace Rekey.Store;

/// <summary>intake.json: everything 'rekey serve' needs. Paths may point at Docker secrets. Written by 'rekey setup'.</summary>
public sealed record IntakeConfig
{
    public StoreProvider Provider { get; init; } = StoreProvider.Sqlite;
    /// <summary>File path (SQLite) or connection string; "file:" and "env:" prefixes as on the command line.</summary>
    public required string Database { get; init; }
    /// <summary>The same database with the login of the API, when that runs by itself. Null: <see cref="Database"/>.</summary>
    public string? ApiDatabase { get; init; }
    public required string DatabaseKeyFile { get; init; }
    public required string PrivateKey { get; init; }
    public required string PrivateKeyPasswordFile { get; init; }
    public required string PublicKey { get; init; }
    public required string Inbox { get; init; }
    /// <summary>Who set this intake up, and on which computer. For a deployment from before this was recorded: whoever ran setup next.</summary>
    public Core.Metadata.RunBy? SetUpBy { get; init; }
    /// <summary>Where gatherers upload. Never the same as <see cref="GuiPort"/>.</summary>
    public int Port { get; init; } = 8443;
    public required string TlsCertificate { get; init; }
    public required string TlsCertificatePasswordFile { get; init; }
    public required string UploadTokensFile { get; init; }
    /// <summary>Holds the key for the receipts that uploads get (see <c>Receipt</c>). Null: the program that takes them in also loads them, and makes a key for as long as it runs.</summary>
    public string? ReceiptKeyFile { get; init; }
    public int MaxBundleMegabytes { get; init; } = 64;
    public int WatchIntervalSeconds { get; init; } = 5;
    /// <summary>Link matching credentials after each ingest without asking. Off by default: matches wait to be approved in a viewer.</summary>
    public bool AutoLink { get; init; }
    /// <summary>Viewer to start with 'rekey serve': "none", "web" (Blazor, in the browser) or "desktop" (Avalonia). --gui overrides.</summary>
    public string Gui { get; init; } = "none";
    public int GuiPort { get; init; } = DefaultGuiPort;
    public const int DefaultGuiPort = 8444;
    /// <summary>The web viewer's port for an intake on <paramref name="intakePort"/>: the usual one, or the next if the intake has it.</summary>
    public static int GuiPortBeside(int intakePort) => intakePort == DefaultGuiPort ? DefaultGuiPort + 1 : DefaultGuiPort;
    /// <summary>Where the viewers reach the findings, on this computer only. Null: the usual port, or the next one that is free of the other two.</summary>
    public int? ApiPort { get; init; }
    [JsonIgnore] public int ApiPortInUse => ApiPort ?? ApiPortBeside(Port, GuiPort);
    /// <summary>The port Docker publishes the API on.</summary>
    public int? ApiLocalPort { get; init; }
    /// <summary>The API's own certificate, not the intake's. Null: serve makes one for itself.</summary>
    public string? ApiCertificate { get; init; }
    public string? ApiCertificatePasswordFile { get; init; }
    public const int DefaultApiPort = 8445;
    public static int ApiPortBeside(int intakePort, int guiPort) => Free(DefaultApiPort, intakePort, guiPort);
    /// <summary>The hashes of the API tokens, beside those of the upload tokens.</summary>
    [JsonIgnore] public string ApiTokensFile => UploadTokensFile[..^Path.GetFileName(UploadTokensFile).Length] + "api-tokens.json";
    /// <summary>What Docker publishes on this computer. Not the ports used without Docker, so both can run side by side.</summary>
    public const int DockerPort = 8543, DockerGuiPort = 8544;
    public static int DockerGuiPortBeside(int intakePort, int? seqPort = null) => Free(DockerGuiPort, intakePort, seqPort);
    /// <summary>What Docker publishes the bundled Seq on. Not Seq's own 5341, which a Seq installed on this computer uses.</summary>
    public const int DockerSeqPort = 8545;
    public static int DockerSeqPortBeside(int intakePort, int guiPort) => Free(DockerSeqPort, intakePort, guiPort);
    /// <summary>What Docker publishes the API on.</summary>
    public const int DockerApiPort = 8546;
    public static int DockerApiPortBeside(params int?[] taken) => Free(DockerApiPort, taken);
    /// <summary>The API as the viewers' containers see it.</summary>
    public const string DockerApiHost = "api";
    /// <summary>The bundled PostgreSQL as other containers see it.</summary>
    public const string DockerDatabaseHost = "db";
    /// <summary>The bundled Seq as other containers see it.</summary>
    public const string DockerSeqUrl = "http://seq";
    private static int Free(int first, params int?[] taken) => Enumerable.Range(first, taken.Length + 1).First(p => !taken.Contains(p));
    /// <summary>Address the web viewer listens on. Keep 127.0.0.1 unless in a container that publishes the port to 127.0.0.1 only.</summary>
    public string GuiBind { get; init; } = "127.0.0.1";

    /// <summary>Where logs also go: Seq's address as the intake sees it. Null for the console only.</summary>
    public string? SeqUrl { get; init; }
    /// <summary>The same Seq as seen from outside Docker, for the desktop viewer. Null when it is <see cref="SeqUrl"/>.</summary>
    public string? SeqLocalUrl { get; init; }
    /// <summary>File holding the Seq API key, which can only add events. Never the key itself.</summary>
    public string? SeqApiKeyFile { get; init; }
    /// <summary>How much goes to Seq: Verbose (also every read and SQL statement), Debug, Information, Warning.</summary>
    public Serilog.Events.LogEventLevel LogLevel { get; init; } = Serilog.Events.LogEventLevel.Debug;
    /// <summary>The same for the console. The variable REKEY_LOG_LEVEL wins over it.</summary>
    public Serilog.Events.LogEventLevel ConsoleLogLevel { get; init; } = Serilog.Events.LogEventLevel.Information;

    /// <summary>Time server put into new gatherer configs, or "public" for the well-known ones. Set by 'rekey setup' and 'rekey timestamp'.</summary>
    public string? TimestampUrl { get; init; }
    /// <summary>SHA-256 of the certificates trusted to sign timestamps; "public" stands for any that an authority trusted by this computer vouches for. When there are any, a bundle that wasn't uploaded needs a timestamp.</summary>
    public List<string> TimestampCertificates { get; init; } = [];

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static IntakeConfig Load(string path) =>
        JsonSerializer.Deserialize<IntakeConfig>(File.ReadAllText(path), Json) ?? throw new InvalidDataException("Empty intake config.");

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));
}

/// <summary>upload-tokens.json: the SHA-256 of each upload token, never the token itself.</summary>
public sealed record UploadToken
{
    public required string Name { get; init; }
    public required string Sha256 { get; init; }
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? RevokedAtUtc { get; set; }
    /// <summary>Only for viewers: when it stops working by itself.</summary>
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    /// <summary>Only for viewers: it can look, and change nothing.</summary>
    public bool ReadOnly { get; init; }

    public bool IsExpired => ExpiresAtUtc <= DateTimeOffset.UtcNow;

    public static string Hash(string token) => Core.Bundles.BundleSignature.TokenHash(token);

    public static string NewToken() => "crt_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static List<UploadToken> Load(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<List<UploadToken>>(LockedFile.Read(path), IntakeConfig.Json) ?? [] : [];

    public static void Save(string path, List<UploadToken> tokens) => LockedFile.Write(path, JsonSerializer.Serialize(tokens, IntakeConfig.Json));

    /// <summary>Returns the token matching <paramref name="presented"/> that isn't revoked, or null. It can have expired.</summary>
    public static UploadToken? Match(IEnumerable<UploadToken> tokens, string presented)
    {
        var hash = Convert.FromHexString(Hash(presented));
        UploadToken? match = null;
        foreach (var t in tokens)
            if (t.RevokedAtUtc is null && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(t.Sha256), hash))
                match = t;
        return match;
    }
}

/// <summary>Opens the database an intake.json points to, from the host side.</summary>
public static class IntakeConfigHost
{
    /// <summary>
    /// Resolves the database target and key for an intake.json. Paths written for Docker (/run/secrets/x, /data, /keys...)
    /// are mapped to the matching folders of the deployment that holds the config.
    /// </summary>
    /// <param name="inContainer">Whether this runs in a container: only those reach the bundled PostgreSQL. Null: find out.</param>
    public static (StoreProvider Provider, string Target, string Key) Resolve(string configPath, bool? inContainer = null)
    {
        var cfg = IntakeConfig.Load(configPath);
        string Map(string p) => MapPath(configPath, p);

        var target = DatabaseTarget.Read(cfg.Database, Map);
        if (cfg.Provider == StoreProvider.Sqlite) target = Map(target);
        else if (cfg.Provider == StoreProvider.Postgres && !(inContainer ?? InContainer) && new Npgsql.NpgsqlConnectionStringBuilder(target).Host == IntakeConfig.DockerDatabaseHost)
            throw new InvalidOperationException("This deployment's PostgreSQL can only be reached inside Docker. Run the command there: docker compose exec intake rekey <command>");
        var key = LockedFile.Read(Map(cfg.DatabaseKeyFile));
        return (cfg.Provider, target, key);
    }

    /// <summary>Where a deployment keeps exported projects, whatever its database: data/projects, in Docker too.</summary>
    public static string ProjectsFolder(string configPath) => Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(configPath))) ?? ".", "data", "projects");

    /// <summary>In a container, the names of the other containers work, and localhost is the container itself.</summary>
    internal static bool InContainer => Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";

    /// <summary>The host-side path of a file named in an intake.json that may have been written for Docker.</summary>
    public static string MapPath(string configPath, string p)
    {
        var deploy = Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(configPath))) ?? ".";
        if (File.Exists(p) || Directory.Exists(p)) return p;
        if (p.StartsWith("/run/secrets/", StringComparison.Ordinal)) return Path.Combine(deploy, "secrets", Path.ChangeExtension(p["/run/secrets/".Length..], ".txt"));
        foreach (var dir in new[] { "data", "keys", "tls", "config", "inbox" })
            if (p == $"/{dir}") return Path.Combine(deploy, dir);
            else if (p.StartsWith($"/{dir}/", StringComparison.Ordinal)) return Path.Combine(deploy, dir, p[(dir.Length + 2)..]);
        return p;
    }
}
