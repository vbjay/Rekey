using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;


namespace CredRemediation.Store;

/// <summary>intake.json: everything 'credrem serve' needs. Paths may point at Docker secrets. Written by 'credrem setup'.</summary>
public sealed record IntakeConfig
{
    public StoreProvider Provider { get; init; } = StoreProvider.Sqlite;
    /// <summary>File path (SQLite) or connection string; "file:" and "env:" prefixes as on the command line.</summary>
    public required string Database { get; init; }
    public required string DatabaseKeyFile { get; init; }
    public required string PrivateKey { get; init; }
    public required string PrivateKeyPasswordFile { get; init; }
    public required string PublicKey { get; init; }
    public required string Inbox { get; init; }
    public int Port { get; init; } = 8443;
    public required string TlsCertificate { get; init; }
    public required string TlsCertificatePasswordFile { get; init; }
    public required string UploadTokensFile { get; init; }
    public int MaxBundleMegabytes { get; init; } = 256;
    public int WatchIntervalSeconds { get; init; } = 5;
    public bool StoreSecretValues { get; init; } = true;
    /// <summary>Link matching credentials after each ingest without asking. Off by default: matches wait to be approved in a viewer.</summary>
    public bool AutoLink { get; init; }
    /// <summary>Viewer to start with 'credrem serve': "none", "web" (Blazor, in the browser) or "desktop" (Avalonia). --gui overrides.</summary>
    public string Gui { get; init; } = "none";
    public int GuiPort { get; init; } = 8444;
    /// <summary>Address the web viewer listens on. Keep 127.0.0.1 unless in a container that publishes the port to 127.0.0.1 only.</summary>
    public string GuiBind { get; init; } = "127.0.0.1";

    /// <summary>Where logs also go: Seq's address as the intake sees it. Null for the console only.</summary>
    public string? SeqUrl { get; init; }
    /// <summary>The same Seq as seen from outside Docker, for the desktop viewer. Null when it is <see cref="SeqUrl"/>.</summary>
    public string? SeqLocalUrl { get; init; }
    /// <summary>File holding the Seq API key, which can only add events. Never the key itself.</summary>
    public string? SeqApiKeyFile { get; init; }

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

    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();

    public static string NewToken() => "crt_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static List<UploadToken> Load(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<List<UploadToken>>(File.ReadAllText(path), IntakeConfig.Json) ?? [] : [];

    public static void Save(string path, List<UploadToken> tokens)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(tokens, IntakeConfig.Json));
        File.Move(tmp, path, overwrite: true);
    }

    /// <summary>Returns the name of the live token matching <paramref name="presented"/>, or null.</summary>
    public static string? Match(IEnumerable<UploadToken> tokens, string presented)
    {
        var hash = Convert.FromHexString(Hash(presented));
        string? match = null;
        foreach (var t in tokens)
            if (t.RevokedAtUtc is null && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(t.Sha256), hash))
                match = t.Name;
        return match;
    }
}

/// <summary>Opens the database an intake.json points to, from the host side (used by the GUI).</summary>
public static class IntakeConfigHost
{
    /// <summary>
    /// Resolves the database target and key for an intake.json. Paths written for Docker (/run/secrets/x, /data, /keys...)
    /// are mapped to the matching folders of the deployment that holds the config.
    /// </summary>
    public static (StoreProvider Provider, string Target, string Key) Resolve(string configPath)
    {
        var cfg = IntakeConfig.Load(configPath);
        string Map(string p) => MapPath(configPath, p);

        var target = cfg.Database;
        if (target.StartsWith("file:", StringComparison.Ordinal)) target = File.ReadAllText(Map(target[5..])).Trim();
        else if (target.StartsWith("env:", StringComparison.Ordinal)) target = Environment.GetEnvironmentVariable(target[4..]) ?? "";
        if (cfg.Provider == StoreProvider.Sqlite) target = Map(target);
        var key = File.ReadAllText(Map(cfg.DatabaseKeyFile)).Trim();
        return (cfg.Provider, target, key);
    }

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
