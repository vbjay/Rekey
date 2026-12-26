using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Transport;
using CredRemediation.Store;

namespace CredRemediation.Tool;

/// <summary>Deployment folder layout shared by setup, gatherer-config, token and docker compose.</summary>
internal sealed class Deployment(string dir)
{
    public string Dir { get; } = Path.GetFullPath(dir);
    public string Secrets => Path.Combine(Dir, "secrets");
    public string Keys => Path.Combine(Dir, "keys");
    public string Tls => Path.Combine(Dir, "tls");
    public string Config => Path.Combine(Dir, "config");
    public string Inbox => Path.Combine(Dir, "inbox");
    public string Data => Path.Combine(Dir, "data");
    public string Gatherers => Path.Combine(Dir, "gatherers");
    public string Secret(string name) => Path.Combine(Secrets, name + ".txt");
    public string PublicKey => Path.Combine(Keys, "credrem.pub.pem");
    public string PrivateKey => Path.Combine(Keys, "credrem.key.pem");
    public string Certificate => Path.Combine(Tls, "intake.pfx");
    public string CertificateHash => Path.Combine(Tls, "intake.sha256");
    public string IntakeConfig => Path.Combine(Config, "intake.json");
    public string Tokens => Path.Combine(Config, "upload-tokens.json");
    public string Info => Path.Combine(Config, "deployment.json");
}

internal sealed record DeploymentInfo
{
    public StoreProvider Provider { get; init; }
    public string Mode { get; init; } = "docker";
    public List<string> PublicHosts { get; init; } = [];
    public int Port { get; init; } = 8443;
    public List<string> DnsSuffixes { get; init; } = [];
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

internal static class Setup
{
    public sealed record Options(string Dir, StoreProvider? Provider, string? SqlServerConnectionFile, IReadOnlyList<string> PublicHosts, int Port,
        string Mode, IReadOnlyList<string> DnsSuffixes, bool Force, string? PostgresConnectionFile = null);

    public static int Run(Options o)
    {
        var d = new Deployment(o.Dir);
        var provider = o.Provider ?? AskProvider();
        if (o.Mode is not ("docker" or "local")) throw new ArgumentException("--mode must be docker or local.");
        if (provider == StoreProvider.SqlServer && o.SqlServerConnectionFile is null && !File.Exists(d.Secret("db_connection")) && Console.IsInputRedirected)
            throw new ArgumentException("SQL Server needs --sqlserver-connection-file (a file holding the connection string).");

        foreach (var dir in new[] { d.Dir, d.Keys, d.Tls, d.Config, d.Inbox, d.Data, d.Gatherers }) Directory.CreateDirectory(dir);
        Directory.CreateDirectory(d.Secrets);
        Restrict(d.Secrets, directory: true);
        Restrict(d.Keys, directory: true);
        Restrict(d.Tls, directory: true);

        var created = new List<string>();
        string EnsureSecret(string name, Func<string> make)
        {
            var path = d.Secret(name);
            if (!File.Exists(path) || o.Force && name is not ("db_key" or "key_password"))
            {
                File.WriteAllText(path, make());
                Restrict(path);
                created.Add($"secrets/{name}.txt");
            }
            return File.ReadAllText(path).Trim();
        }

        // Never regenerate these two on --force: they unlock existing data.
        EnsureSecret("db_key", RandomSecret);
        var keyPassword = EnsureSecret("key_password", RandomSecret);
        var tlsPassword = EnsureSecret("tls_password", RandomSecret);
        var pgPassword = EnsureSecret("postgres_password", RandomSecret);

        var dbConnection = provider switch
        {
            StoreProvider.Sqlite => o.Mode == "docker" ? "/data/findings.db" : Path.Combine(d.Data, "findings.db"),
            StoreProvider.Postgres when o.PostgresConnectionFile is not null => File.ReadAllText(o.PostgresConnectionFile).Trim(),
            StoreProvider.Postgres => o.Mode == "docker"
                ? $"Host=db;Database=credrem;Username=credrem;Password={pgPassword};Gss Encryption Mode=Disable"
                : $"Host=localhost;Database=credrem;Username=credrem;Password={pgPassword};Gss Encryption Mode=Disable",
            _ => o.SqlServerConnectionFile is not null ? File.ReadAllText(o.SqlServerConnectionFile).Trim()
                : File.Exists(d.Secret("db_connection")) ? File.ReadAllText(d.Secret("db_connection")).Trim()
                : Secrets.Prompt("SQL Server connection string: "),
        };
        File.WriteAllText(d.Secret("db_connection"), dbConnection);
        Restrict(d.Secret("db_connection"));

        // Bundle key pair.
        string keyId;
        if (!File.Exists(d.PrivateKey))
        {
            var pair = BundleKeys.Generate(keyPassword);
            File.WriteAllText(d.PublicKey, pair.PublicKeyPem);
            File.WriteAllText(d.PrivateKey, pair.PrivateKeyPem);
            Restrict(d.PrivateKey);
            keyId = pair.KeyId;
            created.Add("keys/credrem.pub.pem, keys/credrem.key.pem");
        }
        else
        {
            using var pub = BundleKeys.LoadPublic(File.ReadAllText(d.PublicKey));
            keyId = BundleKeys.KeyId(pub);
        }

        // Intake TLS certificate (self-signed; gatherers pin its SHA-256, so no CA is involved).
        var hosts = o.PublicHosts.Count > 0 ? o.PublicHosts.ToList() : [Dns.GetHostName()];
        if (!File.Exists(d.Certificate) || o.Force)
        {
            var (pfx, hash) = MakeCertificate(hosts, tlsPassword);
            File.WriteAllBytes(d.Certificate, pfx);
            Restrict(d.Certificate);
            File.WriteAllText(d.CertificateHash, hash);
            created.Add("tls/intake.pfx");
        }
        var certHash = File.ReadAllText(d.CertificateHash).Trim();

        var docker = o.Mode == "docker";
        string P(string container, string host) => docker ? container : host;
        new IntakeConfig
        {
            Provider = provider,
            Database = "file:" + P("/run/secrets/db_connection", d.Secret("db_connection")),
            DatabaseKeyFile = P("/run/secrets/db_key", d.Secret("db_key")),
            PrivateKey = P("/keys/credrem.key.pem", d.PrivateKey),
            PrivateKeyPasswordFile = P("/run/secrets/key_password", d.Secret("key_password")),
            PublicKey = P("/keys/credrem.pub.pem", d.PublicKey),
            Inbox = P("/inbox", d.Inbox),
            Port = docker ? 8443 : o.Port,
            TlsCertificate = P("/tls/intake.pfx", d.Certificate),
            TlsCertificatePasswordFile = P("/run/secrets/tls_password", d.Secret("tls_password")),
            UploadTokensFile = P("/config/upload-tokens.json", d.Tokens),
        }.Save(d.IntakeConfig);
        if (!File.Exists(d.Tokens)) UploadToken.Save(d.Tokens, []);

        File.WriteAllText(d.Info, JsonSerializer.Serialize(new DeploymentInfo
        {
            Provider = provider, Mode = o.Mode, PublicHosts = hosts, Port = o.Port, DnsSuffixes = o.DnsSuffixes.ToList(),
        }, IntakeConfig.Json));

        if (docker)
        {
            var compose = Path.Combine(d.Dir, "docker-compose.yml");
            if (!File.Exists(compose) || o.Force)
            {
                using var res = Assembly.GetExecutingAssembly().GetManifestResourceStream("docker-compose.yml")!;
                using var fs = File.Create(compose);
                res.CopyTo(fs);
                created.Add("docker-compose.yml");
            }
            var env = new List<string> { $"INTAKE_PORT={o.Port}", "GUI_PORT=8444", "INTAKE_GUI=web" };
            if (provider == StoreProvider.Postgres && o.PostgresConnectionFile is null) env.Add("COMPOSE_PROFILES=postgres");
            if (!OperatingSystem.IsWindows())
            {
                env.Add($"CREDREM_UID={GetId("-u")}");
                env.Add($"CREDREM_GID={GetId("-g")}");
            }
            File.WriteAllText(Path.Combine(d.Dir, ".env"), string.Join('\n', env) + "\n");
        }


        Console.WriteLine($"Deployment ready in {d.Dir}");
        Console.WriteLine($"  Database:        {provider}{(provider == StoreProvider.Sqlite ? " (SQLCipher file)" : "")}; secret values also encrypted by credrem");
        Console.WriteLine($"  Bundle key id:   {keyId}");
        Console.WriteLine($"  Intake TLS:      {string.Join(", ", hosts)} port {o.Port}, certificate sha256 {certHash}");
        if (created.Count > 0) Console.WriteLine($"  Created:         {string.Join("; ", created)}");
        Console.WriteLine();
        Console.WriteLine("Next:");
        if (docker)
        {
            if (provider == StoreProvider.Postgres) Console.WriteLine("  docker volume create credrem_pgdata     (once; 'compose down -v' can then never delete it)");
            Console.WriteLine("  docker compose up -d                    (starts the intake" + (provider == StoreProvider.Postgres ? " and PostgreSQL" : "") + ")");
        }
        else
        {
            if (provider == StoreProvider.Postgres && o.PostgresConnectionFile is null)
                Console.WriteLine("  Create PostgreSQL database 'credrem' and user 'credrem' with the password in secrets/postgres_password.txt (or rerun with --postgres-connection-file).");
            Console.WriteLine($"  credrem serve --config {d.IntakeConfig}          (runs while the window is open; prints how gatherers connect)");
        }
        Console.WriteLine($"  credrem gatherer-config --dir {o.Dir} --name <batch>    (makes gatherers/<batch>.json for credgather --config)");
        Console.WriteLine();
        Console.WriteLine($"BACK UP {d.Secrets} and {d.Keys} somewhere off this machine. Without db_key, key_password and the private key, nothing can be decrypted.");
        return 0;
    }

    public static int GathererConfigCommand(string dir, string name, string? url, string? outPath, bool offline)
    {
        var d = Existing(dir);
        var info = JsonSerializer.Deserialize<DeploymentInfo>(File.ReadAllText(d.Info), IntakeConfig.Json)!;
        var pem = File.ReadAllText(d.PublicKey);
        using var pub = BundleKeys.LoadPublic(pem);

        string? token = null, intakeUrl = null, certHash = null;
        if (!offline)
        {
            intakeUrl = url ?? $"https://{info.PublicHosts.First()}:{info.Port}";
            if (!Uri.TryCreate(intakeUrl, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) throw new ArgumentException("--url must be https://host:port.");
            certHash = File.ReadAllText(d.CertificateHash).Trim();
            token = UploadToken.NewToken();
            var tokens = UploadToken.Load(d.Tokens);
            if (tokens.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && t.RevokedAtUtc is null))
                throw new ArgumentException($"A live token named '{name}' exists. Pick another --name or 'credrem token revoke {name}'.");
            tokens.Add(new UploadToken { Name = name, Sha256 = UploadToken.Hash(token) });
            UploadToken.Save(d.Tokens, tokens);
        }

        var cfg = new GathererConfig
        {
            Name = name, IntakeUrl = intakeUrl, UploadToken = token, ServerCertificateSha256 = certHash,
            PublicKeyPem = pem, KeyId = BundleKeys.KeyId(pub), DnsSuffixes = info.DnsSuffixes,
        };
        outPath ??= Path.Combine(d.Gatherers, $"{name}.json");
        File.WriteAllText(outPath, cfg.ToJson());
        Restrict(outPath);
        Console.WriteLine($"Wrote {Path.GetFullPath(outPath)}");
        Console.WriteLine(offline
            ? "  Offline config: bundles are written locally; carry them to the intake inbox."
            : $"  Uploads to {intakeUrl} with token '{name}' (upload only; revoke with 'credrem token revoke {name}').");
        Console.WriteLine($"  Run on a target:  credgather --config {Path.GetFileName(outPath)} [--root <path>]");
        Console.WriteLine("  It holds the public key and an upload token only: it cannot read any bundle or the database.");
        return 0;
    }

    private static Deployment Existing(string dir)
    {
        var d = new Deployment(dir);
        return File.Exists(d.Info) ? d : throw new FileNotFoundException($"{d.Dir} is not a credrem setup folder. Add --dir with the folder you gave 'credrem setup', or run 'credrem setup' first.", d.Info);
    }

    public static int TokenList(string dir)
    {
        var d = Existing(dir);
        var tokens = UploadToken.Load(d.Tokens);
        if (tokens.Count == 0) { Console.WriteLine($"No upload tokens in {d.Dir} yet. 'credrem gatherer-config' makes one."); return 0; }
        Output.Table(["NAME", "CREATED", "REVOKED"],
            tokens.Select(t => (IReadOnlyList<string?>)[t.Name, t.CreatedAtUtc.ToString("u"), t.RevokedAtUtc?.ToString("u") ?? ""]));
        return 0;
    }

    public static int TokenRevoke(string dir, string name)
    {
        var d = Existing(dir);
        var tokens = UploadToken.Load(d.Tokens);
        var hits = tokens.Where(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && t.RevokedAtUtc is null).ToList();
        foreach (var t in hits) t.RevokedAtUtc = DateTimeOffset.UtcNow;
        UploadToken.Save(d.Tokens, tokens);
        Console.WriteLine(hits.Count == 0 ? $"No live token named '{name}'." : $"Revoked '{name}'. The intake refuses it from the next upload.");
        return hits.Count == 0 ? 1 : 0;
    }

    private static StoreProvider AskProvider()
    {
        if (Console.IsInputRedirected) return StoreProvider.Sqlite;
        Console.Error.WriteLine("Where should findings be stored?");
        Console.Error.WriteLine("  1) SQLite   - one encrypted file (SQLCipher); simplest");
        Console.Error.WriteLine("  2) Postgres - a PostgreSQL container started by docker compose");
        Console.Error.WriteLine("  3) SqlServer - an existing SQL Server you give a connection string for");
        Console.Error.Write("Choice [1]: ");
        return Console.ReadLine()?.Trim() switch
        {
            "2" or "postgres" or "Postgres" => StoreProvider.Postgres,
            "3" or "sqlserver" or "SqlServer" => StoreProvider.SqlServer,
            _ => StoreProvider.Sqlite,
        };
    }

    internal static (byte[] Pfx, string Sha256) MakeCertificate(IReadOnlyList<string> hosts, string password)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={hosts[0]}, O=credrem intake", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var h in hosts.Append("localhost").Append("intake").Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (IPAddress.TryParse(h, out var ip)) san.AddIpAddress(ip); else san.AddDnsName(h);
        }
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddYears(2));
        return (cert.Export(X509ContentType.Pfx, password), cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant());
    }

    private static string RandomSecret() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(30)).TrimEnd('=').Replace('+', 'x').Replace('/', 'y');

    private static void Restrict(string path, bool directory = false)
    {
        if (OperatingSystem.IsWindows()) return; // inherits the folder ACL; init-secrets.ps1 shows how to lock it down
        File.SetUnixFileMode(path, directory
            ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            : UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static string GetId(string flag)
    {
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("id", flag) { RedirectStandardOutput = true })!;
            var s = p.StandardOutput.ReadToEnd().Trim();
            p.WaitForExit();
            return s.Length > 0 ? s : "1654";
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return "1654"; }
    }
}
