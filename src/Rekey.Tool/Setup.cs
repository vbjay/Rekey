using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Rekey.Core;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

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
    /// <summary>Configs of the viewers that may use the API. As private as the keys: each opens every finding.</summary>
    public string Viewers => Path.Combine(Dir, "viewers");
    public string Secret(string name) => Path.Combine(Secrets, name + ".txt");
    public string PublicKey => Path.Combine(Keys, "rekey.pub.pem");
    public string PrivateKey => Path.Combine(Keys, "rekey.key.pem");
    public string ConfigSigningKey => Path.Combine(Keys, "config-signing.key.pem");
    public string ConfigSigningPublicKey => Path.Combine(Keys, "config-signing.pub.pem");
    public string Certificate => Path.Combine(Tls, "intake.pfx");
    public string CertificateHash => Path.Combine(Tls, "intake.sha256");
    /// <summary>The API has its own certificate, so whoever has that one can't pose as the intake.</summary>
    public string ApiCertificate => Path.Combine(Tls, "api.pfx");
    public string ApiCertificateHash => Path.Combine(Tls, "api.sha256");
    public string IntakeConfig => Path.Combine(Config, "intake.json");
    public string Tokens => Path.Combine(Config, "upload-tokens.json");
    public string ApiTokens => Path.Combine(Config, "api-tokens.json");
    public string Info => Path.Combine(Config, "deployment.json");
    /// <summary>The files that 'rekey lock' encrypts. The private keys in the other .pem and .pfx files are encrypted with passwords, which are among these.</summary>
    public IEnumerable<string> KeyFiles =>
        new[] { ConfigSigningKey, Tokens }.Where(File.Exists)
            .Concat(Directory.Exists(Secrets) ? Directory.EnumerateFiles(Secrets, "*.txt", SearchOption.AllDirectories) : [])
            .Concat(Directory.Exists(Viewers) ? Directory.EnumerateFiles(Viewers, "*.json") : []);
    public string[] Folders => [Secrets, Keys, Tls, Config, Inbox, Data, Gatherers, Viewers];

    /// <summary>True when the folder holds a deployment and nothing else, so its own permissions can be changed too. Never for a source tree or a drive.</summary>
    public bool IsDedicated => Path.GetPathRoot(Dir) != Dir && Directory.EnumerateFileSystemEntries(Dir).All(e =>
        Folders.Contains(e, StringComparer.OrdinalIgnoreCase) || Path.GetFileName(e).ToLowerInvariant() is "docker-compose.yml" or "docker-compose.yml.old" or ".env" or "outbox" or "bundles" or "run");
}

internal sealed record DeploymentInfo
{
    public StoreProvider Provider { get; init; }
    public string Mode { get; init; } = "docker";
    public List<string> PublicHosts { get; init; } = [];
    public int Port { get; init; } = 8443;
    /// <summary>The viewer port given to setup, or null when it follows from the intake's port.</summary>
    public int? GuiPort { get; init; }
    public List<string> DnsSuffixes { get; init; } = [];
    /// <summary>Where logs go besides the console: one of <see cref="SeqChoice"/>. Null in a deployment made before there was a choice.</summary>
    public string? Seq { get; init; }
    /// <summary>The Seq port given to setup, or null when it follows from the other two.</summary>
    public int? SeqPort { get; init; }
    /// <summary>The API port given to setup, or null when it follows from the others.</summary>
    public int? ApiPort { get; init; }
    public DateTimeOffset CreatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

internal static class SeqChoice
{
    /// <summary>The Seq that Compose runs beside the intake.</summary>
    public const string Docker = "docker";
    /// <summary>A Seq that runs somewhere else.</summary>
    public const string External = "external";
    public const string None = "none";
}

internal static class Setup
{
    /// <param name="PublicTime">True: the public time servers, unless there is a time server already. False: none. Null: as it was.</param>
    public sealed record Options(string Dir, StoreProvider? Provider, string? SqlServerConnectionFile, IReadOnlyList<string> PublicHosts, int Port,
        string Mode, IReadOnlyList<string> DnsSuffixes, bool Force, string? PostgresConnectionFile = null, int? GuiPort = null,
        string? Seq = null, int? SeqPort = null, string? SeqUrl = null, string? SeqApiKeyFile = null, bool? PublicTime = null, int? ApiPort = null)
    {
        /// <summary>The port people open the web viewer on.</summary>
        public int ViewerPort => GuiPort ?? (Mode == "docker" ? IntakeConfig.DockerGuiPortBeside(Port, SeqPort) : IntakeConfig.GuiPortBeside(Port));
        /// <summary>With Docker, Seq comes along unless something else was chosen.</summary>
        public bool HasOwnSeq => (Seq ?? (Mode == "docker" ? SeqChoice.Docker : SeqChoice.None)) == SeqChoice.Docker;
        /// <summary>The port people open the bundled Seq on.</summary>
        public int LogPort => SeqPort ?? IntakeConfig.DockerSeqPortBeside(Port, ViewerPort);
        /// <summary>The port viewers on this computer reach the API on.</summary>
        public int ViewersPort => ApiPort ?? (Mode == "docker" ? IntakeConfig.DockerApiPortBeside(Port, ViewerPort, HasOwnSeq ? LogPort : null) : IntakeConfig.ApiPortBeside(Port, ViewerPort));
    }

    public static int Run(Options o)
    {
        var d = new Deployment(o.Dir);
        var provider = o.Provider ?? StoreProvider.Sqlite;
        if (o.Mode is not ("docker" or "local")) throw new ArgumentException("--mode must be docker or local.");
        if (o.Port is < 1 or > 65535 || o.ViewerPort is < 1 or > 65535) throw new ArgumentException("Ports go from 1 to 65535.");
        if (o.ViewerPort == o.Port) throw new ArgumentException($"The web viewer and the intake can't both use port {o.Port}. Give one of them another: --port or --gui-port.");
        if (o.HasOwnSeq)
        {
            if (o.Mode != "docker") throw new ArgumentException("rekey only runs its own Seq with --mode docker. For a Seq you already have: --seq-url.");
            if (o.LogPort is < 1 or > 65535) throw new ArgumentException("Ports go from 1 to 65535.");
            if (o.LogPort == o.Port || o.LogPort == o.ViewerPort) throw new ArgumentException($"Seq can't use port {o.LogPort} too: the {(o.LogPort == o.Port ? "intake" : "web viewer")} has it. Give one of them another: --port, --gui-port or --seq-port.");
        }
        if (o.ViewersPort is < 1 or > 65535) throw new ArgumentException("Ports go from 1 to 65535.");
        if (o.ViewersPort == o.Port || o.ViewersPort == o.ViewerPort || o.HasOwnSeq && o.ViewersPort == o.LogPort)
            throw new ArgumentException($"The API can't use port {o.ViewersPort} too: the {(o.ViewersPort == o.Port ? "intake" : o.ViewersPort == o.ViewerPort ? "web viewer" : "log viewer")} has it. Give one of them another: --port, --gui-port, --seq-port or --api-port.");
        if (o.SeqUrl is not null)
        {
            SeqLogs.CheckUrl(o.SeqUrl);
            var seqHost = new Uri(o.SeqUrl).IdnHost;
            if (o.Mode == "docker" && (seqHost == "localhost" || IPAddress.TryParse(seqHost, out var ip) && IPAddress.IsLoopback(ip)))
                throw new ArgumentException("In a container, localhost is the container itself. Give --seq-url this computer's name or network address.");
            PrivateNetwork.CheckHostAsync(seqHost).GetAwaiter().GetResult();
        }
        if (provider == StoreProvider.SqlServer && o.SqlServerConnectionFile is null && !File.Exists(d.Secret("db_connection")) && Console.IsInputRedirected)
            throw new ArgumentException("SQL Server needs --sqlserver-connection-file (a file holding the connection string).");

        foreach (var dir in new[] { d.Dir, d.Keys, d.Tls, d.Config, d.Inbox, d.Data, d.Gatherers, d.Viewers }) Directory.CreateDirectory(dir);
        Directory.CreateDirectory(d.Secrets);
        // Before any key is written.
        if (OperatingSystem.IsWindows()) LockFolders(d, []);
        else foreach (var dir in new[] { d.Secrets, d.Keys, d.Tls, d.Viewers }) Restrict(dir, directory: true);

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
            return LockedFile.Read(path);
        }

        // Never regenerate db_key and key_password on --force: they unlock existing data.
        EnsureSecret("db_key", RandomSecret);
        var keyPassword = EnsureSecret("key_password", RandomSecret);
        var tlsPassword = EnsureSecret("tls_password", RandomSecret);
        EnsureSecret("receipt_key", RandomSecret);

        // On its own like Seq's, so PostgreSQL's container gets this and no other secret. Kept with --force too: the database has it in its data, where setup can't change it.
        string PostgresPassword(string name = "password.txt")
        {
            var path = Path.Combine(d.Secrets, "postgres", name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            Restrict(Path.GetDirectoryName(path)!, directory: true);
            if (!File.Exists(path))
            {
                var earlier = d.Secret("postgres_password"); // where it was before it got its own folder
                File.WriteAllText(path, name == "password.txt" && File.Exists(earlier) ? File.ReadAllText(earlier).Trim() : RandomSecret());
                Restrict(path);
                created.Add($"secrets/postgres/{name}");
            }
            return LockedFile.Read(path);
        }

        var ownSeqFolder = Path.Combine(d.Secrets, "seq"); // on its own, so Seq's container gets these and no other secret
        var seqAdminFolder = Path.Combine(d.Secrets, "seq-admin"); // only for the container that sets Seq up
        void EnsureSeqSecret(string name, Func<string> make, string? folder = null)
        {
            folder ??= ownSeqFolder;
            var path = Path.Combine(folder, name + ".txt");
            Directory.CreateDirectory(folder);
            Restrict(folder, directory: true);
            if (File.Exists(path)) return; // also with --force: Seq has them in its data, where setup can't change them
            File.WriteAllText(path, make());
            Restrict(path);
            created.Add($"secrets/{Path.GetFileName(folder)}/{name}.txt");
        }
        if (o.HasOwnSeq)
        {
            EnsureSeqSecret("admin_password", RandomSecret);
            static string NewKey() => RandomNumberGenerator.GetString("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", 40);
            EnsureSeqSecret("api_key", NewKey);
            EnsureSeqSecret("management_key", NewKey, seqAdminFolder);
        }
        if (o.SeqUrl is not null)
        {
            var path = Path.Combine(ownSeqFolder, "external_api_key.txt");
            File.Delete(Directory.Exists(ownSeqFolder) ? path : d.Secret("none")); // the key of an earlier address
            if (o.SeqApiKeyFile is not null) EnsureSeqSecret("external_api_key", () => File.ReadAllText(o.SeqApiKeyFile).Trim());
        }

        if (o.Mode == "docker") foreach (var f in new[] { ownSeqFolder, seqAdminFolder }) { Directory.CreateDirectory(f); Restrict(f, directory: true); } // compose mounts them, with or without Seq

        if (o.Mode == "docker")
        {
            var folder = Path.Combine(d.Secrets, ServiceKeys.Folder); // each of those containers gets its own key and no other secret
            Directory.CreateDirectory(folder);
            Restrict(folder, directory: true);
            foreach (var service in ServiceKeys.All) EnsureSecret($"{ServiceKeys.Folder}/{service}", RandomSecret);
        }

        // Run again without a connection file: keep the one given before.
        var keepConnection = !o.Force && o.PostgresConnectionFile is null && provider == StoreProvider.Postgres && File.Exists(d.Secret("db_connection"))
            && SetupDefaults.Before(d) is { } was && (was.Provider, was.Mode) == (provider, o.Mode);
        var dbConnection = provider switch
        {
            _ when keepConnection => LockedFile.Read(d.Secret("db_connection")),
            StoreProvider.Sqlite => o.Mode == "docker" ? "/data/findings.db" : Path.Combine(d.Data, "findings.db"),
            StoreProvider.Postgres when o.PostgresConnectionFile is not null => File.ReadAllText(o.PostgresConnectionFile).Trim(),
            StoreProvider.Postgres => o.Mode == "docker"
                ? $"Host={IntakeConfig.DockerDatabaseHost};Database=rekey;Username=rekey;Password={PostgresPassword()};Gss Encryption Mode=Disable"
                : $"Host=localhost;Database=rekey;Username=rekey;Password={PostgresPassword()};Gss Encryption Mode=Disable",
            _ => o.SqlServerConnectionFile is not null ? File.ReadAllText(o.SqlServerConnectionFile).Trim()
                : File.Exists(d.Secret("db_connection")) ? LockedFile.Read(d.Secret("db_connection"))
                : Secrets.Prompt("SQL Server connection string: "),
        };
        File.WriteAllText(d.Secret("db_connection"), dbConnection);
        Restrict(d.Secret("db_connection"));
        // Also when the connection was kept from before.
        var ownPostgres = o.Mode == "docker" && DatabaseLogin.IsOwn(provider, dbConnection);
        if (ownPostgres) { PostgresPassword(); PostgresPassword(DatabaseLogin.PasswordFile); }
        if (o.Mode == "docker") // the API has its own container there, and with our own PostgreSQL its own login
        {
            File.WriteAllText(d.Secret("api_db_connection"), !ownPostgres ? dbConnection
                : new Npgsql.NpgsqlConnectionStringBuilder(dbConnection) { Username = DatabaseLogin.ApiUser, Password = PostgresPassword(DatabaseLogin.ApiPasswordFile) }.ToString());
            Restrict(d.Secret("api_db_connection"));
        }

        // Bundle key pair.
        string keyId;
        if (!File.Exists(d.PrivateKey))
        {
            var pair = BundleKeys.Generate(keyPassword);
            File.WriteAllText(d.PublicKey, pair.PublicKeyPem);
            File.WriteAllText(d.PrivateKey, pair.PrivateKeyPem);
            Restrict(d.PrivateKey);
            keyId = pair.KeyId;
            created.Add("keys/rekey.pub.pem, keys/rekey.key.pem");
        }
        else
        {
            using var pub = BundleKeys.LoadPublic(File.ReadAllText(d.PublicKey));
            keyId = BundleKeys.KeyId(pub);
        }

        if (!File.Exists(d.ConfigSigningKey)) created.Add("keys/config-signing.key.pem");
        string signingId;
        using (var signing = ConfigSigningKey(d)) signingId = SignedConfig.KeyId(signing);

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

        if (EnsureApiCertificate(d, o.Force)) created.Add("tls/api.pfx");

        var docker = o.Mode == "docker";
        string P(string container, string host) => docker ? container : host;
        var before = File.Exists(d.IntakeConfig) ? IntakeConfig.Load(d.IntakeConfig) : null;
        var fresh = new IntakeConfig
        {
            Provider = provider,
            Database = "file:" + P("/run/secrets/db_connection.txt", d.Secret("db_connection")),
            ApiDatabase = o.Mode == "docker" ? "file:/run/secrets/api_db_connection.txt" : null,
            DatabaseKeyFile = P("/run/secrets/db_key.txt", d.Secret("db_key")),
            PrivateKey = P("/keys/rekey.key.pem", d.PrivateKey),
            PrivateKeyPasswordFile = P("/run/secrets/key_password.txt", d.Secret("key_password")),
            PublicKey = P("/keys/rekey.pub.pem", d.PublicKey),
            Inbox = P("/inbox", d.Inbox),
            Port = docker ? 8443 : o.Port, GuiPort = docker ? IntakeConfig.DefaultGuiPort : o.ViewerPort,
            ApiPort = docker ? IntakeConfig.DefaultApiPort : o.ViewersPort, ApiLocalPort = docker ? o.ViewersPort : null,
            ApiCertificate = P("/tls/api.pfx", d.ApiCertificate), ApiCertificatePasswordFile = P("/run/secrets/api_tls_password.txt", d.Secret("api_tls_password")),
            TlsCertificate = P("/tls/intake.pfx", d.Certificate),
            TlsCertificatePasswordFile = P("/run/secrets/tls_password.txt", d.Secret("tls_password")),
            UploadTokensFile = P("/config/upload-tokens.json", d.Tokens), ReceiptKeyFile = P("/run/secrets/receipt_key.txt", d.Secret("receipt_key")),
            SetUpBy = before?.SetUpBy ?? Rekey.Core.Metadata.RunBy.Current,
        };
        fresh = WithSeq(fresh, before);
        // Everything setup doesn't decide (size limit, automatic linking, ...) stays as it was.
        var saved = before is null ? fresh : before with
        {
            Provider = fresh.Provider, Database = fresh.Database, ApiDatabase = fresh.ApiDatabase, DatabaseKeyFile = fresh.DatabaseKeyFile, PrivateKey = fresh.PrivateKey,
            PrivateKeyPasswordFile = fresh.PrivateKeyPasswordFile, PublicKey = fresh.PublicKey, Inbox = fresh.Inbox, Port = fresh.Port, GuiPort = fresh.GuiPort, ApiPort = fresh.ApiPort, ApiLocalPort = fresh.ApiLocalPort,
            ApiCertificate = fresh.ApiCertificate, ApiCertificatePasswordFile = fresh.ApiCertificatePasswordFile,
            TlsCertificate = fresh.TlsCertificate, TlsCertificatePasswordFile = fresh.TlsCertificatePasswordFile, UploadTokensFile = fresh.UploadTokensFile, ReceiptKeyFile = fresh.ReceiptKeyFile,
            SetUpBy = fresh.SetUpBy, SeqUrl = fresh.SeqUrl, SeqLocalUrl = fresh.SeqLocalUrl, SeqApiKeyFile = fresh.SeqApiKeyFile,
        };
        if (o.PublicTime == false) saved = saved with { TimestampUrl = null, TimestampCertificates = [] };
        else if (o.PublicTime == true && saved.TimestampUrl is null)
            saved = saved with { TimestampUrl = PublicTimeServers.Setting, TimestampCertificates = [.. saved.TimestampCertificates.Append(PublicTimeServers.Setting).Distinct()] };
        saved.Save(d.IntakeConfig);

        IntakeConfig WithSeq(IntakeConfig c, IntakeConfig? was)
        {
            string Key(string name) => P($"/run/secrets/seq/{name}.txt", Path.Combine(ownSeqFolder, name + ".txt"));
            if (o.HasOwnSeq) return c with { SeqUrl = IntakeConfig.DockerSeqUrl, SeqLocalUrl = $"http://localhost:{o.LogPort}", SeqApiKeyFile = Key("api_key") };
            if (o.SeqUrl is not null) return c with { SeqUrl = o.SeqUrl, SeqApiKeyFile = o.SeqApiKeyFile is null ? null : Key("external_api_key") };
            return o.Seq == SeqChoice.None || was?.SeqUrl == IntakeConfig.DockerSeqUrl ? c : c with { SeqUrl = was?.SeqUrl, SeqLocalUrl = was?.SeqLocalUrl, SeqApiKeyFile = was?.SeqApiKeyFile };
        }
        if (!File.Exists(d.Tokens)) UploadToken.Save(d.Tokens, []);
        Viewers.Ensure(d, Viewers.Desktop, Viewers.UrlOf(saved));
        if (docker)
        {
            Viewers.Ensure(d, Viewers.Web, Viewers.UrlOf(saved));
            PrivateFolder(Path.Combine(d.Dir, "run")); // the web viewer's link, for 'get-viewer' in the intake
        }

        if (docker)
        {
            var compose = Path.Combine(d.Dir, "docker-compose.yml");
            var inVolume = InVolume;
            using var res = new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("docker-compose.yml")!);
            var current = ComposeForFolder(res.ReadToEnd().ReplaceLineEndings("\n"));
            if (!inVolume && (!File.Exists(compose) || File.ReadAllText(compose).ReplaceLineEndings("\n") != current))
            {
                // The config written above fits this version of the file.
                if (File.Exists(compose)) { File.Move(compose, compose + ".old", overwrite: true); Console.WriteLine("docker-compose.yml was replaced by this version's; yours is kept as docker-compose.yml.old."); }
                File.WriteAllText(compose, current);
                created.Add("docker-compose.yml");
            }
            var env = new List<string> { $"INTAKE_PORT={o.Port}", $"GUI_PORT={o.ViewerPort}", $"API_PORT={o.ViewersPort}", "INTAKE_GUI=web", $"SEQ_PORT={o.LogPort}", $"SEQ_REPLICAS={(o.HasOwnSeq ? 1 : 0)}", $"DB_REPLICAS={(ownPostgres ? 1 : 0)}" };
            if (ownPostgres && !inVolume) env.Add("DB_VOLUME_EXTERNAL=true"); // 'down -v' in this folder never deletes the findings
            if (!OperatingSystem.IsWindows())
            {
                env.Add($"REKEY_UID={GetId("-u")}");
                env.Add($"REKEY_GID={GetId("-g")}");
            }
            // Lines somebody added, and whether the web viewer is on, stay.
            var envFile = Path.Combine(d.Dir, ".env");
            static string Name(string line) => line.Split('=')[0].Trim();
            var old = File.Exists(envFile) ? File.ReadAllLines(envFile).Where(l => l.Contains('=')).ToList() : [];
            if (old.LastOrDefault(l => Name(l) == "INTAKE_GUI") is { } gui) env[env.IndexOf("INTAKE_GUI=web")] = gui;
            env.AddRange(old.Where(l => Name(l) is not ("COMPOSE_PROFILES" or "REKEY_DIR") && env.All(e => Name(e) != Name(l))));
            File.WriteAllText(envFile, string.Join('\n', env) + "\n");
        }

        // Last, because it marks the deployment as complete: an interrupted setup is done again.
        File.WriteAllText(d.Info, JsonSerializer.Serialize(new DeploymentInfo
        {
            Provider = provider, Mode = o.Mode, PublicHosts = hosts, Port = o.Port, GuiPort = o.GuiPort, DnsSuffixes = o.DnsSuffixes.ToList(),
            Seq = o.Seq ?? (docker ? SeqChoice.Docker : null), SeqPort = o.SeqPort, ApiPort = o.ApiPort,
        }, IntakeConfig.Json));


        Console.WriteLine($"Deployment ready in {(InVolume && docker ? "the Docker volume" : d.Dir)}");
        Console.WriteLine($"  Database:        {provider}{(provider == StoreProvider.Sqlite ? " (SQLCipher file)" : "")}; hashes of secrets also encrypted by rekey");
        if (ownPostgres) Console.WriteLine("                   PostgreSQL runs in Docker; it has no port on this computer");
        Console.WriteLine($"  Bundle key id:   {keyId}");
        Console.WriteLine($"  Config key id:   {signingId}  (a rekey-scan with its config built in must show this id when it starts)");
        Console.WriteLine($"  Intake TLS:      {string.Join(", ", hosts)} port {o.Port}, certificate sha256 {certHash}");
        Console.WriteLine($"  Web viewer:      port {o.ViewerPort}, on this computer only");
        Console.WriteLine($"  API:             port {o.ViewersPort}, on this computer only; the desktop viewer's config for it is viewers/{Viewers.Desktop}.json");
        if (o.HasOwnSeq) Console.WriteLine($"  Log viewer:      Seq on port {o.LogPort}, on this computer only; user {SeqKey.User}, which can only read; password in secrets/seq/admin_password.txt");
        else if (IntakeConfig.Load(d.IntakeConfig).SeqUrl is { } logs) Console.WriteLine($"  Logs also go to: {logs}");
        Console.WriteLine("  Time server:     " + (saved.TimestampUrl switch
        {
            null => "none, so the dates of bundles carried by hand are not confirmed (see 'rekey timestamp')",
            PublicTimeServers.Setting => $"the first of {string.Join(", ", PublicTimeServers.Servers.Select(s => s.Name))} that answers, on the internet. They get hashes only, but see your network's\n                   public address and when you scan. To turn it off: rekey setup --no-timestamp --dir {d.Dir}",
            var own => own,
        }));
        if (created.Count > 0) Console.WriteLine($"  Created:         {string.Join("; ", created)}");
        Console.WriteLine();
        Console.WriteLine("Next:");
        if (docker)
        {
            if (ownPostgres && !InVolume) Console.WriteLine("  docker volume create rekey_pgdata     (once, if it isn't there; 'compose down -v' in this folder never deletes it)");
            Console.WriteLine("  docker compose up -d                    (starts the intake" + (ownPostgres ? " and PostgreSQL" : "") + ")");
            Console.WriteLine("  docker compose exec intake get-viewer  (shows a link to the web viewer; each works once)");
        }
        else
        {
            if (provider == StoreProvider.Postgres && o.PostgresConnectionFile is null)
                Console.WriteLine("  Create PostgreSQL database 'rekey' and user 'rekey' with the password in secrets/postgres/password.txt (or rerun with --postgres-connection-file).");
            if (GathererBuilder.Alone)
            {
                Console.WriteLine($"  docker run -d --name rekey -p {o.Port}:{o.Port} -p 127.0.0.1:{o.ViewerPort}:{o.ViewerPort} -p 127.0.0.1:{o.ViewersPort}:{o.ViewersPort} -v <this volume>:/deploy <this image>");
                Console.WriteLine("  docker exec rekey get-viewer          (shows a link to the web viewer; each works once)");
            }
            else Console.WriteLine($"  rekey serve --config {d.IntakeConfig}          (runs while the window is open; prints how gatherers connect)");
        }
        if (InVolume && docker) Console.WriteLine("  docker compose cp api:/gatherers/default .    (gets the gatherer that was made, to copy to a server)");
        else Console.WriteLine($"  rekey gatherer-config --dir {o.Dir} --name <batch>    (makes gatherers/<batch>.json for rekey-scan --config)");
        Console.WriteLine($"  {(InVolume && docker ? "docker compose exec intake rekey hosts add <name> ..." : $"rekey hosts add <name> ... --dir {o.Dir}")}    (once the intake runs: the computers you expect results from; bundles from others are held)");
        Console.WriteLine();
        Console.WriteLine($"BACK UP {(InVolume && docker ? "the volume with the keys (see 'Backup and restore' in docs/docker.md)" : $"{d.Secrets} and {d.Keys}")} somewhere off this machine. Without db_key, key_password and the private key, nothing can be decrypted.");
        return 0;
    }

    /// <summary>Set by docker-compose.yml: the deployment is a Docker volume, and the compose file is somewhere on the computer around it.</summary>
    internal static bool InVolume => Environment.GetEnvironmentVariable("REKEY_IN_VOLUME") == "1";

    /// <summary>docker-compose.yml keeps the deployment in a volume. In a deployment folder, the same file with that folder's own parts instead.</summary>
    internal static string ComposeForFolder(string compose)
    {
        compose = System.Text.RegularExpressions.Regex.Replace(compose,
            @"- \{ type: volume, source: config, target: (?<target>[^,]+), (?<ro>read_only: true, )?volume: \{ (subpath: (?<part>[^,]+), )?nocopy: true \} \}",
            m => $"- ./{m.Groups["part"].Value.Trim('"')}:{m.Groups["target"].Value}{(m.Groups["ro"].Success ? ":ro" : "")}");
        return System.Text.RegularExpressions.Regex.Replace(compose, @"(?m)^(  config: \{\}.*|      REKEY_IN_VOLUME: .*)\n", "");
    }

    public static int GathererConfigCommand(string dir, string name, string? url, string? outPath, bool offline, IReadOnlyList<string>? folders = null)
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
            PrivateNetwork.CheckHostAsync(u.IdnHost).GetAwaiter().GetResult();
            certHash = File.ReadAllText(d.CertificateHash).Trim();
            token = UploadToken.NewToken();
            var tokens = UploadToken.Load(d.Tokens);
            if (tokens.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && t.RevokedAtUtc is null))
                throw new ArgumentException($"A live token named '{name}' exists. Pick another --name or 'rekey token revoke {name}'.");
            tokens.Add(new UploadToken { Name = name, Sha256 = UploadToken.Hash(token) });
            UploadToken.Save(d.Tokens, tokens);
        }

        var cfg = new GathererConfig
        {
            Name = name, CreatedBy = Rekey.Core.Metadata.RunBy.Current, IntakeUrl = intakeUrl, UploadToken = token, ServerCertificateSha256 = certHash,
            PublicKeyPem = pem, KeyId = BundleKeys.KeyId(pub), DnsSuffixes = info.DnsSuffixes,
            TimestampUrl = IntakeConfig.Load(d.IntakeConfig).TimestampUrl, Folders = [.. folders ?? SavedFolders(d) ?? []],
        };
        outPath ??= Path.Combine(d.Gatherers, $"{name}.json");
        File.WriteAllText(outPath, cfg.ToJson());
        if (!OperatingSystem.IsWindows()) Restrict(outPath);
        else if (!Path.GetFullPath(outPath).StartsWith(d.Gatherers + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) FolderAccess.LockFile(outPath);
        Console.WriteLine($"Wrote {Path.GetFullPath(outPath)}");
        Console.WriteLine(offline
            ? "  Offline config: bundles are written locally; carry them to the intake inbox."
            : $"  Uploads to {intakeUrl} with token '{name}' (upload only; revoke with 'rekey token revoke {name}').");
        Console.WriteLine($"  Run on a target:  rekey-scan --config {Path.GetFileName(outPath)} [--root <path>]");
        Console.WriteLine("  It holds the public key and an upload token only: it cannot read any bundle or the database.");
        return 0;
    }

    /// <summary>'rekey sign-config': signs gatherers/&lt;name&gt;.json for a rekey-scan with its config built in ('rekey build-gatherer').</summary>
    public static int SignConfig(string dir, string name)
    {
        var d = Existing(dir);
        var target = Path.Combine(d.Gatherers, $"{name}.signed.json");
        WritePrivate(target, Signed(d, name));
        Console.WriteLine($"Signed {target}");
        return 0;
    }

    internal static void WritePrivate(string file, string text)
    {
        File.WriteAllText(file, text);
        if (!OperatingSystem.IsWindows()) Restrict(file); // Windows: from its folder
    }

    /// <summary>gatherers/&lt;name&gt;.json, signed. Shows the id of the key.</summary>
    internal static string Signed(Deployment d, string name)
    {
        var source = Path.Combine(d.Gatherers, $"{name}.json");
        if (!File.Exists(source)) throw new FileNotFoundException($"There is no gatherer config named '{name}'. Make it first: rekey gatherer-config --dir {d.Dir} --name {name}", source);
        var json = File.ReadAllText(source);
        GathererConfig.Parse(json, source);

        using var key = ConfigSigningKey(d);
        Console.WriteLine($"  Config key id:   {SignedConfig.KeyId(key)}");
        return SignedConfig.Sign(json, key);
    }

    /// <summary>The deployment's key for signing gatherer configs and the list of extra analyzers, made once. Its id stays the same however often rekey-scan is rebuilt.</summary>
    internal static ECDsa ConfigSigningKey(Deployment d)
    {
        Directory.CreateDirectory(d.Keys);
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (File.Exists(d.ConfigSigningKey)) key.ImportFromPem(LockedFile.Read(d.ConfigSigningKey));
        else
        {
            File.WriteAllText(d.ConfigSigningKey, key.ExportPkcs8PrivateKeyPem());
            if (!OperatingSystem.IsWindows()) Restrict(d.ConfigSigningKey);
        }
        var pem = key.ExportSubjectPublicKeyInfoPem(); // only written when needed: the keys are read-only for the intake in Docker
        if (!File.Exists(d.ConfigSigningPublicKey) || File.ReadAllText(d.ConfigSigningPublicKey) != pem) File.WriteAllText(d.ConfigSigningPublicKey, pem);
        return key;
    }

    internal static Deployment Existing(string dir)
    {
        var d = new Deployment(dir);
        return File.Exists(d.Info) ? d : throw new FileNotFoundException($"{d.Dir} is not a rekey setup folder. Add --dir with the folder you gave 'rekey setup', or run 'rekey setup' first.", d.Info);
    }

    /// <summary>'rekey protect': locks a deployment made before setup did this, or adds an account that runs the intake.</summary>
    public static int Protect(string dir, IReadOnlyList<string> allow)
    {
        if (!OperatingSystem.IsWindows()) { Console.WriteLine("Nothing to do: on Linux and macOS setup sets these permissions itself."); return 0; }
        var d = Existing(dir);
        LockFolders(d, allow.Select(FolderAccess.Account).ToList());
        if (OpenFolders(d) is { Count: > 0 } open) { Console.Error.WriteLine($"Still open: {string.Join("; ", open)}"); return 1; }
        Console.WriteLine($"Locked {d.Dir}{(d.IsDedicated ? "" : " (its rekey folders; the folder itself also holds other things)")}.");
        Console.WriteLine($"  Can open it: {Environment.UserDomainName}\\{Environment.UserName}, Administrators, SYSTEM{string.Concat(allow.Select(a => ", " + a))}");
        return 0;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void LockFolders(Deployment d, IReadOnlyList<System.Security.Principal.SecurityIdentifier> allow)
    {
        if (d.IsDedicated) FolderAccess.LockFolder(d.Dir, allow);
        foreach (var f in d.Folders.Where(Directory.Exists)) FolderAccess.LockFolder(f, allow);
    }

    /// <summary>The deployment's folders and key files that wide groups can open, for a warning. Empty on other systems.</summary>
    internal static IReadOnlyList<string> OpenFolders(Deployment d)
    {
        if (!OperatingSystem.IsWindows()) return [];
        var result = new List<string>();
        foreach (var p in d.Folders.Where(Directory.Exists).Concat(new[] { d.Secret("db_key"), d.Secret("key_password"), d.PrivateKey, d.IntakeConfig, d.Tokens, d.ApiTokens }.Where(File.Exists)))
            if (FolderAccess.OpenTo(p) is { Count: > 0 } who) result.Add($"{p} ({string.Join(", ", who)})");
        return result;
    }

    /// <param name="api">The viewers' tokens rather than the gatherers'.</param>
    public static int TokenList(string dir, bool api = false)
    {
        var d = Existing(dir);
        var tokens = UploadToken.Load(api ? d.ApiTokens : d.Tokens);
        if (tokens.Count == 0) { Console.WriteLine(api ? $"No API tokens in {d.Dir} yet. 'rekey viewer-config' makes one." : $"No upload tokens in {d.Dir} yet. 'rekey gatherer-config' makes one."); return 0; }
        Output.Table(["NAME", "CREATED", "REVOKED", .. api ? (string[])["EXPIRES", "MAY"] : []],
            tokens.Select(t => (IReadOnlyList<string?>)[t.Name, t.CreatedAtUtc.ToString("u"), t.RevokedAtUtc?.ToString("u") ?? "",
                .. api ? (string[])[t.ExpiresAtUtc is { } until ? until.ToString("u") + (t.IsExpired ? " (expired)" : "") : "never", t.ReadOnly ? "look" : "look and change"] : []]));
        return 0;
    }

    /// <summary>'rekey accept': loads a bundle that was held (unsigned, or from a computer that didn't match) and remembers its computer under its name from now on.</summary>
    public static int Accept(string dir, string bundle)
    {
        var d = Existing(dir);
        var failed = Path.Combine(d.Inbox, "failed");
        var file = File.Exists(bundle) ? Path.GetFullPath(bundle) : HeldBundle(failed, bundle) ?? throw new FileNotFoundException($"No held bundle '{bundle}' in {failed}.");
        var cfg = IntakeConfig.Load(d.IntakeConfig);
        string Host(string p) => IntakeConfigHost.MapPath(d.IntakeConfig, p);
        using var store = OpenStore(d);
        var intake = new Intake(store, () => BundleKeys.LoadPrivate(File.ReadAllText(Host(cfg.PrivateKey)), LockedFile.Read(Host(cfg.PrivateKeyPasswordFile))), () => UploadToken.Load(d.Tokens), cfg.TimestampCertificates,
            Arrival.LookUp, cfg.ReceiptKeyFile is { } key ? Receipt.KeyOf(LockedFile.Read(Host(key))) : null);
        try { Console.WriteLine(intake.IngestFile(file, accept: true)); }
        finally { intake.Dispose(); }
        if (Path.GetDirectoryName(file)!.Equals(failed, StringComparison.OrdinalIgnoreCase))
        {
            Intake.Move(file, Directory.CreateDirectory(Path.Combine(d.Inbox, "processed")).FullName);
            File.Delete(file + ".error.txt");
        }
        Console.WriteLine("Later bundles with that name must come from the same computer.");
        return 0;
    }

    internal static CredentialStore OpenStore(Deployment d)
    {
        var (provider, target, key) = IntakeConfigHost.Resolve(d.IntakeConfig);
        var store = CredentialStore.Open(provider, target, key, createIfMissing: false);
        store.ProjectsFolder = IntakeConfigHost.ProjectsFolder(d.IntakeConfig);
        return store;
    }

    /// <summary>'rekey hosts add': the names, and those in the files ("-": what is piped in). Bundles held for want of them are loaded after all.</summary>
    public static int AllowHosts(string dir, IReadOnlyCollection<string> names, IReadOnlyCollection<string> files)
    {
        var d = Existing(dir);
        var all = names.Concat(files.Select(f => f == "-" ? Console.In.ReadToEnd() : File.ReadAllText(f))).ToList();
        using var store = OpenStore(d);
        var added = store.AddAllowedHosts(all);
        Console.WriteLine($"{added} added.");
        return Listed(d, store);
    }

    /// <summary>'rekey hosts remove'.</summary>
    public static int DisallowHosts(string dir, IReadOnlyCollection<string> names)
    {
        var d = Existing(dir);
        using var store = OpenStore(d);
        foreach (var n in names) Console.WriteLine($"{n}: {(store.RemoveAllowedHost(n) ? "removed" : "not on the list")}");
        return Listed(d, store);
    }

    /// <summary>'rekey hosts allowed'.</summary>
    public static int ShowAllowedHosts(string dir)
    {
        using var store = OpenStore(Existing(dir));
        var list = store.HostsAllowed();
        if (list.Hosts.Count > 0) Output.Table(["ALLOWED", "REPORTED AS", "LAST GATHERED"], list.Hosts.Select(h => (IReadOnlyList<string?>)[h.Name, h.Machine ?? "(waiting)", h.LastSeen]));
        Console.WriteLine(list.Text);
        return 0;
    }

    /// <summary>'rekey folders add'.</summary>
    public static int AddFolders(string dir, IReadOnlyCollection<string> folders, IReadOnlyCollection<string> files)
    {
        var d = Existing(dir);
        var all = folders.Concat(files.Select(f => f == "-" ? Console.In.ReadToEnd() : File.ReadAllText(f))).ToList();
        using var store = OpenStore(d);
        Console.WriteLine($"{store.AddGathererFolders(all)} added.");
        return ListFolders(store);
    }

    /// <summary>'rekey setup-script'.</summary>
    public static int WriteScript(string dir, string? file)
    {
        var d = Existing(dir);
        using var store = OpenStore(d);
        var choices = store.SetupChoices(new GathererMaker(d, IntakeConfig.Load(d.IntakeConfig), null));
        if (file is null) { Console.Write(SetupScript.Write(choices, DateTime.Now)); return 0; }
        File.WriteAllBytes(file, SetupScript.Bytes(choices, DateTime.Now));
        Console.WriteLine($"Written: {Path.GetFullPath(file)}. How to use it is at its top.");
        return 0;
    }

    /// <summary>'rekey folders remove'.</summary>
    public static int RemoveFolders(string dir, IReadOnlyCollection<string> folders)
    {
        using var store = OpenStore(Existing(dir));
        foreach (var f in folders) Console.WriteLine($"{f}: {(store.RemoveGathererFolder(f) ? "removed" : "not on the list")}");
        return ListFolders(store);
    }

    /// <summary>'rekey folders list'.</summary>
    public static int ShowFolders(string dir)
    {
        using var store = OpenStore(Existing(dir));
        return ListFolders(store);
    }

    private static int ListFolders(CredentialStore store)
    {
        var folders = store.GathererFolders();
        if (folders.Count == 0) Console.WriteLine("No folders of your own: gatherers scan the usual places only.");
        else Output.Table(["FOLDER", "ON WINDOWS"], folders.Select(f => (IReadOnlyList<string?>)[f, ExtraFolders.On(f, windows: true) ?? "(not scanned)"]));
        Console.WriteLine("Goes into gatherers when they are built: rekey build-gatherer");
        return 0;
    }

    /// <summary>The folders for a new gatherer. Null when the database can't be read: the config then keeps those it has.</summary>
    internal static IReadOnlyList<string>? SavedFolders(Deployment d)
    {
        try
        {
            using var store = OpenStore(d);
            return store.GathererFolders();
        }
        catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException) { return null; } // 'rekey serve' hasn't made it yet
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.Data.Common.DbException or UnauthorizedAccessException or TimeoutException or System.Security.Cryptography.CryptographicException)
        {
            Console.Error.WriteLine($"WARNING: the list of extra folders couldn't be read from the database, so the gatherer's config keeps the ones it has: {ex.Message}");
            return null;
        }
    }

    /// <summary>Puts the present list in a config that is about to be built in.</summary>
    internal static void UpdateFolders(Deployment d, string name)
    {
        var file = Path.Combine(d.Gatherers, name + ".json");
        if (!File.Exists(file) || SavedFolders(d) is not { } folders) return;
        var old = GathererConfig.Load(file);
        if (!old.Folders.SequenceEqual(folders)) File.WriteAllText(file, (old with { Folders = [.. folders] }).ToJson());
    }

    private static int Listed(Deployment d, CredentialStore store)
    {
        var again = HeldUploads.Retry(d.Inbox, store.AllowedNames());
        if (again > 0) Console.WriteLine($"{again} held upload(s) are back in the inbox; the intake loads them if nothing else is wrong.");
        Console.WriteLine(store.HostsAllowed().Text);
        return 0;
    }

    /// <summary>'rekey timestamp': sets the time server that confirms the date of bundles carried by hand, or shows or removes it.</summary>
    public static async Task<int> Timestamp(string dir, string? url, string? expectedCertificate, bool off, CancellationToken ct, bool usePublic = false)
    {
        var d = Existing(dir);
        var cfg = IntakeConfig.Load(d.IntakeConfig);
        if (off)
        {
            (cfg with { TimestampUrl = null, TimestampCertificates = [] }).Save(d.IntakeConfig);
            Console.WriteLine("Time server removed. Bundles carried by hand no longer need a timestamp. Restart the intake.");
            return 0;
        }
        if (usePublic)
        {
            if (url is not null || expectedCertificate is not null) throw new ArgumentException("--public can't be used with --url or --certificate-sha256.");
            return await PublicTimestamp(d, cfg, ct);
        }
        if (url is null)
        {
            Console.WriteLine(cfg.TimestampUrl is null ? "No time server is set. The dates of bundles carried by hand are not confirmed. Without one of your own, --public uses free ones on the internet." : cfg.TimestampUrl == PublicTimeServers.Setting ? $"Time server: the first of {string.Join(", ", PublicTimeServers.Servers.Select(x => x.Name))} that answers"
                : $"Time server: {cfg.TimestampUrl}");
            foreach (var c in cfg.TimestampCertificates) Console.WriteLine(c == PublicTimeServers.Setting ? "  Trusted: servers vouched for by an authority this computer trusts" : $"  Trusted certificate SHA-256: {c}");
            return 0;
        }

        var stamp = await BundleTimestamp.ProbeAsync(BundleTimestamp.CheckUrl(url), ct);
        Console.WriteLine($"{url} answered.");
        Console.WriteLine($"  Its clock:           {stamp.Time:u} (this computer: {DateTimeOffset.UtcNow:u})");
        Console.WriteLine($"  Certificate:         {PlainText.OneLine(stamp.CertificateName)}, expires {stamp.CertificateExpires:yyyy-MM-dd}");
        Console.WriteLine($"  Certificate SHA-256: {stamp.CertificateSha256}");
        if (expectedCertificate is not null && !expectedCertificate.Replace(":", "").Trim().Equals(stamp.CertificateSha256, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("That is not the certificate you gave. Nothing was changed.");
        (cfg with { TimestampUrl = url, TimestampCertificates = cfg.TimestampCertificates.Append(stamp.CertificateSha256).Distinct(StringComparer.OrdinalIgnoreCase).ToList() }).Save(d.IntakeConfig);
        Console.WriteLine("Saved. Bundles carried by hand now need a timestamp from it, or 'rekey accept'.");
        if (expectedCertificate is null) Console.WriteLine("  Check with whoever runs the time server that this is its certificate.");
        Console.WriteLine("  Restart the intake, and make new gatherer configs: existing ones don't know the time server.");
        return 0;
    }

    private static async Task<int> PublicTimestamp(Deployment d, IntakeConfig cfg, CancellationToken ct)
    {
        var found = await BundleTimestamp.ProbePublicAsync(ct);
        foreach (var (name, stamp, problem) in found)
            Console.WriteLine($"  {name + ":",-12} " + (stamp is null ? $"no answer ({PlainText.OneLine(problem!)})" : stamp.PubliclyTrusted ? $"works, its clock says {stamp.Time:u}" : "answers, but this computer doesn't trust its certificate"));
        if (!found.Any(f => f.Stamp?.PubliclyTrusted == true)) throw new InvalidOperationException("None of the public time servers can be used from here. Nothing was changed.");
        (cfg with { TimestampUrl = PublicTimeServers.Setting, TimestampCertificates = cfg.TimestampCertificates.Append(PublicTimeServers.Setting).Distinct().ToList() }).Save(d.IntakeConfig);
        Console.WriteLine("Saved. Bundles carried by hand now need a timestamp from one of them, or 'rekey accept'.");
        Console.WriteLine("  Each gatherer now asks the first that answers, on the internet, twice per scan. It gets two hashes and sees your network's public address and the time; nothing else leaves your network.");
        Console.WriteLine("  Restart the intake, and make new gatherer configs: existing ones don't know the time servers.");
        return 0;
    }

    /// <summary>Finds a held bundle by the id inside it: one copied in by hand keeps whatever file name it had.</summary>
    private static string? HeldBundle(string failed, string id)
    {
        if (!Guid.TryParse(id, out var wanted) || !Directory.Exists(failed)) return null;
        var found = Directory.EnumerateFiles(failed, "*.credbundle").Where(f => Readable(() => BundleSerializer.ReadHeader(f).BundleId == wanted)).ToList();
        return found.FirstOrDefault(f => Readable(() => BundleSerializer.ReadEnvelope(f).BundleId == wanted)) ?? found.FirstOrDefault(); // a copy that was cut off has the same id

        static bool Readable(Func<bool> read)
        {
            try { return read(); }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException) { return false; }
        }
    }

    public static int TokenRevoke(string dir, string name, bool api = false)
    {
        var d = Existing(dir);
        var file = api ? d.ApiTokens : d.Tokens;
        var tokens = UploadToken.Load(file);
        var hits = tokens.Where(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && t.RevokedAtUtc is null).ToList();
        foreach (var t in hits) t.RevokedAtUtc = DateTimeOffset.UtcNow;
        UploadToken.Save(file, tokens);
        Console.WriteLine(hits.Count == 0 ? $"No live token named '{name}'." : api ? $"Revoked '{name}'. The API refuses it from now on." : $"Revoked '{name}'. The intake refuses bundles signed with it from now on, uploaded or copied into the inbox.");
        return hits.Count == 0 ? 1 : 0;
    }


    internal static (byte[] Pfx, string Sha256) MakeCertificate(IReadOnlyList<string> hosts, string password, string organization = "rekey intake", string container = "intake")
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={hosts[0]}, O={organization}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var h in hosts.Append("localhost").Append(container).Distinct(StringComparer.OrdinalIgnoreCase))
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

    /// <summary>The API's certificate; viewer configs name it by its hash. True when it was made now.</summary>
    internal static bool EnsureApiCertificate(Deployment d, bool again = false)
    {
        if (File.Exists(d.ApiCertificate) && File.Exists(d.ApiCertificateHash) && File.Exists(d.Secret("api_tls_password")) && !again) return false;
        var password = RandomSecret();
        File.WriteAllText(d.Secret("api_tls_password"), password);
        Restrict(d.Secret("api_tls_password"));
        var (pfx, hash) = MakeCertificate(["localhost"], password, "rekey API", IntakeConfig.DockerApiHost);
        File.WriteAllBytes(d.ApiCertificate, pfx);
        Restrict(d.ApiCertificate);
        File.WriteAllText(d.ApiCertificateHash, hash);
        return true;
    }

    /// <summary>One that is made later than the others.</summary>
    internal static void PrivateFolder(string folder)
    {
        if (Directory.Exists(folder)) return;
        Directory.CreateDirectory(folder);
        if (OperatingSystem.IsWindows()) FolderAccess.LockFolder(folder, []);
        else Restrict(folder, directory: true);
    }

    private static string RandomSecret() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(30)).TrimEnd('=').Replace('+', 'x').Replace('/', 'y');

    private static void Restrict(string path, bool directory = false)
    {
        if (OperatingSystem.IsWindows()) return; // follows its folder, locked by LockFolders
        File.SetUnixFileMode(path, directory
            ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            : UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static string GetId(string flag)
    {
        // Compose's setup service is root and says whose files these will be.
        if (GathererBuilder.InContainer && Environment.GetEnvironmentVariable(flag == "-u" ? "REKEY_UID" : "REKEY_GID") is { Length: > 0 } given) return given;
        var id = new System.Diagnostics.ProcessStartInfo(ToolFinder.Find("id") ?? "/usr/bin/id", flag) { RedirectStandardOutput = true };
        return ToolFinder.Run(id, TimeSpan.FromSeconds(10))?.Trim() is { Length: > 0 } found ? found : "1654";
    }
}
