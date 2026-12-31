using Rekey.Core.Bundles;
using Rekey.Core.Transport;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class SetupDefaultsTests
{
    private static Setup.Options Plain(string dir, DeploymentInfo? before = null, Func<int, bool>? usable = null) =>
        SetupDefaults.Options(dir, before, null, null, [], null, null, [], false, null, usable ?? (_ => true));

    [Fact]
    public void Without_options_it_is_sqlite_on_this_computer_on_a_port_that_works()
    {
        var o = Plain("x");
        Assert.Equal((StoreProvider.Sqlite, "local", 8443), (o.Provider, o.Mode, o.Port));
        Assert.Equal(8444, Plain("x", usable: p => p != 8443).Port);
        Assert.Equal(8443, Plain("x", usable: _ => false).Port);
        Assert.Equal(StoreProvider.Postgres, SetupDefaults.Options("x", null, null, null, [], null, null, [], false, "pg.txt", _ => true).Provider);
    }

    [Fact]
    public void Run_again_it_keeps_earlier_choices_unless_told_otherwise()
    {
        var before = new DeploymentInfo { Provider = StoreProvider.Postgres, Mode = "docker", PublicHosts = ["intake.example.test"], Port = 9000, DnsSuffixes = ["example.test"] };
        var o = Plain("x", before, _ => throw new InvalidOperationException("a chosen port is not probed"));
        Assert.Equal((StoreProvider.Postgres, "docker", 9000, "intake.example.test", "example.test"), (o.Provider, o.Mode, o.Port, o.PublicHosts.Single(), o.DnsSuffixes.Single()));
        o = SetupDefaults.Options("x", before, StoreProvider.Sqlite, null, ["b"], 9001, "local", [], false, null);
        Assert.Equal((StoreProvider.Sqlite, "local", 9001, "b"), (o.Provider, o.Mode, o.Port, o.PublicHosts.Single()));
    }

    [Fact]
    public void Docker_gets_its_own_postgres_unless_something_else_was_chosen()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        IntakeConfig Set(StoreProvider? provider = null, string? file = null, int? apiPort = null, bool force = false)
        {
            TestSetup.Make(SetupDefaults.Options(dir.Path, SetupDefaults.Before(d), provider, null, ["localhost"], null, "docker", [], force, file, _ => true, apiPort: apiPort));
            return IntakeConfig.Load(d.IntakeConfig);
        }
        string[] Env() => File.ReadAllLines(dir.File(".env"));
        string Host(bool inContainer) => IntakeConfigHost.Resolve(d.IntakeConfig, inContainer).Target;
        var passwordFile = Path.Combine(d.Secrets, "postgres", "password.txt");

        var cfg = Set();
        var password = File.ReadAllText(passwordFile);
        Assert.Equal((StoreProvider.Postgres, 8546, 8445), (cfg.Provider, cfg.ApiLocalPort, cfg.ApiPortInUse));
        Assert.Contains("DB_REPLICAS=1", Env());
        Assert.Contains("API_PORT=8546", Env());
        Assert.Contains("DB_VOLUME_EXTERNAL=true", Env()); // 'down -v' leaves the findings alone
        Assert.Contains("Host=db;", Host(true));
        Assert.Contains("inside Docker", Assert.Throws<InvalidOperationException>(() => Host(false)).Message); // no port of it is published
        var viewer = ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop));
        Assert.Equal("https://127.0.0.1:8546", viewer.ApiUrl);
        foreach (var f in new[] { d.IntakeConfig, d.Info, dir.File(".env"), dir.File("docker-compose.yml") }) Assert.DoesNotContain(password, File.ReadAllText(f));

        Assert.Equal(9550, Set(apiPort: 9550, force: true).ApiLocalPort);
        Assert.Equal(("https://127.0.0.1:9550", File.ReadAllText(d.ApiCertificateHash).Trim(), viewer.Token), (ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop)).ApiUrl, ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop)).CertificateSha256, ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop)).Token));
        Assert.Equal(9550, Set().ApiLocalPort); // stays
        Assert.Equal(password, File.ReadAllText(passwordFile)); // also with --force: the database keeps the first one
        Assert.Contains("API_PORT=9550", Env());
        Assert.Contains("The API can't use port 8543", Assert.Throws<ArgumentException>(() => Set(apiPort: 8543)).Message);

        File.WriteAllText(dir.File("pg.txt"), "Host=pg.example.test;Username=u;Password=FakePw1");
        for (var i = 0; i < 2; i++) // the second time without the file: the server given before stays
        {
            Set(StoreProvider.Postgres, i == 0 ? dir.File("pg.txt") : null);
            Assert.Contains("DB_REPLICAS=0", Env());
            Assert.Contains("Host=pg.example.test", Host(false));
        }
        cfg = Set(StoreProvider.Sqlite);
        Assert.Equal(StoreProvider.Sqlite, cfg.Provider);
        Assert.Contains("DB_REPLICAS=0", Env());
        Assert.Equal(StoreProvider.Sqlite, Set().Provider); // a deployment with SQLite keeps it
    }

    [Fact]
    public void An_earlier_docker_postgres_keeps_its_password_when_setup_runs_again()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        void Set() => TestSetup.Make(SetupDefaults.Options(dir.Path, SetupDefaults.Before(d), null, null, ["localhost"], null, "docker", [], false, null, _ => true));
        Set();
        // As it was before: the password beside the others, and a Compose profile.
        var password = File.ReadAllText(Path.Combine(d.Secrets, "postgres", "password.txt"));
        Directory.Delete(Path.Combine(d.Secrets, "postgres"), recursive: true);
        File.WriteAllText(d.Secret("postgres_password"), password);
        File.WriteAllText(dir.File(".env"), "INTAKE_PORT=8543\nCOMPOSE_PROFILES=postgres\n");
        Set();
        Assert.Equal(password, File.ReadAllText(Path.Combine(d.Secrets, "postgres", "password.txt")));
        Assert.DoesNotContain(File.ReadAllLines(dir.File(".env")), l => l.StartsWith("COMPOSE_PROFILES"));
        Assert.Contains("DB_REPLICAS=1", File.ReadAllLines(dir.File(".env")));
    }

    [Fact]
    public void A_new_setup_uses_the_public_time_servers_unless_told_not_to()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        IntakeConfig Set(bool noTimestamp = false)
        {
            Assert.Equal(0, TestSetup.Make(SetupDefaults.Options(dir.Path, SetupDefaults.Before(d), null, null, ["localhost"], null, null, [], false, null, _ => true, noTimestamp: noTimestamp)));
            return IntakeConfig.Load(d.IntakeConfig);
        }
        var cfg = Set();
        Assert.Equal((PublicTimeServers.Setting, PublicTimeServers.Setting), (cfg.TimestampUrl, cfg.TimestampCertificates.Single()));
        Setup.GathererConfigCommand(dir.Path, "a", "https://localhost:9000", null, offline: false);
        Assert.Equal(PublicTimeServers.Setting, GathererConfig.Load(Path.Combine(d.Gatherers, "a.json")).TimestampUrl);

        cfg = Set(noTimestamp: true);
        Assert.True(cfg.TimestampUrl is null && cfg.TimestampCertificates.Count == 0);
        Assert.Null(Set().TimestampUrl); // the choice stays

        (cfg with { TimestampUrl = "http://127.0.0.1/tsa", TimestampCertificates = ["ab"] }).Save(d.IntakeConfig);
        cfg = Set();
        Assert.Equal(("http://127.0.0.1/tsa", "ab"), (cfg.TimestampUrl, cfg.TimestampCertificates.Single()));
    }

    [Fact]
    public void Folder_is_never_one_with_other_files_in_it()
    {
        using var dir = new TempDir();
        Assert.Equal(dir.Path, SetupDefaults.Folder(dir.Path));
        File.WriteAllText(dir.File("other.txt"), "x");
        Assert.Equal(Path.Combine(dir.Path, "rekey"), SetupDefaults.Folder(dir.Path));
    }

    [Fact]
    public void Default_config_is_made_once_and_follows_setup_with_the_same_token()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        var file = Path.Combine(d.Gatherers, "default.json");
        var first = new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], 18443, "local", [], false);
        TestSetup.Make(first);
        Assert.Null(SetupDefaults.MakeConfig(d, null));
        var one = GathererConfig.Load(file);

        var before = SetupDefaults.Before(d);
        TestSetup.Make(first with { Port = 18444 });
        Assert.Null(SetupDefaults.MakeConfig(d, before));
        var two = GathererConfig.Load(file);
        Assert.Equal((one.UploadToken, "https://localhost:18444"), (two.UploadToken, two.IntakeUrl));
        Assert.Single(UploadToken.Load(d.Tokens));

        TestSetup.Make(first with { Port = 18445 }); // moved without making a gatherer; the next setup catches up
        Assert.Null(SetupDefaults.MakeConfig(d, SetupDefaults.Before(d)));
        Assert.Equal("https://localhost:18445", GathererConfig.Load(file).IntakeUrl);
        File.WriteAllText(file, (two with { IntakeUrl = "https://proxy.example.test:443" }).ToJson());
        Assert.Null(SetupDefaults.MakeConfig(d, SetupDefaults.Before(d)));
        Assert.Equal("https://proxy.example.test", GathererConfig.Load(file).IntakeUrl!.Replace(":443", "")); // chosen on purpose

        File.Delete(file); // the token is only stored as a hash, so the config can't be made again
        Assert.Contains("token revoke default", SetupDefaults.MakeConfig(d, SetupDefaults.Before(d)));
    }

    [Fact]
    public void Source_is_found_only_from_where_a_build_puts_the_program()
    {
        using var dir = new TempDir();
        void Touch(string f) { var p = Path.Combine(dir.Path, f); Directory.CreateDirectory(Path.GetDirectoryName(p)!); File.WriteAllText(p, ""); }
        Touch("Rekey.slnx");
        Assert.Null(GathererBuilder.FindSource(Path.Combine(dir.Path, "dist", "win-x64"))); // no gatherer project
        Touch("src/Rekey.Gatherer/Rekey.Gatherer.csproj");
        Assert.Equal(dir.Path, GathererBuilder.FindSource(Path.Combine(dir.Path, "dist", "win-x64")));
        Assert.Equal(dir.Path, GathererBuilder.FindSource(Path.Combine(dir.Path, "src", "Rekey.Tool", "bin", "Debug", "net10.0")));
        Assert.Null(GathererBuilder.FindSource(Path.Combine(dir.Path, "tools")));
    }

    [Fact]
    public async Task Build_leftovers_are_removed_once_nothing_holds_them()
    {
        using var dir = new TempDir();
        var folder = Path.Combine(dir.Path, "builtin");
        Directory.CreateDirectory(folder);
        var held = new FileStream(Path.Combine(folder, "a.txt"), FileMode.Create, FileAccess.Write, FileShare.None);
        if (OperatingSystem.IsWindows()) Assert.NotEmpty(GathererBuilder.Remove(folder, attempts: 1)); // elsewhere open files can be deleted
        var release = Task.Run(async () => { await Task.Delay(400); held.Dispose(); });
        Assert.Empty(GathererBuilder.Remove(folder));
        Assert.False(Directory.Exists(folder));
        await release;
    }

    [Fact]
    public void Only_leftovers_that_may_hold_the_token_are_reported()
    {
        if (!OperatingSystem.IsWindows()) return; // elsewhere open files can be deleted
        using var dir = new TempDir();
        List<string> Left(string name, string text)
        {
            var folder = Directory.CreateDirectory(dir.File(Guid.NewGuid().ToString("N"))).FullName;
            File.WriteAllText(Path.Combine(folder, name), text);
            using var held = new FileStream(Path.Combine(folder, name), FileMode.Open, FileAccess.Read, FileShare.Read);
            return GathererBuilder.Remove(folder, attempts: 1);
        }
        Assert.Empty(Left("list.txt", "a.dll"));
        Assert.Single(Left("list.txt", "crt_abc"));
        Assert.Single(Left("rekey-scan.dll", "a"));
    }

    [Fact]
    public void Program_is_the_one_for_the_chosen_system_and_source_copies_leave_out_build_folders()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("rekey-scan.exe"), "");
        Assert.Null(GathererBuilder.ProgramIn(dir.Path, "linux-x64"));
        File.WriteAllText(dir.File("rekey-scan"), "");
        Assert.Equal("rekey-scan", Path.GetFileName(GathererBuilder.ProgramIn(dir.Path, "linux-x64")));
        Assert.Equal("rekey-scan.exe", Path.GetFileName(GathererBuilder.ProgramIn(dir.Path, "win-x64")));

        foreach (var f in new[] { "s/a/x.cs", "s/a/obj/y.cs", "s/bin/z.dll" }) { Directory.CreateDirectory(Path.GetDirectoryName(dir.File(f))!); File.WriteAllText(dir.File(f), ""); }
        GathererBuilder.CopySource(dir.File("s"), dir.File("t"));
        Assert.Equal("x.cs", Path.GetFileName(Assert.Single(Directory.GetFiles(dir.File("t"), "*", SearchOption.AllDirectories))));
    }

    [Fact]
    public void Docker_files_have_what_a_gatherer_build_needs()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Rekey.slnx"))) root = Path.GetDirectoryName(root)!;
        var docker = File.ReadAllText(Path.Combine(root, "Dockerfile"));
        Assert.Contains("FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS intake", docker); // only the builder has the SDK
        Assert.Contains("FROM mcr.microsoft.com/dotnet/sdk:10.0 AS builder", docker);
        Assert.Contains("REKEY_SOURCE=", docker);
        var compose = File.ReadAllText(Path.Combine(root, "docker-compose.yml"));
        // In the source folder everything is in a volume; in a deployment folder the same file uses that folder.
        Assert.Contains("source: config, target: /keys, read_only: true", compose);
        Assert.Contains("target: /config, volume: { subpath: config, nocopy: true } }            # written by commands", compose);
        var folder = Setup.ComposeForFolder(compose.ReplaceLineEndings("\n"));
        Assert.Contains("- ./gatherers:/gatherers", folder);
        Assert.Contains("- ./config:/config ", folder);
        Assert.Contains("- ./keys:/keys:ro", folder);
        Assert.Contains("- ./:/deploy", folder);
        Assert.Contains("- ./secrets/seq:/run/secrets/seq:ro", folder);
        Assert.Contains("- ./gatherers/${GATHER_NAME:-default}.json:/config/gatherer.json:ro", folder);
        foreach (var host in Demo.Hosts) // each of the demo's servers sees its own folder, and setup makes that
        {
            Assert.Contains($"- ./data/demo/{host}:/srv", folder);
            Assert.Contains($"hostname: {host}\n", folder);
            Assert.Contains($"$d/data/demo/{host}", File.ReadAllText(Path.Combine(root, "docker", "first-run.sh")));
        }
        Assert.DoesNotContain("source: config", folder);
        Assert.DoesNotContain("REKEY_IN_VOLUME", folder);
        Assert.Contains("setup: { condition: service_completed_successfully }", compose); // 'up' alone sets up a new deployment
        Assert.DoesNotContain("\nsecrets:", compose.ReplaceLineEndings("\n")); // Compose won't start when a secret file is missing
        Assert.Contains("first-run.sh", docker);
    }

    [Theory]
    [InlineData("site-a", true)]
    [InlineData("..", false)]
    [InlineData("a/b", false)]
    [InlineData("a\\b", false)]
    [InlineData("-x", false)]
    [InlineData("a.signed", false)]
    [InlineData("", false)]
    public void Gatherer_names_are_plain(string name, bool ok) => Assert.Equal(ok, GathererMaker.IsName(name));

    [Fact]
    public void Get_gatherer_uses_the_running_intake_and_keeps_the_token()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        TestSetup.Make(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost", "127.0.0.1", "10.1.2.3", "10.1.2.4"], 18443, "local", [], false));
        // A source that doesn't exist stops it after the config, before any build.
        GathererConfig Get(IntakeConfig running, string cert, string name = "a")
        {
            var made = new GathererMaker(d, running, cert).Make(name, source: dir.File("none"));
            Assert.Null(made.File);
            Assert.Contains("not the rekey source folder", made.Message);
            return GathererConfig.Load(Path.Combine(d.Gatherers, name + ".json"));
        }
        var cfg = IntakeConfig.Load(d.IntakeConfig);
        var one = Get(cfg, new string('a', 64));
        Assert.Equal(("https://10.1.2.3:18443", new string('a', 64), null), (one.IntakeUrl, one.ServerCertificateSha256, one.TimestampUrl)); // not localhost: that is the scanned computer
        var two = Get(cfg with { Port = 19000, TimestampUrl = "http://10.1.2.9/tsa" }, new string('b', 64));
        Assert.Equal(("https://10.1.2.3:19000", new string('b', 64), "http://10.1.2.9/tsa", one.UploadToken), (two.IntakeUrl, two.ServerCertificateSha256, two.TimestampUrl, two.UploadToken));

        Setup.GathererConfigCommand(dir.Path, "other", "https://10.1.2.4:18443", null, offline: false);
        Assert.Equal("https://10.1.2.4:18443", Get(cfg, new string('a', 64), "other").IntakeUrl); // another of this intake's names
        Setup.GathererConfigCommand(dir.Path, "off", null, null, offline: true);
        Assert.Null(Get(cfg, new string('a', 64), "off").IntakeUrl);

        // Both sides say who made them and where. A later setup doesn't take the first one's name away.
        var here = Rekey.Core.Metadata.RunBy.Current;
        Assert.Equal((here, here), (one.CreatedBy, cfg.SetUpBy));
        (cfg with { SetUpBy = here with { User = "first" } }).Save(d.IntakeConfig);
        TestSetup.Make(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost", "127.0.0.1", "10.1.2.3", "10.1.2.4"], 18443, "local", [], false));
        Assert.Equal("first", IntakeConfig.Load(d.IntakeConfig).SetUpBy!.User);

        Assert.Null(new GathererMaker(d, cfg, "").Make("../x", null, null).File);

        // A host name given to the builder is used, remembered for later gatherers, and kept when built again without one.
        var pin = File.ReadAllText(d.CertificateHash).Trim();
        string Sent(string name, string? host)
        {
            new GathererMaker(d, cfg, pin).Make(name, source: dir.File("none"), host: host);
            return GathererConfig.Load(Path.Combine(d.Gatherers, name + ".json")).IntakeUrl!;
        }
        var port = new Uri(new GathererMaker(d, cfg, pin).Address).Port;
        Assert.Equal($"https://10.1.2.3:{port}", Sent("hosted", " 10.1.2.3 "));
        Assert.Contains("10.1.2.3", SetupDefaults.Before(d)!.PublicHosts);
        Assert.Equal($"https://10.1.2.3:{port}", Sent("hosted", ""));
        Assert.Equal($"https://10.1.2.4:{port}", Sent("hosted", "10.1.2.4"));
        foreach (var bad in new[] { "https://10.1.2.3", "10.1.2.3:99", "a b", "0.0.0.0" })
            Assert.Contains("isn't a host name", new GathererMaker(d, cfg, pin).Make("hosted", source: dir.File("none"), host: bad).Message);
        Assert.Null(new GathererMaker(d, cfg, pin).Make("hosted", source: dir.File("none"), host: "8.8.8.8").File); // never the internet
        Assert.Equal($"https://10.1.2.4:{port}", Sent("hosted", null));
        Assert.DoesNotContain("8.8.8.8", SetupDefaults.Before(d)!.PublicHosts);
        Assert.NotNull(new GathererMaker(null, null, null).Unavailable);
    }
}
