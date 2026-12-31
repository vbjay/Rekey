using System.Net;
using System.Net.Sockets;
using Rekey.Core.Analyzers;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Core.Transport;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

[CollectionDefinition("environment", DisableParallelization = true)]
public class EnvironmentCollection;

[Collection("environment")]
public class UserSecretsTests
{
    private const string Id = "7f4c2a10-fake-4c1e-9d2b-0123456789ab";

    /// <summary>What tells where a user's secrets are.</summary>
    private static readonly string Variable = OperatingSystem.IsWindows() ? "APPDATA" : "HOME";

    private static (TempDir Home, TempDir Project, string? OldHome) Arrange()
    {
        var home = new TempDir();
        var oldHome = Environment.GetEnvironmentVariable(Variable);
        Environment.SetEnvironmentVariable(Variable, home.Path);
        var dir = Directory.CreateDirectory(OperatingSystem.IsWindows() ? Path.Combine(home.Path, "Microsoft", "UserSecrets", Id) : Path.Combine(home.Path, ".microsoft", "usersecrets", Id)).FullName;
        File.WriteAllText(Path.Combine(dir, "secrets.json"), "{ \"ConnectionStrings:Dev\": \"Server=devsql;Database=d;User Id=dev;Password=FakeDevPw1\", \"Stripe:SecretKey\": \"sk_test_FAKEUSERSECRET123456\" }");
        var project = new TempDir();
        File.WriteAllText(project.File("App.csproj"), $"<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><UserSecretsId>{Id}</UserSecretsId></PropertyGroup></Project>");
        return (home, project, oldHome);
    }

    [Fact]
    public async Task Project_user_secrets_id_pulls_in_the_profile_secrets_json()
    {
        var (home, project, oldHome) = Arrange();
        try
        {
            var bundle = await new ConfigScanner(TestHelpers.Analyzers())
                .ScanAsync(new ScanOptions { Roots = [project.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
            var stripe = bundle.Findings.Single(f => f.Location == "Stripe:SecretKey");
            Assert.Equal(Id, stripe.Metadata["userSecretsId"]);
            Assert.False(stripe.Metadata.ContainsKey("source"));
            Assert.EndsWith("App.csproj", stripe.Metadata["linkedFrom"]);
            Assert.Contains(bundle.Findings, f => f.Kind == Core.Models.CredentialKind.ConnectionStringPassword && f.Value == "FakeDevPw1");
        }
        finally
        {
            Environment.SetEnvironmentVariable(Variable, oldHome);
            home.Dispose(); project.Dispose();
        }
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Cli_mode_reads_through_dotnet_user_secrets()
    {
        var (home, project, oldHome) = Arrange();
        try
        {
            if (UserSecretsLocator.ReadViaCli(Id, TimeSpan.FromSeconds(60)) is null) return; // no SDK on this machine
            var bundle = await new ConfigScanner(TestHelpers.Analyzers())
                .ScanAsync(new ScanOptions { Roots = [project.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.On });
            var stripe = bundle.Findings.Single(f => f.Location == "Stripe:SecretKey");
            Assert.Equal("dotnet user-secrets CLI", stripe.Metadata["source"]);
            Assert.NotEmpty(bundle.Host.DotnetSdks);

            // Auto: the probe finds this machine's SDK and turns the CLI on.
            var auto = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [project.Path], ResolveDns = false });
            Assert.Equal("dotnet user-secrets CLI", auto.Findings.Single(f => f.Location == "Stripe:SecretKey").Metadata["source"]);
        }
        finally
        {
            Environment.SetEnvironmentVariable(Variable, oldHome);
            home.Dispose(); project.Dispose();
        }
    }

    [Fact]
    public void Unsafe_ids_are_ignored()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("x.csproj"), "<Project><PropertyGroup><UserSecretsId>../../etc</UserSecretsId></PropertyGroup></Project>");
        var opened = new List<string>();
        var findings = new ProjectUserSecretsAnalyzer().Analyze(new FileAnalysisContext
        {
            FilePath = dir.File("x.csproj"), Content = File.ReadAllText(dir.File("x.csproj")),
            ReadLinkedFile = p => { opened.Add(p); return null; },
        }).ToList();
        Assert.Empty(findings);
        Assert.Empty(opened);
    }
}

[Collection("environment"), Trait("Category", "Integration")]
public class IntakeEndToEndTests
{
    [Fact]
    public async Task Setup_gatherer_config_and_upload_end_to_end()
    {
        using var dir = new TempDir();
        var port = TestSetup.FreePort();
        // Not TestSetup: here setup makes its own keys.
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], port, "local", ["corp.example.test"], false));
        Setup.GathererConfigCommand(dir.Path, "batch1", $"https://localhost:{port}", null, offline: false);
        var deploy = new Deployment(dir.Path);
        var config = GathererConfig.Load(Path.Combine(deploy.Gatherers, "batch1.json"));
        Assert.Contains("corp.example.test", config.DnsSuffixes);
        Assert.DoesNotContain(config.UploadToken!, File.ReadAllText(deploy.Tokens)); // only the hash is kept

        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var server = IntakeServer.RunAsync(IntakeConfig.Load(deploy.IntakeConfig) with { ApiPort = TestSetup.FreePort() }, f => File.ReadAllText(f).Trim(), cts.Token);
        await WaitForPort(port, cts.Token);

        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });
        Setup.AllowHosts(dir.Path, [bundle.Host.MachineName, Environment.MachineName], []);
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);
        var bytes = BundleSerializer.Write(bundle, pub, config.UploadToken);

        var ok = await BundleUploader.UploadAsync(config, bytes, "t.credbundle", null, attempts: 1);
        Assert.True(ok.Ok, ok.Message);
        Assert.Equal(202, ok.StatusCode);
        Assert.Equal((BundleState.Loaded, null), await BundleUploader.WaitForResultAsync(config, bundle.BundleId, TimeSpan.FromSeconds(60)));
        Assert.Null((await BundleUploader.WaitForResultAsync(config with { UploadToken = "crt_wrong" }, bundle.BundleId, TimeSpan.Zero)).State);
        Assert.Null((await BundleUploader.WaitForResultAsync(config, Guid.NewGuid(), TimeSpan.Zero)).State);
        Assert.Null(HeldUploads.StateOf(deploy.Inbox, bundle.BundleId, UploadToken.Load(deploy.Tokens)[0] with { Sha256 = new string('0', 64) })); // another sender's bundle

        // Wrong token, wrong pin, wrong key are all refused.
        Assert.Equal(401, (await BundleUploader.UploadAsync(config with { UploadToken = "crt_wrong" }, bytes, "t", null, 1)).StatusCode);
        var badPin = await BundleUploader.UploadAsync(config with { ServerCertificateSha256 = new string('0', 64) }, bytes, "t", null, 1);
        Assert.False(badPin.Ok);
        Assert.Contains("certificate", badPin.Message);
        using var other = BundleKeys.LoadPublic(TestKeys.Pair.PublicKeyPem);
        Assert.Equal(422, (await BundleUploader.UploadAsync(config, BundleSerializer.Write(bundle with { BundleId = Guid.NewGuid() }, other), "t", null, 1)).StatusCode);

        // Uploads are about now, and the encrypted contents can't say something else than the header.
        GatherBundle Forged(string machine, DateTimeOffset at) => bundle with { BundleId = Guid.NewGuid(), GatheredAtUtc = at, Host = bundle.Host with { MachineName = machine } };
        async Task<int> Send(byte[] b) => (await BundleUploader.UploadAsync(config, b, "t", null, 1)).StatusCode;
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(422, await Send(BundleSerializer.Write(Forged(Environment.MachineName, now.AddYears(70)), pub, config.UploadToken)));
        Assert.Equal(422, await Send(BundleSerializer.Write(Forged(Environment.MachineName, now.AddDays(-2)), pub, config.UploadToken)));
        Assert.Equal(422, await Send(BundleSerializer.Write(Forged(Environment.MachineName, now.AddMinutes(-20)), pub, config.UploadToken)));
        var (lyingHost, lyingDate) = (Forged("SQL01", now), Forged(Environment.MachineName, now.AddYears(70)));
        Assert.Equal(202, await Send(BundleSerializer.Write(lyingHost, pub, Environment.MachineName, now, config.UploadToken))); // can't be seen until it is decrypted...
        Assert.Equal(202, await Send(BundleSerializer.Write(lyingDate, pub, Environment.MachineName, now, config.UploadToken)));
        foreach (var id in new[] { lyingHost.BundleId, lyingDate.BundleId }) // ...and is then refused
            while (!File.Exists(Path.Combine(deploy.Inbox, "failed", $"{id}.credbundle.error.txt"))) await Task.Delay(250, cts.Token);

        // Another computer using this one's name is held, whatever its token; a person can accept it.
        while (!File.Exists(Path.Combine(deploy.Inbox, "processed", $"{bundle.BundleId}.credbundle"))) await Task.Delay(250, cts.Token);
        var impostor = Forged(Environment.MachineName, now) with { Findings = [], Host = bundle.Host with { Identity = [MachineIdentity.Item("os", "other")] } };
        Assert.Equal(202, await Send(BundleSerializer.Write(impostor, pub, config.UploadToken)));
        var held = Path.Combine(deploy.Inbox, "failed", $"{impostor.BundleId}.credbundle");
        while (!File.Exists(held + ".error.txt")) await Task.Delay(250, cts.Token);
        Assert.Contains($"rekey accept {impostor.BundleId}", File.ReadAllText(held + ".error.txt"));
        var answer = await BundleUploader.WaitForResultAsync(config, impostor.BundleId, TimeSpan.FromSeconds(30));
        Assert.Equal(BundleState.Held, answer.State);
        Assert.Contains("a different computer", answer.Reason);
        Assert.Equal(0, Setup.Accept(dir.Path, impostor.BundleId.ToString()));
        Assert.False(File.Exists(held) || File.Exists(held + ".error.txt"));

        // 'rekey-scan --resend': what was loaded isn't sent again, the rest is, and the copies here go once the intake has them.
        var left = Directory.CreateDirectory(Path.Combine(dir.Path, "left")).FullName;
        var unsent = Forged(Environment.MachineName, now) with { Findings = [], Host = impostor.Host };
        File.WriteAllBytes(Path.Combine(left, "loaded.credbundle"), bytes);
        File.WriteAllBytes(Path.Combine(left, "unsent.credbundle"), BundleSerializer.Write(unsent, pub, config.UploadToken));
        Assert.Equal(0, await Gatherer.BundleSender.ResendAsync(config, left, keep: false, Serilog.Core.Logger.None, cts.Token));
        Assert.Empty(Directory.GetFiles(left));
        Assert.True(File.Exists(Path.Combine(deploy.Inbox, "processed", $"{unsent.BundleId}.credbundle")));

        // An upload must be signed with the token that sends it.
        Assert.Equal(422, await Send(BundleSerializer.Write(Forged(Environment.MachineName, now), pub)));
        Assert.Equal(422, await Send(BundleSerializer.Write(Forged(Environment.MachineName, now), pub, "crt_other")));

        // A copy put in the inbox by hand is held when it isn't signed.
        var carried = Forged(Environment.MachineName, now) with { Findings = [], Host = impostor.Host };
        File.WriteAllBytes(Path.Combine(deploy.Inbox, "from-usb.credbundle"), BundleSerializer.Write(carried, pub));
        var heldCopy = Path.Combine(deploy.Inbox, "failed", "from-usb.credbundle.error.txt");
        while (!File.Exists(heldCopy)) await Task.Delay(250, cts.Token);
        Assert.Contains("isn't signed", File.ReadAllText(heldCopy));
        File.WriteAllBytes(Path.Combine(deploy.Inbox, "failed", "a-cut-off.credbundle"), File.ReadAllBytes(heldCopy[..^".error.txt".Length])[..^300]); // the first try to copy it
        Assert.Equal(0, Setup.Accept(dir.Path, carried.BundleId.ToString()));
        Assert.True(File.Exists(Path.Combine(deploy.Inbox, "processed", "from-usb.credbundle")) && !File.Exists(heldCopy));
        Assert.Throws<FileNotFoundException>(() => Setup.Accept(dir.Path, Guid.NewGuid().ToString()));

        // Malformed uploads are refused, and one that only shows its fault once decrypted doesn't stop the intake.
        foreach (var broken in new[] { TestHelpers.Header(bytes, "encryptedKey", null), TestHelpers.Header(bytes, "encryptedKey", "not base64!"), TestHelpers.Header(bytes, "host", null), bytes[..^40], bytes[..(bytes.Length / 2)], [.. bytes, 1] })
            Assert.Equal(400, await Send(broken));
        Assert.Equal(422, await Send(TestHelpers.Header(bytes, "bundleId", Guid.NewGuid().ToString()))); // the signature covers it
        var hollow = Forged(Environment.MachineName, now) with { Findings = [null!] };
        Assert.Equal(202, await Send(BundleSerializer.Write(hollow, pub, config.UploadToken)));
        while (!File.Exists(Path.Combine(deploy.Inbox, "failed", $"{hollow.BundleId}.credbundle.error.txt"))) await Task.Delay(250, cts.Token);
        var after = Forged(Environment.MachineName, now) with { Findings = [] };
        Assert.Equal(202, await Send(BundleSerializer.Write(after with { Host = after.Host with { Identity = impostor.Host.Identity } }, pub, config.UploadToken)));
        while (!File.Exists(Path.Combine(deploy.Inbox, "processed", $"{after.BundleId}.credbundle"))) await Task.Delay(250, cts.Token);
        Assert.False(server.IsCompleted);

        // Revoked token is refused from the next upload.
        Assert.Contains("--dir", Assert.Throws<FileNotFoundException>(() => Setup.TokenList(Path.Combine(dir.Path, "elsewhere"))).Message); // not an empty table
        var justBefore = Forged(Environment.MachineName, now) with { Findings = [], Host = impostor.Host };
        Assert.Equal(202, await Send(BundleSerializer.Write(justBefore, pub, config.UploadToken)));
        Setup.TokenRevoke(dir.Path, "batch1");
        while (!File.Exists(Path.Combine(deploy.Inbox, "processed", $"{justBefore.BundleId}.credbundle"))) await Task.Delay(250, cts.Token);
        Assert.Equal(401, (await BundleUploader.UploadAsync(config, bytes, "t", null, 1)).StatusCode);
        // ...and the inbox is no way around that.
        var late = Forged(Environment.MachineName, now) with { Findings = [], Host = impostor.Host };
        File.WriteAllBytes(Path.Combine(deploy.Inbox, "late.credbundle"), BundleSerializer.Write(late, pub, config.UploadToken));
        var lateError = Path.Combine(deploy.Inbox, "failed", "late.credbundle.error.txt");
        while (!File.Exists(lateError)) await Task.Delay(250, cts.Token);
        Assert.Contains("was revoked", File.ReadAllText(lateError));
        Assert.Throws<InvalidDataException>(() => Setup.Accept(dir.Path, late.BundleId.ToString()));

        // The watcher ingests the accepted bundle.
        var processed = Path.Combine(deploy.Inbox, "processed", $"{bundle.BundleId}.credbundle");
        while (!File.Exists(processed) && !cts.IsCancellationRequested) await Task.Delay(250, cts.Token);
        await cts.CancelAsync();
        try { await server; } catch (OperationCanceledException) { }

        using var store = CredentialStore.Open(StoreProvider.Sqlite, File.ReadAllText(deploy.Secret("db_connection")).Trim(), File.ReadAllText(deploy.Secret("db_key")).Trim(), false);
        Assert.Equal(18, store.ListCredentials().Count);
        Assert.StartsWith("Machine key: ", Assert.Single(store.ListGroups()).Label); // all other matches wait for approval
    }

    [Fact]
    public async Task The_local_bundle_is_deleted_once_the_intake_has_loaded_it()
    {
        using var dir = new TempDir();
        var port = TestSetup.FreePort();
        TestSetup.Run(dir.Path, port);
        Setup.GathererConfigCommand(dir.Path, "batch1", $"https://localhost:{port}", null, offline: false);
        var deploy = new Deployment(dir.Path);
        var configFile = Path.Combine(deploy.Gatherers, "batch1.json");
        var config = GathererConfig.Load(configFile);
        File.WriteAllText(dir.File("appsettings.json"), """{ "ApiKey": "q8Zr2Lw0xVn5Tb7Kd3" }""");
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var server = IntakeServer.RunAsync(IntakeConfig.Load(deploy.IntakeConfig) with { ApiPort = TestSetup.FreePort() }, f => File.ReadAllText(f).Trim(), cts.Token);
        await WaitForPort(port, cts.Token);

        async Task<(int Exit, string Output, string[] Left)> Gather(string host, params string[] more)
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var outDir = dir.File("out-" + Guid.NewGuid().ToString("N"));
            using var p = System.Diagnostics.Process.Start(ToolFinder.Dotnet([TestHelpers.GathererDll, "--config", configFile,
                "--root", dir.File("appsettings.json"), "--host-name", host, "--no-dns", "--dotnet-user-secrets", "Off", "--out", Path.Combine(outDir, "x.credbundle"), .. more])!)!;
            var (o, e) = (p.StandardOutput.ReadToEndAsync(limit.Token), p.StandardError.ReadToEndAsync(limit.Token));
            await p.WaitForExitAsync(limit.Token);
            return (p.ExitCode, await o + await e, (Directory.Exists(outDir) ? Directory.GetFiles(outDir) : []).Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal).ToArray());
        }
        string[] both = ["x.credbundle", "x.credbundle.sha256"];
        void Check((int Exit, string Output, string[] Left) run, int exit, string[] left)
        {
            Assert.True(run.Exit == exit, run.Output);
            Assert.Equal(left, run.Left);
        }
        // Nobody is allowed yet: only the computer's name and fingerprint were sent, and nothing was gathered.
        var turnedAway = await Gather("WEB01", "--wait", "0");
        Check(turnedAway, 9, []);
        Assert.Contains("nothing was gathered", turnedAway.Output);
        Assert.DoesNotContain("Findings:", turnedAway.Output);
        await Gather("WEB01", "--wait", "0");
        var card = Assert.Single(HeldUploads.Read(deploy.Inbox).Newest); // one card, however often it asks
        Assert.Equal((true, true, "WEB01"), (card.CheckIn, card.NotListed, card.Host));
        var fingerprint = System.Text.RegularExpressions.Regex.Match(turnedAway.Output, "fingerprint ([0-9A-F-]{14})").Groups[1].Value;
        Assert.Contains($"fingerprint {fingerprint} ", card.Reason);

        // While it waits, someone allows it, and it goes on by itself.
        var waiting = Gather("WEB01");
        while (new DirectoryInfo(Path.Combine(deploy.Inbox, "failed")).GetFiles("*.error.txt").Length < 3) await Task.Delay(250, cts.Token);
        Setup.AllowHosts(dir.Path, ["WEB01", "WEB02"], []);
        Check(await waiting, 0, []);
        Assert.Empty(HeldUploads.Read(deploy.Inbox).Newest);
        Check(await Gather("WEB01", "--no-delete-after-upload"), 0, both);
        Check(await Gather("WEB01", "--no-upload"), 0, both);

        // Another computer was known by this name first, so this one isn't let in.
        var other = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.File("appsettings.json")], ResolveDns = false });
        // Without findings: hashes made here have fewer rounds than those of the real gatherer.
        other = other with { Findings = [], Host = other.Host with { MachineName = "WEB02", Identity = [MachineIdentity.Item("os", "other")] } };
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);
        Assert.True((await BundleUploader.UploadAsync(config, BundleSerializer.Write(other, pub, config.UploadToken), "t", null, 1)).Ok);
        Assert.Equal(BundleState.Loaded, (await BundleUploader.WaitForResultAsync(config, other.BundleId, TimeSpan.FromSeconds(30))).State);
        Check(await Gather("WEB02", "--wait", "0"), 9, []);

        await cts.CancelAsync();
        try { await server; } catch (OperationCanceledException) { }
        Check(await Gather("WEB01"), 4, both); // nobody answers
    }

    private static async Task WaitForPort(int port, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { using var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, port, ct); return; }
            catch (SocketException) { await Task.Delay(200, ct); }
        }
    }
}

public class IntakeConfigHostTests(DockerDeploymentFixture setup) : IClassFixture<DockerDeploymentFixture>
{
    [Fact]
    public void Docker_paths_map_to_the_deployment_folders()
    {
        var d = setup.Deployment;
        var (provider, target, key) = IntakeConfigHost.Resolve(d.IntakeConfig);
        Assert.Equal(StoreProvider.Sqlite, provider);
        Assert.Equal(Path.Combine(setup.Dir, "data", "findings.db"), target);
        Assert.Equal(File.ReadAllText(d.Secret("db_key")).Trim(), key);
        Assert.Contains("findings.db", File.ReadAllText(d.Secret("db_connection")));
        Assert.Contains("intake:", File.ReadAllText(Path.Combine(setup.Dir, "docker-compose.yml")));
    }
}
