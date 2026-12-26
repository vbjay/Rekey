using System.Net;
using System.Net.Sockets;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

[CollectionDefinition("environment", DisableParallelization = true)]
public class EnvironmentCollection;

[Collection("environment")]
public class UserSecretsTests
{
    private const string Id = "7f4c2a10-fake-4c1e-9d2b-0123456789ab";

    private static (TempDir Home, TempDir Project, string? OldHome) Arrange()
    {
        var home = new TempDir();
        var oldHome = Environment.GetEnvironmentVariable("HOME");
        Environment.SetEnvironmentVariable("HOME", home.Path);
        var dir = Directory.CreateDirectory(Path.Combine(home.Path, ".microsoft", "usersecrets", Id)).FullName;
        File.WriteAllText(Path.Combine(dir, "secrets.json"), "{ \"ConnectionStrings:Dev\": \"Server=devsql;Database=d;User Id=dev;Password=FakeDevPw1\", \"Stripe:SecretKey\": \"sk_test_FAKEUSERSECRET123456\" }");
        var project = new TempDir();
        File.WriteAllText(project.File("App.csproj"), $"<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><UserSecretsId>{Id}</UserSecretsId></PropertyGroup></Project>");
        return (home, project, oldHome);
    }

    [Fact]
    public async Task Project_user_secrets_id_pulls_in_the_profile_secrets_json()
    {
        if (!OperatingSystem.IsLinux()) return; // profile layout differs; covered on Linux CI
        var (home, project, oldHome) = Arrange();
        try
        {
            var bundle = await new ConfigScanner(AnalyzerRegistry.CreateDefault())
                .ScanAsync(new ScanOptions { Roots = [project.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
            var stripe = bundle.Findings.Single(f => f.Location == "Stripe:SecretKey");
            Assert.Equal(Id, stripe.Metadata["userSecretsId"]);
            Assert.False(stripe.Metadata.ContainsKey("source"));
            Assert.EndsWith("App.csproj", stripe.Metadata["linkedFrom"]);
            Assert.Contains(bundle.Findings, f => f.Kind == Core.Models.CredentialKind.ConnectionStringPassword && f.Value == "FakeDevPw1");
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", oldHome);
            home.Dispose(); project.Dispose();
        }
    }

    [Fact]
    public async Task Cli_mode_reads_through_dotnet_user_secrets()
    {
        if (!OperatingSystem.IsLinux()) return;
        var (home, project, oldHome) = Arrange();
        try
        {
            if (UserSecretsLocator.ReadViaCli(Id, TimeSpan.FromSeconds(60)) is null) return; // no SDK on this machine
            var bundle = await new ConfigScanner(AnalyzerRegistry.CreateDefault())
                .ScanAsync(new ScanOptions { Roots = [project.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.On });
            var stripe = bundle.Findings.Single(f => f.Location == "Stripe:SecretKey");
            Assert.Equal("dotnet user-secrets CLI", stripe.Metadata["source"]);
            Assert.NotEmpty(bundle.Host.DotnetSdks);

            // Auto: the probe finds this machine's SDK and turns the CLI on.
            var auto = await new ConfigScanner(AnalyzerRegistry.CreateDefault()).ScanAsync(new ScanOptions { Roots = [project.Path], ResolveDns = false });
            Assert.Equal("dotnet user-secrets CLI", auto.Findings.Single(f => f.Location == "Stripe:SecretKey").Metadata["source"]);
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", oldHome);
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

[Collection("environment")]
public class IntakeEndToEndTests
{
    private static int FreePort()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    [Fact]
    public async Task Setup_gatherer_config_and_upload_end_to_end()
    {
        using var dir = new TempDir();
        var port = FreePort();
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], port, "local", ["corp.example.test"], false));
        Setup.GathererConfigCommand(dir.Path, "batch1", $"https://localhost:{port}", null, offline: false);
        var deploy = new Deployment(dir.Path);
        var config = GathererConfig.Load(Path.Combine(deploy.Gatherers, "batch1.json"));
        Assert.Contains("corp.example.test", config.DnsSuffixes);
        Assert.DoesNotContain(config.UploadToken!, File.ReadAllText(deploy.Tokens)); // only the hash is kept

        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var server = IntakeServer.RunAsync(IntakeConfig.Load(deploy.IntakeConfig), f => File.ReadAllText(f).Trim(), cts.Token);
        await WaitForPort(port, cts.Token);

        var bundle = await new ConfigScanner(AnalyzerRegistry.CreateDefault()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);
        var bytes = BundleSerializer.Write(bundle, pub);

        var ok = await BundleUploader.UploadAsync(config, bytes, "t.credbundle", null, attempts: 1);
        Assert.True(ok.Ok, ok.Message);
        Assert.Equal(202, ok.StatusCode);

        // Wrong token, wrong pin, wrong key are all refused.
        Assert.Equal(401, (await BundleUploader.UploadAsync(config with { UploadToken = "crt_wrong" }, bytes, "t", null, 1)).StatusCode);
        var badPin = await BundleUploader.UploadAsync(config with { ServerCertificateSha256 = new string('0', 64) }, bytes, "t", null, 1);
        Assert.False(badPin.Ok);
        Assert.Contains("certificate", badPin.Message);
        using var other = BundleKeys.LoadPublic(BundleKeys.Generate(null).PublicKeyPem);
        Assert.Equal(422, (await BundleUploader.UploadAsync(config, BundleSerializer.Write(bundle with { BundleId = Guid.NewGuid() }, other), "t", null, 1)).StatusCode);

        // Revoked token is refused from the next upload.
        Assert.Contains("--dir", Assert.Throws<FileNotFoundException>(() => Setup.TokenList(Path.Combine(dir.Path, "elsewhere"))).Message); // not an empty table
        Setup.TokenRevoke(dir.Path, "batch1");
        Assert.Equal(401, (await BundleUploader.UploadAsync(config, bytes, "t", null, 1)).StatusCode);

        // The watcher ingests the accepted bundle.
        var processed = Path.Combine(deploy.Inbox, "processed", $"{bundle.BundleId}.credbundle");
        while (!File.Exists(processed) && !cts.IsCancellationRequested) await Task.Delay(250, cts.Token);
        await cts.CancelAsync();
        try { await server; } catch (OperationCanceledException) { }

        using var store = CredentialStore.Open(StoreProvider.Sqlite, File.ReadAllText(deploy.Secret("db_connection")).Trim(), File.ReadAllText(deploy.Secret("db_key")).Trim(), false);
        Assert.Equal(18, store.ListCredentials().Count);
        Assert.Empty(store.ListGroups()); // matches wait for approval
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

public class IntakeConfigHostTests
{
    [Fact]
    public void Docker_paths_map_to_the_deployment_folders()
    {
        using var dir = new TempDir();
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], 8443, "docker", [], false));
        var d = new Deployment(dir.Path);
        var (provider, target, key) = IntakeConfigHost.Resolve(d.IntakeConfig);
        Assert.Equal(StoreProvider.Sqlite, provider);
        Assert.Equal(Path.Combine(dir.Path, "data", "findings.db"), target);
        Assert.Equal(File.ReadAllText(d.Secret("db_key")).Trim(), key);
        Assert.Contains("findings.db", File.ReadAllText(d.Secret("db_connection")));
        Assert.Contains("intake:", File.ReadAllText(Path.Combine(dir.Path, "docker-compose.yml")));
    }
}
