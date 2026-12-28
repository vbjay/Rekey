using Rekey.Core.Gathering;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class DemoTests(DeploymentFixture setup) : IClassFixture<DeploymentFixture>
{
    [Fact]
    public void Every_analyzer_has_a_sample() =>
        Assert.Equal(TestHelpers.Analyzers().Analyzers.Select(a => a.Name).Order(StringComparer.Ordinal), DemoFiles.All.Select(f => f.Analyzer).Distinct().Order(StringComparer.Ordinal));

    [Fact]
    public async Task Each_sample_file_shows_something()
    {
        using var dir = new TempDir();
        var (samples, _) = DemoFiles.Write(dir.Path);
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Empty(bundle.Errors);
        // The project file leads to the home folder of whoever runs the gatherer, which isn't changed here.
        Assert.All(DemoFiles.All.Where(f => f.Analyzer != "user-secrets"), f =>
            Assert.Contains(bundle.Findings, x => x.Analyzer == f.Analyzer && x.FilePath.StartsWith(Path.Combine(samples, f.File.Replace('/', Path.DirectorySeparatorChar)), StringComparison.Ordinal)));
        // Two files, one account.
        Assert.Equal(2, bundle.Findings.Where(f => f.Endpoint?.Login == "orders_app").Select(f => f.FilePath).Distinct().Count());
    }

    /// <summary>What the second half of the demo does, without the intake and the questions.</summary>
    [Fact]
    public async Task Every_credential_can_be_rotated()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var dir = new TempDir();
        var (samples, _) = DemoFiles.Write(dir.Path);
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        async Task Scan() => store.Ingest(await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, MachineNameOverride = Demo.Host }));
        await Scan();
        var plan = store.PlanRemediation([.. store.ListCredentials().Select(c => c.Id)], false);
        var n = 0;
        var script = Assert.Single(store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, i.Places == 0 ? null : i.MachineKey is { } key ? MachineKeyChoice.Recommended.NewKey(key) : $"new-value-{n++}") { MachineKey = MachineKeyChoice.Recommended })]));
        var file = await script.SaveAsync(Directory.CreateDirectory(dir.File("remediation")).FullName);
        using (var p = System.Diagnostics.Process.Start(Demo.Script(file, "--apply"))!)
        {
            await p.WaitForExitAsync();
            Assert.Equal(0, p.ExitCode);
        }
        Assert.Equal(plan.Manual.Select(m => m.File.Split('!')[0]).Distinct().Order(StringComparer.Ordinal),
            DemoFiles.ChangeByHand(samples, () => $"new-value-{n++}").Select(f => Path.Combine(samples, f)).Order(StringComparer.Ordinal));
        await Task.Delay(1100); // bundles are ordered by the second
        await Scan();
        Assert.All(store.ListCredentials(), c => Assert.Equal((c.DisplayName, CredentialStatus.Rotated), (c.DisplayName, c.Status)));
    }

    [Fact]
    public void The_gatherer_looks_up_user_secrets_in_the_demos_own_home_folder()
    {
        using var dir = new TempDir();
        var (samples, home) = DemoFiles.Write(dir.Path);
        var run = Demo.Gatherer("rekey-scan", samples, home, dir.Path);
        Assert.Equal((home, home), (run.Environment["HOME"], run.Environment["APPDATA"]));
        Assert.DoesNotContain(home, Directory.GetDirectories(samples));
        Assert.Equal(2, Directory.GetFiles(home, "secrets.json", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public void It_does_not_add_made_up_findings_to_real_ones_by_itself()
    {
        Assert.Null(Demo.Blocked([]));
        Assert.Null(Demo.Blocked(["REKEY-DEMO"]));
        Assert.Contains("1 other computer", Demo.Blocked(["rekey-demo", "web01"]));
    }

    [Fact]
    public void Nothing_that_can_upload_is_left()
    {
        var d = setup.Deployment;
        var before = UploadToken.Load(d.Tokens).Count;
        Assert.Null(SetupDefaults.MakeConfig(d, Demo.Host, _ => "https://localhost:8443", File.ReadAllText(d.CertificateHash).Trim(), null, []));
        Assert.Equal(before + 1, UploadToken.Load(d.Tokens).Count);
        Demo.CleanUp(d);
        Assert.Equal(before, UploadToken.Load(d.Tokens).Count);
        Assert.False(File.Exists(Path.Combine(d.Gatherers, Demo.Host + ".json")));
    }
}
