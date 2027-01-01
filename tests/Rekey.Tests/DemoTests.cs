using Rekey.Core.Gathering;
using Rekey.Core.Vaults;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class DemoTests(DeploymentFixture setup) : IClassFixture<DeploymentFixture>
{
    [Fact]
    public void Every_analyzer_has_a_sample() =>
        Assert.Equal(TestHelpers.Analyzers().Analyzers.Select(a => a.Name).Where(n => n != "web-server").Order(StringComparer.Ordinal), DemoFiles.OnFarm.Select(f => f.Analyzer).Distinct().Order(StringComparer.Ordinal));

    [Fact]
    public async Task Each_sample_file_shows_something()
    {
        using var dir = new TempDir();
        var (samples, _) = DemoFiles.Write(dir.Path);
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Empty(bundle.Errors);
        // The project file leads to the home folder of whoever runs the gatherer, which isn't changed here.
        // The link is made when the files go to the servers.
        Assert.All(DemoFiles.OnFarm.Where(f => f.Analyzer != "user-secrets" && f.File != DemoFiles.Link), f =>
            Assert.Contains(bundle.Findings, x => x.Analyzer == f.Analyzer && x.FilePath.StartsWith(Path.Combine(samples, f.File.Replace('/', Path.DirectorySeparatorChar)), StringComparison.Ordinal)));
        var alone = Path.Combine(dir.Path, Demo.Alone);
        DemoFiles.WriteAll(Demo.Hosts.ToDictionary(h => h, h => Path.Combine(dir.Path, h)));
        var other = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [alone], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.All(DemoFiles.OnAlone, f => Assert.Contains(other.Findings, x => x.Analyzer == f.Analyzer && x.FilePath.EndsWith(f.File.Replace('/', Path.DirectorySeparatorChar), StringComparison.Ordinal)));
        // Two files, one account.
        Assert.Equal(2, bundle.Findings.Where(f => f.Endpoint?.Login == "orders_app").Select(f => f.FilePath).Distinct().Count());
    }

    [Fact]
    public async Task A_link_leads_out_of_the_scanned_folder_on_both_hosts_of_the_farm()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        DemoFiles.WriteAll(Demo.Hosts.ToDictionary(h => h, h => dir.File(h)));
        foreach (var host in Demo.FarmHosts)
        {
            var samples = Path.Combine(dir.File(host), "samples");
            var found = (await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off })).Findings;
            var f = Assert.Single(found, f => f.Endpoint?.Login == "warehouse");
            Assert.Equal((Path.Combine(dir.File(host), DemoFiles.LinkedFolder, "database.env"), Path.Combine(samples, DemoFiles.Link)), (f.FilePath, f.Metadata[Rekey.Core.Models.FindingKeys.LinkedFrom]));
        }
        Assert.False(Path.Exists(Path.Combine(dir.File(Demo.Alone), "samples", DemoFiles.Link)));
    }

    private static Rekey.Core.Analyzers.AnalyzerRegistry WithPlugins() => TestHelpers.Analyzers().Register(new Acme.Analyzers.AcmeLoginAnalyzer()).Register(new AzureVaults.AzureVaultAnalyzer()).Register(new AwsVaults.AwsVaultAnalyzer());

    /// <summary>What scripts/demo.sh shows without and with --analyzers.</summary>
    [Fact]
    public async Task Only_the_3rd_party_analyzers_find_what_is_in_their_files()
    {
        using var dir = new TempDir();
        var samples = DemoFiles.Write(dir.Path).Samples;
        var options = new ScanOptions { Roots = [samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off };
        bool ForPlugins(string path) => DemoFiles.ForPlugins.Any(f => path == Path.Combine(samples, f.File.Replace('/', Path.DirectorySeparatorChar)));
        var without = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(options);
        Assert.DoesNotContain(without.Findings, f => ForPlugins(f.FilePath) || f.Kind == Rekey.Core.Models.CredentialKind.VaultReference);

        var with = await new ConfigScanner(WithPlugins()).ScanAsync(options);
        Assert.All(DemoFiles.ForPlugins, p => Assert.Contains(with.Findings, f => f.Analyzer == p.Analyzer && ForPlugins(f.FilePath)));
        Assert.Equal(["AWS Parameter Store eu-west-1: /rekey-demo/Stripe/ApiKey", "AWS Secrets Manager eu-west-1: rekey-demo/orders-db-AbCdEf",
            "Azure Key Vault rekey-demo-vault: RekeyDemo--Jwt--SigningKey", "Azure Key Vault rekey-demo-vault: RekeyDemo--Mail--Password"],
            with.Findings.Where(f => f.Kind == Rekey.Core.Models.CredentialKind.VaultReference && f.Location is not ("application" or "aws-login-file")).Select(f => f.Location).Order(StringComparer.Ordinal));
        // One names a file outside the folder, which is read then.
        Assert.Contains(with.Findings, f => f.Name == "aws_secret_access_key" && f.FilePath == Path.Combine(dir.Path, "home", "private", "shop-login"));
        // They only add: the analyzers a gatherer comes with find the same as before.
        var plugins = DemoFiles.ForPlugins.Select(p => p.Analyzer).ToHashSet();
        Assert.Equal(without.Findings.Select(f => (f.Analyzer, f.FilePath, f.Location, f.Value)), with.Findings.Where(f => !plugins.Contains(f.Analyzer) && !f.FilePath.EndsWith("shop-login", StringComparison.Ordinal)).Select(f => (f.Analyzer, f.FilePath, f.Location, f.Value)));
        Assert.Equal("reader at archive.example.test has no password", Assert.Single(with.AnalyzerLog).Message);
    }

    /// <summary>Folders that stand for the demo's servers, with a scan of each.</summary>
    private static (Dictionary<string, string> Folders, Func<Task> Scan) Servers(TempDir dir, CredentialStore store)
    {
        var folders = Demo.Hosts.ToDictionary(h => h, h => Directory.CreateDirectory(dir.File(h)).FullName);
        DemoFiles.WriteAll(folders);
        // Times of its own: the newest scan of a computer counts, and the clock of a test machine can be set back meanwhile.
        var time = DateTimeOffset.UtcNow.AddHours(-1);
        return (folders, async () =>
        {
            time = time.AddMinutes(1);
            foreach (var (host, folder) in folders)
            {
                // Every server has its files in the same place.
                var link = dir.File("srv");
                if (Path.Exists(link)) Directory.Delete(link);
                Directory.CreateSymbolicLink(link, folder);
                store.Ingest(await new ConfigScanner(WithPlugins()).ScanAsync(new ScanOptions { Roots = [Path.Combine(link, "samples")], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, MachineNameOverride = host }) with { GatheredAtUtc = time });
            }
        });
    }

    /// <summary>What the demo does after the first scan, without the intake, the containers and the questions.</summary>
    [Fact]
    public async Task Every_credential_can_be_rotated_on_all_servers()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        var (folders, scan) = Servers(dir, store);
        await scan();
        store.LinkHosts(Demo.FarmHosts, Demo.Farm);
        // Only the machine keys were made to differ, and only those of the farm are linked.
        var farm = Assert.Single(store.FarmViews());
        Assert.All(farm.Differences, d => Assert.Contains("/intranet/web.config", d.Values[0].FilePath));
        Assert.NotEmpty(farm.Differences);
        var keys = store.ListCredentials().Where(c => c.Kind.StartsWith("MachineKey", StringComparison.Ordinal)).ToList();
        Assert.Equal([2, 4], keys.GroupBy(k => k.GroupId).Select(g => g.Count()).Order());
        // Each of the two lets in the other's SSH key, and nobody else's.
        List<(string Host, SshKeyUse Use)> Trust(string status) => [.. store.ListCredentials(new() { Replacements = true }).Where(c => c.Status == status && c.Kind == "PrivateKey").Select(c => (store.FindingsFor(c.Id)[0].Host, Use: store.SshKeyUseOf(c.Id)!)).Where(x => x.Use is not null)];
        var trust = Trust(CredentialStatus.NeedsRotation);
        Assert.Equal(Demo.FarmHosts.Order(StringComparer.Ordinal), trust.Select(t => t.Host).Order(StringComparer.Ordinal));
        Assert.All(trust, t => Assert.Equal((Demo.FarmHosts.Single(h => h != t.Host), "deploy", "deploy@" + t.Host), (t.Use.Trusted.Single().Host, t.Use.Trusted[0].Account, t.Use.Trusted[0].Comment)));
        // The third server has nothing in common with them.
        var alone = store.ListCredentials(new() { Host = Demo.Alone });
        Assert.True(alone.Count >= DemoFiles.OnAlone.Count);
        Assert.All(alone, c => Assert.Equal(1, c.HostCount));
        Assert.Empty(alone.Select(c => c.GroupId).OfType<long>().Intersect(store.ListCredentials(new() { Host = Demo.FarmHosts[0] }).Select(c => c.GroupId).OfType<long>()));

        // Someone got into the first. What only the others have stays as it is.
        Demo.Judge(store);
        Assert.All(store.ListCredentials(new() { Host = Demo.Compromised }), c => Assert.Equal(CredentialStatus.NeedsRotation, c.Status));
        Assert.All(store.ListCredentials(new() { Host = Demo.Alone }), c => Assert.Equal(CredentialStatus.NotExposed, c.Status));
        Assert.Equal(Demo.FarmHosts[1], Assert.Single(store.WithinReach()).Host);
        var plan = store.PlanRemediation(Demo.ToRotate(store), false);
        Assert.Contains(plan.Edits, e => e.File.EndsWith(".acmelogin", StringComparison.Ordinal));
        var scripts = store.MakeRemediation(Demo.Entries(plan));
        Assert.Equal(Demo.FarmHosts, scripts.Select(s => s.Host).Order(StringComparer.Ordinal));
        foreach (var s in scripts)
        {
            Directory.Delete(dir.File("srv"));
            Directory.CreateSymbolicLink(dir.File("srv"), folders[s.Host]);
            var file = await s.SaveAsync(Directory.CreateDirectory(Path.Combine(folders[s.Host], "remediation")).FullName);
            using var p = System.Diagnostics.Process.Start("/bin/sh", [file, "--apply", "--any-host"]);
            await p.WaitForExitAsync();
            Assert.Equal(0, p.ExitCode);
        }
        var n = 0;
        Assert.Equal(plan.Manual.Select(m => m.File.Split('!')[0]).Distinct().Order(StringComparer.Ordinal),
            DemoFiles.ChangeByHand(folders, () => $"new-value-{n++}").Select(f => Path.Combine(dir.File("srv"), "samples", f)).Order(StringComparer.Ordinal));
        await scan();
        var before = plan.Items.SelectMany(i => i.CredentialIds).ToHashSet();
        // Secrets in vaults are changed there. That their names are still in the files says nothing.
        Assert.Equal([CredentialStatus.NeedsRotation], store.ListCredentials().Where(c => c.Kind == "VaultReference" && !c.DisplayName.Contains(" of demo-", StringComparison.Ordinal)).Select(c => c.Status).Distinct());
        // How the servers get into both clouds is left too, and it is said of the one that was entered.
        Assert.Equal([$"{Demo.Compromised} to Azure Key Vault", $"{Demo.Compromised} to AWS Parameter Store and AWS Secrets Manager"], store.VaultAccess().SelectMany(a => a.Compromised));
        Assert.All(store.VaultAccess(), a => Assert.True(a.Keys.Count(k => k.Compromised) >= 2)); // the key, and the app
        Assert.All(store.ListCredentials().Where(c => before.Contains(c.Id)), c => Assert.Equal((c.DisplayName, CredentialStatus.Rotated), (c.DisplayName, c.Status)));
        Assert.Empty(Assert.Single(store.FarmViews()).Differences);
        Assert.Empty(Assert.Single(Trust(CredentialStatus.Rotated)).Use.Trusted);
        Assert.Equal(Demo.FarmHosts[1], Assert.Single(Assert.Single(Trust(CredentialStatus.Current)).Use.Trusted).Host);
        Assert.Equal(Demo.FarmHosts[1], Assert.Single(Trust(CredentialStatus.NotExposed)).Host);
        Assert.Empty(store.WithinReach());
        Assert.All(store.ListCredentials(new() { Host = Demo.Alone }), c => Assert.Equal(CredentialStatus.NotExposed, c.Status));
    }

    [Fact]
    public void The_gatherer_looks_up_user_secrets_in_the_demos_own_home_folder()
    {
        using var dir = new TempDir();
        var (samples, home) = DemoFiles.Write(dir.Path);
        Assert.Contains("HOME=/srv/home APPDATA=/srv/home ", Demo.ScanCommand(new("demo-1", dir.Path)));
        Assert.DoesNotContain(home, Directory.GetDirectories(samples));
        Assert.Equal(2, Directory.GetFiles(home, "secrets.json", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public async Task A_server_runs_what_the_demo_puts_in_its_folder_and_ends_with_it()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var dir = new TempDir();
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Rekey.slnx"))) root = Path.GetDirectoryName(root)!;
        var host = new DemoHost("demo-1", dir.Path);
        host.Stop(); // from an earlier demo: it must not end this one
        using var server = System.Diagnostics.Process.Start("/bin/sh", [Path.Combine(root, "docker", "demo-host.sh"), dir.Path]);
        host.SignOfLife();
        List<string> lines = [];
        Assert.Equal(3, await host.RunAsync("echo één; sleep 0.5; echo two >&2; exit 3", lines.Add, default));
        Assert.Equal(["één", "two"], lines);
        lines.Clear();
        Assert.Equal(0, await host.RunAsync("printf 'no end of line'", lines.Add, default));
        Assert.Equal(["no end of line"], lines);
        host.Stop();
        await server.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Empty(host.Empty());
        Assert.Empty(Directory.GetFileSystemEntries(dir.Path));
    }

    [Fact]
    public void It_does_not_add_made_up_findings_to_real_ones_by_itself()
    {
        Assert.Null(Demo.Blocked([]));
        Assert.Null(Demo.Blocked(["DEMO-1", "demo-3"]));
        Assert.Contains("1 other computer", Demo.Blocked(["demo-2", "web01"]));
    }

    [Fact]
    public async Task Its_viewers_and_reports_say_that_everything_is_made_up()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        using var real = new FindingsViewer(store);
        using var demo = new FindingsViewer(store) { Demo = true };
        Assert.Equal((false, true), (real.State.Demo, demo.State.Demo)); // the API sends this along with every answer
        Assert.Equal(("", "DEMO - "), (ViewerTitle.Demo(real), ViewerTitle.Demo(demo)));
        Assert.DoesNotContain(ViewerTitle.DemoBanner, await MarkdownReport.FullAsync(real));
        Assert.Contains(ViewerTitle.DemoBanner, await MarkdownReport.FullAsync(demo));
    }

    [Fact]
    public async Task It_has_a_system_of_its_own_beside_the_real_one()
    {
        if (!OperatingSystem.IsLinux()) return;
        using var dir = new TempDir();
        var root = GathererBuilder.FindSource(AppContext.BaseDirectory)!;
        var script = Path.Combine(Directory.CreateDirectory(dir.File("scripts")).FullName, "demo-project.sh");
        File.WriteAllText(script, File.ReadAllText(Path.Combine(root, "scripts", "demo-project.sh")).ReplaceLineEndings("\n"));
        const string mine = "INTAKE_PORT=8543\nAPI_PORT=8556\nREKEY_UNLOCK=/run/mine\nREKEY_MEMORY=5g\n";
        File.WriteAllText(dir.File(".env"), mine);
        var start = new System.Diagnostics.ProcessStartInfo("bash", ["-c", $". {script}; . {script}; echo \"$COMPOSE_PROJECT_NAME $COMPOSE_ENV_FILES ${{REKEY_DIR:-none}} ${{INTAKE_PORT:-none}}\""]) { RedirectStandardOutput = true };
        (start.Environment["REKEY_DIR"], start.Environment["INTAKE_PORT"], start.Environment["COMPOSE_PROJECT_NAME"]) = ("/srv/mine", "8543", "rekey");
        start.Environment.Remove("REKEY_ENV_FILE");
        using var p = System.Diagnostics.Process.Start(start)!;
        Assert.Equal($"rekey-demo {dir.File(".env.demo")} none none", (await p.StandardOutput.ReadToEndAsync()).Trim());
        var settings = File.ReadAllLines(dir.File(".env.demo"));
        Assert.Contains("REKEY_DEMO=1", settings);
        Assert.Contains("REKEY_MEMORY=5g", settings);
        Assert.DoesNotContain(settings, l => l.StartsWith("REKEY_UNLOCK", StringComparison.Ordinal));
        var ports = settings.Where(l => l.Contains("_PORT=", StringComparison.Ordinal)).Select(l => int.Parse(l.Split('=')[1], System.Globalization.CultureInfo.InvariantCulture)).ToList();
        Assert.Equal(4, ports.Distinct().Count());
        Assert.DoesNotContain(8556, ports); // the real one has it
        Assert.Equal(mine, File.ReadAllText(dir.File(".env")));
    }

    /// <summary>scripts/demo.sh writes the settings again at every start, for the ports. The vaults and secrets that someone filled in there have to survive that.</summary>
    [Theory]
    [InlineData("", "Shop3--ID,Shop3--Name", "shop", "Shop3--ID,Shop3--Name")]
    [InlineData("From--Env", "", "shop", "From--Env")]
    [InlineData("From--Env", "Shop3--ID", "shop", "Shop3--ID")]
    [InlineData(null, null, "", "")] // the first start, before there are any settings
    public async Task What_is_filled_in_for_the_demo_stays(string? env, string? demo, string vault, string expected)
    {
        if (!OperatingSystem.IsLinux()) return;
        using var dir = new TempDir();
        var script = Path.Combine(Directory.CreateDirectory(dir.File("scripts")).FullName, "demo-project.sh");
        File.WriteAllText(script, File.ReadAllText(Path.Combine(GathererBuilder.FindSource(AppContext.BaseDirectory)!, "scripts", "demo-project.sh")).ReplaceLineEndings("\n"));
        if (env is not null) File.WriteAllText(dir.File(".env"), $"REKEY_AZURE_VAULTS=other\nREKEY_DEMO_AZURE_SECRETS={env}\n");
        if (demo is not null) File.WriteAllText(dir.File(".env.demo"), $"INTAKE_PORT=8553\nREKEY_AZURE_VAULTS={vault}\nREKEY_DEMO_AZURE_SECRETS={demo}\nREKEY_AWS_START_URL=https://d-0123456789.awsapps.com/start\n");
        var start = new System.Diagnostics.ProcessStartInfo("bash", ["-euo", "pipefail", "-c", $". {script}; new_demo_settings; new_demo_settings"]);
        foreach (var name in new[] { "REKEY_DEMO_AZURE_SECRETS", "REKEY_DEMO_AZURE_VAULTS", "COMPOSE_PROJECT_NAME" }) start.Environment.Remove(name);
        using var p = System.Diagnostics.Process.Start(start)!;
        await p.WaitForExitAsync();
        Assert.Equal(0, p.ExitCode);
        var settings = File.ReadAllLines(dir.File(".env.demo"));
        Assert.Equal([$"REKEY_AWS_START_URL={(demo is null ? "" : "https://d-0123456789.awsapps.com/start")}"], settings.Where(l => l.StartsWith("REKEY_AWS_START_URL=", StringComparison.Ordinal)));
        Assert.Equal([$"REKEY_AZURE_VAULTS={vault}"], settings.Where(l => l.StartsWith("REKEY_AZURE_VAULTS=", StringComparison.Ordinal)));
        Assert.Equal([$"REKEY_DEMO_AZURE_SECRETS={expected}"], settings.Where(l => l.StartsWith("REKEY_DEMO_AZURE_SECRETS=", StringComparison.Ordinal)));
    }

    [Fact]
    public void Nothing_that_can_upload_is_left()
    {
        var d = setup.Deployment;
        var before = UploadToken.Load(d.Tokens).Count;
        Assert.Null(SetupDefaults.MakeConfig(d, Demo.Gatherer, _ => "https://localhost:8443", File.ReadAllText(d.CertificateHash).Trim(), null, []));
        Assert.Equal(before + 1, UploadToken.Load(d.Tokens).Count);
        Demo.CleanUp(d);
        Assert.Equal(before, UploadToken.Load(d.Tokens).Count);
        Assert.False(File.Exists(Path.Combine(d.Gatherers, Demo.Gatherer + ".json")));
    }

    [Fact]
    public async Task Its_files_name_the_vaults_that_the_person_can_sign_in_to()
    {
        using var dir = new TempDir();
        var cloud = DemoCloud.From(" ShopTest, other", "eu-north-1");
        var samples = DemoFiles.Write(dir.Path, cloud).Samples;
        var found = await new ConfigScanner(WithPlugins()).ScanAsync(new ScanOptions { Roots = [samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Equal(["AWS Parameter Store eu-north-1: /rekey-demo/Stripe/ApiKey", "AWS Secrets Manager eu-north-1: rekey-demo/orders-db",
            "Azure Key Vault shoptest: RekeyDemo--Jwt--SigningKey", "Azure Key Vault shoptest: RekeyDemo--Mail--Password"],
            found.Findings.Where(f => f.Kind == Rekey.Core.Models.CredentialKind.VaultReference && f.Location is not ("application" or "aws-login-file")).Select(f => f.Location).Order(StringComparer.Ordinal));
        // The commands at the end are for just these.
        foreach (var name in new[] { DemoCloud.SigningKey, DemoCloud.MailPassword, DemoCloud.OrdersDb, DemoCloud.StripeKey }) { Assert.Contains(name, cloud.Commands(false)); Assert.Contains(name, cloud.Commands(true)); }
        Assert.True(DemoCloud.From("", null).IsMadeUp);
        Assert.Throws<ArgumentException>(() => DemoCloud.From("a;rm", null));
        Assert.Throws<ArgumentException>(() => DemoCloud.From(null, "x y"));
    }

    /// <summary>Settings in a file, for a person to link to the secrets of the same names. The demo's scripts leave them.</summary>
    [Fact]
    public async Task Settings_with_the_names_of_the_secrets_can_be_linked()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        var cloud = DemoCloud.From("mine", "eu-north-1", "Shop3--ID,Shop3--Name", "db/x,/Shop3/ID");
        store.Ingest((await new ConfigScanner(WithPlugins()).ScanAsync(new ScanOptions { Roots = [DemoFiles.Write(dir.Path, cloud).Samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, MachineNameOverride = Demo.Compromised })));
        VaultSecret Listed(string service, string where, string name) => Assert.Single(store.VaultSecrets(service, where, [new(name, null, null)]));
        foreach (var (service, where, name, setting) in new[] { (VaultServices.AzureKeyVault, "mine", "Shop3--ID", "Shop3:ID"), (VaultServices.AzureKeyVault, "mine", "Shop3--Name", "Shop3:Name"),
            (VaultServices.SecretsManager, "eu-north-1", "db/x", "db:x"), (VaultServices.ParameterStore, "eu-north-1", "/Shop3/ID", "Shop3:ID") })
        {
            var its = VaultServices.CloudOf(service);
            Assert.Contains(setting, its == VaultServices.Azure ? cloud.AzureSettings : cloud.AwsSettings);
            var before = Listed(service, where, name);
            Assert.Single(before.Known); // the reference in the other file
            // Both clouds have a Shop3:ID. The login says which is which.
            var match = Assert.Single(before.Maybe, m => m.Name.Contains(its + "_app", StringComparison.Ordinal));
            Assert.Contains(store.FindingsFor(match.Id), f => f.Name == setting);
            Assert.DoesNotContain(match.Id, Demo.ToRotate(store));
            store.SaveVault(match.Id, new(service, where, name), new(name, "v1", DateTimeOffset.UtcNow.AddDays(-9)));
            Assert.Equal(2, Listed(service, where, name).Known.Count);
            Assert.DoesNotContain(Listed(service, where, name).Maybe, m => m.Id == match.Id);
        }
        // There is nothing to link to in a made-up vault.
        Assert.Empty(DemoFiles.ToLink(DemoCloud.MadeUp));
        Assert.All(VaultServices.Clouds, c => Assert.False(File.Exists(Path.Combine(DemoFiles.Write(dir.File(c)).Samples, DemoFiles.FileToLink(c)))));
    }

    /// <summary>Names from the settings: the first two are used, and nothing suggests to overwrite them.</summary>
    [Theory]
    [InlineData("One, Two,Three", "db/x,/p/y,z", "AWS Parameter Store eu-north-1: /p/y|AWS Secrets Manager eu-north-1: db/x|Azure Key Vault mine: One|Azure Key Vault mine: Two")]
    [InlineData("One", "/p/y", "AWS Parameter Store eu-north-1: /p/y|Azure Key Vault mine: One")]
    public async Task Its_files_can_name_secrets_that_exist(string azure, string aws, string expected)
    {
        using var dir = new TempDir();
        var cloud = DemoCloud.From("mine", "eu-north-1", azure, aws);
        var found = await new ConfigScanner(WithPlugins()).ScanAsync(new ScanOptions { Roots = [DemoFiles.Write(dir.Path, cloud).Samples], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Equal(expected, string.Join('|', found.Findings.Where(f => f.Kind == Rekey.Core.Models.CredentialKind.VaultReference && f.Location is not ("application" or "aws-login-file")).Select(f => f.Location).Order(StringComparer.Ordinal)));
        Assert.Equal(("", ""), (cloud.Commands(false), cloud.Commands(true)));
        Assert.Contains("One", cloud.Existing);
        Assert.Throws<ArgumentException>(() => DemoCloud.From(null, null, azure));
        Assert.Throws<ArgumentException>(() => DemoCloud.From("mine", null, "a b"));
    }
}
