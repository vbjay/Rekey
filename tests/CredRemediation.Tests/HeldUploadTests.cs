using CredRemediation.Core.Gathering;
using CredRemediation.Store;

namespace CredRemediation.Tests;

public class HeldUploadTests
{
    [Theory]
    [InlineData(@"\\wsl.localhost\Ubuntu\", null, "PC01-WSL-Ubuntu")]
    [InlineData(@"\\wsl$\Ubuntu-22.04\", "Other", "PC01-WSL-Ubuntu-22.04")]
    [InlineData(null, "My Distro", "PC01-WSL-My-Distro")]
    [InlineData("nonsense", null, "PC01-WSL")]
    public void Wsl_gets_a_name_of_its_own(string? root, string? variable, string expected) => Assert.Equal(expected, WslName.Compose("PC01", WslName.DistroFrom(root, variable)));

    [Theory]
    [InlineData("6.18.58.1-microsoft-standard-WSL2", 2)]
    [InlineData("4.19.84-microsoft-standard", 2)]
    [InlineData("4.4.0-19041-Microsoft", 1)]
    [InlineData("6.8.0-51-generic", null)]
    public void Wsl_version_comes_from_the_kernel(string kernel, int? version) => Assert.Equal(version, WslName.VersionOf(kernel));

    [Fact]
    public void A_placeholder_domain_is_not_a_full_name()
    {
        Assert.Equal((null, null), HostInfoCollector.FullName("PC01", "PC01.localdomain", "localdomain", "localdomain", "PC01.localdomain"));
        Assert.Equal(("PC01.corp.example.test", "dns"), HostInfoCollector.FullName("PC01.localdomain", "PC01.corp.example.test", "localdomain", null));
    }

    [Fact]
    public void Host_metadata_says_whether_it_is_wsl()
    {
        Assert.Equal("false", WslName.Metadata(null).ToJsonString());
        var wsl = WslName.Metadata(new WslName.Wsl(2, "Ubuntu", "k", false));
        Assert.Equal((2, "Ubuntu", false), ((int)wsl["version"]!, (string)wsl["distro"]!, (bool)wsl["container"]!));
        Assert.NotNull(new CredRemediation.Core.Metadata.SystemMetadata().Collect(new() { CommandLine = [], MachineName = "x" })["wsl"]);
    }

    [Fact]
    public async Task Viewer_lists_uploads_that_were_not_loaded_newest_first()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        using var viewer = new FindingsViewer(store, inbox: dir.Path);
        Assert.Equal(0, (await viewer.WarningsAsync()).Total);

        var failed = Directory.CreateDirectory(dir.File("failed")).FullName;
        for (var i = 0; i < HeldUploads.Most + 2; i++)
        {
            var f = Path.Combine(failed, $"b{i}.credbundle");
            File.WriteAllText(f, "x");
            File.SetLastWriteTimeUtc(f, DateTime.UtcNow.AddMinutes(i - 100));
            if (i > 0) File.WriteAllText(f + ".error.txt", $"held\u001b because {i}\n");
        }
        var list = await viewer.WarningsAsync();
        Assert.Equal("52 uploads not loaded", list.Heading);
        List<HeldUpload> Held(WarningList l) => l.Newest.OfType<HeldUploadWarning>().Select(w => w.Upload).ToList();
        var (total, newest) = (list.Total, Held(list));
        Assert.Equal((HeldUploads.Most + 2, HeldUploads.Most), (total, newest.Count));
        Assert.Equal(("b51.credbundle", "Held  because 51"), (newest[0].File, newest[0].Reason));
        Assert.Null(newest[0].Host); // not a readable bundle

        // A real one shows its host, and the command apart from the reason.
        var bundle = new CredRemediation.Core.Models.GatherBundle { Host = new() { MachineName = "WEB01" }, GatheredAtUtc = DateTimeOffset.UtcNow };
        using (var key = CredRemediation.Core.Bundles.BundleKeys.LoadPublic(CredRemediation.Core.Bundles.BundleKeys.Generate(null).PublicKeyPem))
            File.WriteAllBytes(Path.Combine(failed, "real.credbundle"), CredRemediation.Core.Bundles.BundleSerializer.Write(bundle, key));
        File.WriteAllText(Path.Combine(failed, "real.credbundle.error.txt"), "NOT LOADED: this bundle is held because x. If you know where it came from, accept it: credrem accept 1 --dir <setup folder>\n");
        var real = Held(await viewer.WarningsAsync())[0];
        Assert.Equal(("WEB01", "This bundle is held because x.", "credrem accept 1 --dir <setup folder>"), (real.Host, real.Reason, real.AcceptCommand));
        File.Delete(Path.Combine(failed, "real.credbundle"));

        File.Delete(Path.Combine(failed, "b51.credbundle.error.txt"));
        Assert.Contains("intake's log", Held(await viewer.WarningsAsync())[0].Reason);
    }

    [Fact]
    public async Task Closing_a_failed_upload_deletes_that_bundle_and_nothing_else()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        var log = new TestLog();
        using var viewer = new FindingsViewer(store, log.Logger, dir.Path);
        var failed = Directory.CreateDirectory(dir.File("failed")).FullName;
        foreach (var n in new[] { "a", "b" })
            foreach (var end in new[] { "", ".sha256", ".error.txt" }) File.WriteAllText(Path.Combine(failed, n + ".credbundle" + end), "x");
        File.WriteAllText(dir.File("outside.credbundle"), "x");

        async Task<HeldUploadWarning> Shown(string n) => (await viewer.WarningsAsync()).Newest.OfType<HeldUploadWarning>().Single(w => w.Upload.File == n + ".credbundle");
        var a = await Shown("a");
        Assert.Contains("can't be undone", a.AskBeforeClosing);
        await viewer.CloseWarningAsync(a);
        Assert.Equal(["b.credbundle", "b.credbundle.error.txt", "b.credbundle.sha256"], Directory.GetFiles(failed).Select(Path.GetFileName).Order()!);
        Assert.Equal("1 upload not loaded", (await viewer.WarningsAsync()).Heading);
        Assert.Contains(log.Lines, l => l.Contains("deleted a.credbundle"));
        await viewer.CloseWarningAsync(a); // somebody else was first

        // Another bundle under the same name was never shown, so it stays.
        var b = await Shown("b");
        File.SetLastWriteTimeUtc(Path.Combine(failed, "b.credbundle"), DateTime.UtcNow.AddMinutes(5));
        await Assert.ThrowsAsync<InvalidOperationException>(() => viewer.CloseWarningAsync(b));
        foreach (var name in new[] { "../outside.credbundle", "..\\outside.credbundle", dir.File("outside.credbundle"), "b.credbundle.sha256", failed })
            await Assert.ThrowsAsync<ArgumentException>(() => viewer.CloseWarningAsync(new HeldUploadWarning(b.Upload with { File = name })));
        Assert.True(File.Exists(dir.File("outside.credbundle")) && File.Exists(Path.Combine(failed, "b.credbundle")));
    }

    [Fact]
    public void Docker_inbox_maps_to_the_deployment()
    {
        using var dir = new TempDir();
        Assert.Equal(dir.File("inbox"), IntakeConfigHost.MapPath(dir.File(Path.Combine("config", "intake.json")), "/inbox"));
    }

    [Fact]
    public void Every_kind_of_warning_has_a_web_card()
    {
        var kinds = typeof(ViewerWarning).Assembly.GetTypes().Where(t => t.IsSubclassOf(typeof(ViewerWarning)));
        Assert.Equivalent(kinds, CredRemediation.Tool.Components.Warnings.WarningCards.ByWarning.Keys, strict: true);
        Assert.All(CredRemediation.Tool.Components.Warnings.WarningCards.ByWarning, x => Assert.Equal(x.Key, x.Value.BaseType!.GetGenericArguments().Single()));
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Warnings_from_the_database_go_away_when_dealt_with(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        using var viewer = new FindingsViewer(s);
        var now = DateTimeOffset.UtcNow;
        CredRemediation.Core.Models.GatherBundle Scan(double days, params CredRemediation.Core.Models.GatherError[] errors) => new()
        {
            GatheredAtUtc = now.AddDays(days), Host = new() { MachineName = "WEB01" }, Errors = [.. errors],
            Findings = [new() { Analyzer = "t", FilePath = "a.json", Location = "K", Name = "K", Kind = CredRemediation.Core.Models.CredentialKind.ApiKey, Value = "fake", Scope = "" }],
        };
        s.Ingest(Scan(-2));
        var id = s.ListCredentials().Single().Id;
        s.SetStatus([id], CredentialStatus.Rotated, null);
        Assert.Equal(0, (await viewer.WarningsAsync()).Total);

        s.Ingest(Scan(1, new CredRemediation.Core.Models.GatherError("b.json", "denied")));
        var list = await viewer.WarningsAsync();
        Assert.Equal("1 rotated secret still in use · 1 scan with errors", list.Heading);
        Assert.Equal(id, list.Newest.OfType<StillInUseWarning>().Single().CredentialId);
        Assert.Equal("b.json: denied", list.Newest.OfType<ScanErrorsWarning>().Single().First.Single());
        Assert.True(list.Same(await viewer.WarningsAsync())); // an unchanged list isn't drawn again

        // Closed ones stay closed, also for other viewers, and change nothing else.
        foreach (var w in list.Newest) { Assert.Null(w.AskBeforeClosing); await viewer.CloseWarningAsync(w); }
        Assert.Equal(0, (await viewer.WarningsAsync()).Total);
        using (var other = new FindingsViewer(db.Open())) Assert.Equal(0, (await other.WarningsAsync()).Total);
        Assert.Equal(CredentialStatus.NeedsRotation, s.ListCredentials().Single().Status);
        // The same trouble again is a new warning.
        s.SetStatus([id], CredentialStatus.Rotated, null);
        s.Ingest(Scan(2, new CredRemediation.Core.Models.GatherError("b.json", "denied")));
        Assert.Equal(list.Heading, (await viewer.WarningsAsync()).Heading);

        s.SetStatus([id], CredentialStatus.InProgress, null);
        s.Ingest(Scan(3));
        Assert.Equal(0, (await viewer.WarningsAsync()).Total);
    }

    [Fact]
    public async Task A_host_shows_its_own_warnings_with_more_errors()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        using var viewer = new FindingsViewer(s);
        CredRemediation.Core.Models.GatherBundle Scan(string host, int day, int errors) => new()
        {
            GatheredAtUtc = DateTimeOffset.UtcNow.AddDays(day), Host = new() { MachineName = host },
            Errors = [.. Enumerable.Range(1, errors).Select(i => new CredRemediation.Core.Models.GatherError($"/{host}/{i}", "Access denied"))],
            Findings = [new() { Analyzer = "t", FilePath = "a.json", Location = "K", Name = "K", Kind = CredRemediation.Core.Models.CredentialKind.ApiKey, Value = "fake-" + host }],
        };
        s.Ingest(Scan("WEB1", -2, 0));
        s.SetStatus([s.ListCredentials().Single().Id], CredentialStatus.Rotated, null);
        s.Ingest(Scan("WEB1", 1, 8));
        s.Ingest(Scan("WEB10", 1, 1));
        Assert.Equal(3, (await viewer.WarningsAsync()).Total);

        var one = await viewer.HostWarningsAsync("web1");
        Assert.Equal("1 rotated secret still in use · 1 scan with errors", one.Heading);
        Assert.Equal(8, one.Newest.OfType<ScanErrorsWarning>().Single().First.Count);
        Assert.Equal("/WEB10/1: Access denied", Assert.IsType<ScanErrorsWarning>(Assert.Single((await viewer.HostWarningsAsync("WEB10")).Newest)).First.Single());
        Assert.Equal(0, (await viewer.HostWarningsAsync("other")).Total);
        await viewer.CloseWarningAsync(one.Newest.OfType<ScanErrorsWarning>().Single());
        Assert.Equal("1 rotated secret still in use", (await viewer.HostWarningsAsync("WEB1")).Heading);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task A_scan_without_admin_rights_is_a_warning_until_one_has_them(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        using var viewer = new FindingsViewer(s);
        var day = 0;
        async Task<WarningList> After(string? metadata, params string[] roots)
        {
            s.Ingest(new CredRemediation.Core.Models.GatherBundle
            {
                GatheredAtUtc = DateTimeOffset.UtcNow.AddDays(day++), Host = new() { MachineName = "WEB01" }, Roots = [.. roots],
                Metadata = metadata is null ? null : System.Text.Json.Nodes.JsonNode.Parse(metadata)!.AsObject(),
            });
            return await viewer.WarningsAsync();
        }
        var list = await After("""{"system":{"elevated":false}}""", "/var/www");
        Assert.Equal("1 scan without admin rights", list.Heading);
        Assert.Equal("WEB01", Assert.IsType<LimitedScanWarning>(Assert.Single(list.Newest)).Host);
        await viewer.CloseWarningAsync(list.Newest[0]);
        Assert.Equal(0, (await viewer.WarningsAsync()).Total);
        Assert.Equal(1, (await After("""{"system":{"elevated":false}}""", "/var/www")).Total); // again: a new warning
        Assert.Equal(0, (await After("""{"system":{"elevated":true}}""", "/var/www")).Total);
        Assert.Equal(0, (await After("""{"system":{"elevated":false}}""")).Total); // Key Vaults only
        foreach (var says in new[] { null, "{}", """{"system":1}""", """{"system":{"elevated":"x"}}""" }) Assert.Equal(0, (await After(says, "/var/www")).Total);
    }
}
