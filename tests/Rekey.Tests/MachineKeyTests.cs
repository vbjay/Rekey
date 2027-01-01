using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

/// <summary>Which machine keys a site uses, and whether a web farm agrees about them.</summary>
public class MachineKeyTests
{
    private static string Hex(char c, int n) => new(c, n);

    private static string Element(char key, string more = "validation=\"HMACSHA256\" decryption=\"AES\"") => $"<machineKey validationKey=\"{Hex(key, 128)}\" decryptionKey=\"{Hex(key, 64)}\" {more} />";

    private static string Config(string inside, string more = "") => $"<configuration><system.web><httpRuntime targetFramework=\"4.8\" />{inside}</system.web>{more}</configuration>";

    /// <summary>A computer with sites and .NET Framework folders, all below one folder.</summary>
    private static void Write(TempDir dir, params (string File, string Text)[] files)
    {
        foreach (var (file, text) in files)
        {
            var path = dir.File(file);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
    }

    private const string Framework = "win/Microsoft.NET/Framework64/v4.0.30319/Config/";

    private static Task<GatherBundle> Scan(TempDir dir, string host = "WEB01", string sites = "sites") => new ConfigScanner(TestHelpers.Analyzers())
        .ScanAsync(new ScanOptions { Roots = [dir.File(sites)], ResolveDns = false, MachineNameOverride = host, UserSecretsCli = UserSecretsCliMode.Off, WindowsFolder = dir.File("win") });

    private static IReadOnlyList<SiteMachineKeys> Sites(GatherBundle b) => SiteMachineKeys.Read(b.Metadata!.ToJsonString());

    [Fact]
    public async Task A_site_without_a_key_uses_the_computers_key_and_then_the_default()
    {
        using var dir = new TempDir();
        Write(dir, ("sites/own/web.config", Config(Element('A'))), ("sites/none/web.config", Config("")),
            (Framework + "web.config", "<configuration><system.web /></configuration>"), (Framework + "machine.config", Config(Element('B', "validation=\"SHA1\" decryption=\"AES\""))));
        var b = await Scan(dir);

        // Read although only the sites' folder was asked for.
        Assert.Contains(b.Findings, f => f.FilePath == Path.GetFullPath(dir.File(Framework + "machine.config")) && f.Kind == CredentialKind.MachineKeyValidationKey);
        var sites = Sites(b).ToDictionary(s => Path.GetFileName(Path.GetDirectoryName(s.File)!));
        Assert.Equal(2, sites.Count);
        Assert.Equal((SiteKey.Set, sites["own"].File), (sites["own"].ValidationKey.State, sites["own"].ValidationKey.From));
        Assert.Equal((SiteKey.Set, Path.GetFullPath(dir.File(Framework + "machine.config")), "SHA1"), (sites["none"].ValidationKey.State, sites["none"].ValidationKey.From, sites["none"].Validation));
        Assert.DoesNotContain(Hex('A', 20), b.Metadata!.ToJsonString());

        File.WriteAllText(dir.File(Framework + "machine.config"), "<configuration />");
        Assert.Equal(new SiteKey(SiteKey.Auto, null), Sites(await Scan(dir)).Single(s => s.File.Contains("none")).DecryptionKey);

        // On a Linux that only has a copy of the site, nothing says what its computer has.
        Directory.Delete(dir.File("win"), true);
        var copy = Sites(await Scan(dir));
        Assert.Equal(new SiteKey(SiteKey.Unknown, null), copy.Single(s => s.File.Contains("none")).DecryptionKey);
        Assert.Equal(SiteKey.Set, copy.Single(s => s.File.Contains("own")).DecryptionKey.State);
    }

    [Fact]
    public async Task Only_real_elements_of_ASP_NET_Framework_count()
    {
        using var dir = new TempDir();
        Write(dir,
            ("sites/core/web.config", "<configuration><system.webServer><aspNetCore processPath=\"dotnet\" /></system.webServer></configuration>"),
            (Framework + "machine.config", "<configuration />"),
            ("sites/static/web.config", $"<configuration><!-- <system.web>{Element('A')}</system.web> --><system.webServer /></configuration>"),
            ("sites/both/web.config", Config($"<!-- {Element('A')} -->" + Element('B', "validation=\"SHA1\""))),
            ("sites/commented/web.config", Config($"<!-- {Element('A')} -->")),
            ("sites/old/web.config", $"<configuration xmlns=\"http://schemas.microsoft.com/.NetConfiguration/v2.0\"><system.web>{Element('C')}</system.web></configuration>"));
        var b = await Scan(dir);
        var sites = Sites(b).ToDictionary(s => Path.GetFileName(Path.GetDirectoryName(s.File)!));
        Assert.Equal(["both", "commented", "old"], sites.Keys.Order());
        Assert.Equal("SHA1", sites["both"].Validation);
        Assert.Equal(SiteKey.Auto, sites["commented"].ValidationKey.State);
        Assert.Equal(SiteKey.Set, sites["old"].ValidationKey.State);
        Assert.DoesNotContain(b.Findings, f => f.Value == Hex('A', 128));
    }

    [Fact]
    public async Task IIS_tells_names_and_which_pools_run_managed_code()
    {
        using var dir = new TempDir();
        string App(string path, string pool, string folder) => $"<application path=\"{path}\" applicationPool=\"{pool}\"><virtualDirectory path=\"/\" physicalPath=\"{dir.File(folder)}\" /></application>";
        Write(dir, ("sites/shop/web.config", Config(Element('A'))), ("sites/shop/api/web.config", Config("")), ("sites/shop/sub/web.config", Config("")), ("sites/plain/web.config", Config("")),
            ("win/System32/inetsrv/config/applicationHost.config", $"""
                <configuration><system.applicationHost>
                  <applicationPools><add name="net4" managedRuntimeVersion="v4.0" /><add name="none" managedRuntimeVersion="" /></applicationPools>
                  <sites><site name="Shop" id="7">{App("/", "net4", "sites/shop")}{App("/api", "net4", "sites/shop/api")}</site><site name="Plain" id="8">{App("/", "none", "sites/plain")}</site></sites>
                </system.applicationHost></configuration>
                """));
        var sites = Sites(await Scan(dir));
        Assert.Equal(["Shop", "Shop/api"], sites.Select(s => s.Site).Order()); // sub is only a folder of Shop
        Assert.Equal(sites.Single(s => s.Site == "Shop").File, sites.Single(s => s.Site == "Shop/api").ValidationKey.From); // and api inherits from it
    }

    /// <summary>IIS has the link, and the scan may have come by the folder it leads to.</summary>
    [Theory]
    [InlineData("sites")]
    [InlineData("releases")]
    public async Task A_site_that_is_a_link_keeps_its_name(string scanned)
    {
        if (OperatingSystem.IsWindows()) return; // only administrators can make links there
        using var dir = new TempDir();
        Write(dir, ("releases/5/web.config", Config(Element('A'))), ("sites/readme.txt", ""), ("win/System32/inetsrv/config/applicationHost.config", $"""
            <configuration><system.applicationHost><sites><site name="Shop" id="7"><application path="/"><virtualDirectory path="/" physicalPath="{dir.File("sites/shop")}" /></application></site></sites></system.applicationHost></configuration>
            """));
        Directory.CreateSymbolicLink(dir.File("sites/shop"), "../releases/5");
        Assert.Equal("Shop", Assert.Single(Sites(await Scan(dir, sites: scanned))).Site);
    }

    [Fact]
    public async Task The_bundle_says_when_IIS_can_not_be_asked()
    {
        using var dir = new TempDir();
        Write(dir, ("sites/a/web.config", Config("")), (Framework + "machine.config", Config(Element('B'))), ("win/System32/inetsrv/config/applicationHost.config", "<configuration"));
        var b = await Scan(dir);
        Assert.Contains("matched by the sites' folders", Assert.Single(b.Errors, e => e.Path.EndsWith("applicationHost.config", StringComparison.Ordinal)).Message);
        Assert.Equal(SiteKey.Set, Assert.Single(Sites(b)).ValidationKey.State); // the computer's key is found all the same
    }

    [Fact]
    public async Task A_linked_machineKey_file_is_followed()
    {
        using var dir = new TempDir();
        Write(dir, ("sites/a/web.config", Config("<machineKey configSource=\"keys.config\" />")), ("sites/a/keys.config", Element('D')), ("sites/b/web.config", Config("<machineKey configSource=\"gone.config\" />")));
        var sites = Sites(await Scan(dir)).ToDictionary(s => Path.GetFileName(Path.GetDirectoryName(s.File)!));
        Assert.Equal((SiteKey.Set, Path.GetFullPath(dir.File("sites/a/keys.config"))), (sites["a"].ValidationKey.State, sites["a"].ValidationKey.From));
        Assert.Equal(SiteKey.Unknown, sites["b"].ValidationKey.State);
    }

    // ---------------------------------------------------------------- web farms

    private const string Machine = @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\machine.config";

    private static readonly SiteKey Auto = new(SiteKey.Auto, null);

    private static SiteMachineKeys Site(string file, string? from, string? name = null, string validation = "HMACSHA256") =>
        new(file, name, from is null ? Auto : new(SiteKey.Set, from), from is null ? Auto : new(SiteKey.Set, from), validation, "AES", null);

    private static Finding[] Keys(string file, char key) => [.. new[] { ("validationKey", CredentialKind.MachineKeyValidationKey, 128), ("decryptionKey", CredentialKind.MachineKeyDecryptionKey, 64) }.Select(k => new Finding
    {
        Analyzer = "web.config", FilePath = file, Location = "configuration/system.web/machineKey/@" + k.Item1, Name = k.Item1, Kind = k.Item2, Value = Hex(key, k.Item3), Confidence = Confidence.High,
    })];

    private static GatherBundle Host(string host, int day, SiteMachineKeys[] sites, params Finding[] findings) => new()
    {
        GatheredAtUtc = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddDays(day), Host = new HostInfo { MachineName = host }, Findings = [.. findings],
        Files = [.. findings.Select(f => f.FilePath).Concat(sites.Select(s => s.File)).Distinct().Select(p => new ScannedFile { Path = p, Analyzer = "web.config" })],
        Metadata = new() { [SiteMachineKeys.Section] = SiteMachineKeys.ToJson(sites) },
    };

    private static string Folder(string name) => $@"D:\sites\{name}\web.config";

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task A_farm_is_warned_when_a_site_has_other_keys_on_a_host(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        IReadOnlyList<FarmDifference> Farm() => Assert.Single(s.FarmViews()).Differences;
        // shop differs; blog has the same; one site is only on WEB02; the unused keys of the computer differ too.
        s.Ingest(Host("WEB01", 1, [Site(Folder("shop"), Folder("shop"), "Shop"), Site(Folder("blog"), Folder("blog"))], [.. Keys(Folder("shop"), 'A'), .. Keys(Folder("blog"), 'B'), .. Keys(Machine, 'E')]));
        s.Ingest(Host("WEB02", 1, [Site(Folder("extra"), null), Site(Folder("shop"), Folder("shop"), "Shop"), Site(Folder("blog"), Folder("blog"))], [.. Keys(Folder("shop"), 'C'), .. Keys(Folder("blog"), 'B'), .. Keys(Machine, 'F')]));
        s.LinkHosts(["WEB01", "WEB02"], "farm");
        var d = Assert.Single(Farm());
        Assert.Equal("The machineKey of Shop", d.Name);
        Assert.Equal(4, d.Values.Count);
        Assert.Contains("same new keys", d.Advice);
        using var viewer = new FindingsViewer(s);
        var shop = s.ListCredentials().First(c => c.DisplayName == "validationKey, Shop on web farm farm");
        Assert.Contains("For Shop on web farm farm. Used by 1 site", MarkdownReport.Credential(await viewer.DetailAsync(shop.Id)));
        Assert.Single(s.MachineKeyUseOf(shop.Id)!.Others);

        var used = s.ListCredentials().ToLookup(c => s.MachineKeyUseOf(c.Id)!.UsedBy!.Count);
        Assert.Equal((4, 8), (used[0].Count(), used[1].Count())); // no site uses the computers' own

        // The same keys but another algorithm is no use either.
        s.Ingest(Host("WEB02", 2, [Site(Folder("shop"), Folder("shop"), "Shop", "SHA1")], Keys(Folder("shop"), 'A')));
        Assert.Contains("SHA1", string.Join(' ', Assert.Single(Farm()).Values.Select(v => v.Setting)));
        s.Ingest(Host("WEB02", 3, [Site(Folder("shop"), Folder("shop"), "Shop")], Keys(Folder("shop"), 'A')));
        Assert.Empty(Farm());
    }

    [Fact]
    public void Keys_that_ASP_NET_makes_itself_are_a_problem_only_for_a_site_that_uses_them()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(Host("WEB01", 1, [Site(Folder("own"), Folder("own")), Site(Folder("none"), null)], Keys(Folder("own"), 'A')));
        s.Ingest(Host("WEB02", 1, [Site(Folder("own"), Folder("own")), Site(Folder("none"), null)], Keys(Folder("own"), 'A')));
        s.LinkHosts(["WEB01", "WEB02"]);
        var d = Assert.Single(Assert.Single(s.FarmViews()).Differences);
        Assert.Equal("The machineKey of " + Folder("none"), d.Name);
        Assert.All(d.Values, v => Assert.False(v.HasCredential));
        Assert.Contains("ASP.NET makes one", d.Advice);
    }

    [Fact]
    public void Sites_match_by_folder_first_and_by_name_when_folders_differ()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(Host("WEB01", 1, [Site(Folder("a"), Folder("a"), "One"), Site(@"E:\x\web.config", @"E:\x\web.config", "Moved")], [.. Keys(Folder("a"), 'A'), .. Keys(@"E:\x\web.config", 'B')]));
        s.Ingest(Host("WEB02", 1, [Site(Folder("a"), Folder("a"), "Uno"), Site(Folder("m"), Folder("m"), "Moved"), Site(Folder("z"), Folder("z"), "One")], [.. Keys(Folder("a"), 'A'), .. Keys(Folder("m"), 'C'), .. Keys(Folder("z"), 'D')]));
        s.LinkHosts(["WEB01", "WEB02"]);
        Assert.Equal("The machineKey of Moved", Assert.Single(Assert.Single(s.FarmViews()).Differences).Name);
    }

    // ---------------------------------------------------------------- linking, rotation and the plan

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void Keys_are_linked_per_site_on_each_host_and_an_unlink_stays(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(Host("WEB01", 1, [], [.. Keys(Folder("shop"), 'A'), .. Keys(Folder("other"), 'A')]));
        s.Ingest(Host("WEB02", 1, [], Keys(Folder("shop"), 'A')));
        var rows = s.ListCredentials();
        Assert.Equal(6, rows.Count); // the same key, but three things to change
        Assert.Equal([2, 2, 2], rows.GroupBy(c => c.GroupId).Select(g => g.Count()));
        Assert.All(rows, c => Assert.NotNull(c.GroupId));
        Assert.Contains(s.ListGroups(), g => g.Label == $"Machine key: {Folder("shop")} on WEB02");
        Assert.Contains(CredentialGrouping.Group([.. rows.Select(CredentialView.From)], CredentialGroupBy.MachineKey), g => g.Label == $"{Folder("shop")} on WEB02" && g.Credentials.Count == 2);

        s.Unlink(rows[0].Id);
        s.Ingest(Host("WEB01", 2, [], [.. Keys(Folder("shop"), 'A'), .. Keys(Folder("other"), 'A')]));
        Assert.Null(s.ListCredentials().Single(c => c.Id == rows[0].Id).GroupId);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_web_farm_links_a_site_and_the_machine_level_across_its_hosts(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        foreach (var (host, folder, key) in new[] { ("WEB01", "a", 'A'), ("WEB02", "b", 'B'), ("WEB03", "a", 'A') }) // WEB02 has it in another folder, with another key
            s.Ingest(Host(host, 1, [Site(Folder(folder), Folder(folder), "Shop")], [.. Keys(Folder(folder), key), .. Keys(Machine, key), .. Keys(Machine.Replace("Framework64", "Framework"), 'C')]));
        int[] Sizes() => [.. s.ListCredentials().GroupBy(c => c.GroupId).Select(g => g.Count()).Order()];
        Assert.Equal([2, 2, 2, 4, 4, 4], Sizes()); // per host: the site, and the machine level with 32-bit and 64-bit
        s.LinkHosts(["WEB01", "WEB02"], "shops");
        Assert.Equal([2, 4, 4, 8], Sizes());
        Assert.Contains(s.ListGroups(), g => g.Label == "Machine key: Shop on web farm shops" && g.Members == 4);
        Assert.Contains(s.ListGroups(), g => g.Label == "Machine key: machine level .NET v4.0.30319 on web farm shops" && g.Members == 8);

        // One new pair for the whole farm, although the old ones differ. WEB03 isn't in it.
        var plan = s.PlanRemediation([s.ListCredentials().First(c => c.DisplayName.Contains("Shop on web farm")).Id], true);
        Assert.Equal(["WEB01", "WEB02"], plan.Hosts.Select(h => h.Host).Order());
        Assert.Single(plan.Items.Select(i => i.MachineKey!.Set).Distinct());
        Assert.All(plan.Items, i => Assert.Null(i.Warning));
        var choice = MachineKeyChoice.Recommended;
        Assert.Equal(2, choice.NewKeys(plan.Items).Values.Distinct().Count());
        Assert.Equal("Machine key: Shop on web farm shops", MachineKeyChoice.Title(plan.Items));
        Assert.Contains("same new key", Assert.Throws<ArgumentException>(() => s.CheckRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, choice.NewKey(i.MachineKey!)))])).Message);

        s.RenameFarm("shops", "stores");
        Assert.Contains(s.ListGroups(), g => g.Label == "Machine key: Shop on web farm stores");
        s.UnlinkHosts(["WEB01"]);
        Assert.Equal([2, 2, 2, 4, 4, 4], Sizes());
        Assert.Contains(s.ListCredentials(), c => c.DisplayName == "validationKey, Shop on WEB01");
    }

    [Fact]
    public void One_key_can_be_rotated_without_the_other()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(Host("WEB01", 1, [], Keys(Folder("shop"), 'A')));
        s.Ingest(Host("WEB01", 2, [], Keys(Folder("shop"), 'B')[0], Keys(Folder("shop"), 'A')[1]));
        var rows = s.ListCredentials();
        Assert.Equal(CredentialStatus.Rotated, rows.Single(c => c.Kind == nameof(CredentialKind.MachineKeyValidationKey)).Status);
        Assert.NotEqual(CredentialStatus.Rotated, rows.Single(c => c.Kind == nameof(CredentialKind.MachineKeyDecryptionKey)).Status);
    }

    [Fact]
    public void Picking_one_key_plans_both()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(Host("WEB01", 1, [], [.. Keys(Folder("shop"), 'A'), .. Keys(Folder("other"), 'B')]));
        var plan = s.PlanRemediation([s.ListCredentials()[0].Id], true);
        Assert.Equal(2, plan.Items.Count);
        Assert.Single(plan.Items.Select(i => i.MachineKey!.Set).Distinct());
        Assert.Single(plan.Items, i => i.MachineKey!.Validation);
        Assert.All(plan.Items, i => Assert.Null(i.Warning));
        Assert.Empty(plan.LeftOut);
    }

    [Fact]
    public async Task The_computers_key_is_changed_for_32_and_64_bit_together()
    {
        using var dir = new TempDir();
        Write(dir, ("sites/none/web.config", Config("")), (Framework + "machine.config", Config(Element('B'))), (Framework.Replace("Framework64", "Framework") + "machine.config", Config(Element('B'))));
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(await Scan(dir));
        var plan = s.PlanRemediation([s.ListCredentials()[0].Id], true);
        Assert.Equal([2, 2], plan.Items.Select(i => i.Places)); // two keys, each in both files
        var choice = MachineKeyChoice.Recommended;
        var script = Assert.Single(s.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, choice.NewKey(i.MachineKey!)) { MachineKey = choice })]));
        Assert.Equal(4, script.Places);
    }

    [Theory]
    [InlineData("AES-256", "", 64)]
    [InlineData("AES-192", "", 48)]
    [InlineData("AES-128", "", 32)]
    [InlineData("", "", 64)]
    [InlineData("", "AES", 64)]
    [InlineData("", "3DES", 48)]
    [InlineData("", "DES", 16)]
    public void New_keys_have_the_length_of_their_algorithm(string choice, string now, int length)
    {
        var c = new MachineKeyChoice("HMACSHA256", choice, "");
        var key = c.NewKey(new(1, false, [now]));
        Assert.Equal(length, key.Length);
        Assert.NotEqual(key, c.NewKey(new(1, false, [now])));
        MachineKeyChoice.CheckKey("x", new(1, false, [now]), key, c);
        Assert.Equal(128, c.NewKey(new(1, true, [])).Length);
    }

    [Fact]
    public void One_set_gets_one_pair_that_fits_every_algorithm_it_keeps()
    {
        RemediationItem Item(long key, bool validation, string now) => new(key, [key], "x", 1) { MachineKey = new(1, validation, [now]) };
        var keys = new MachineKeyChoice("HMACSHA256", "", "").NewKeys([Item(1, true, "SHA1"), Item(2, false, "AES"), Item(3, true, "SHA1"), Item(4, false, "3DES")]);
        Assert.Equal((keys[1], keys[2]), (keys[3], keys[4]));
        Assert.Equal((128, 48), (keys[1].Length, keys[2].Length));
    }

    [Fact]
    public void Only_known_algorithms_and_keys_that_ASP_NET_takes_pass()
    {
        Assert.Throws<ArgumentException>(() => new MachineKeyChoice("HMACSHA256\" x=\"", "AES-256", "").NewKey(new(1, true, [])));
        Assert.Throws<ArgumentException>(() => new MachineKeyChoice("SHA1", "", "").NewKey(new(1, false, ["DES", "AES"])));
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(Host("WEB01", 1, [], Keys(Folder("shop"), 'A')));
        var plan = s.PlanRemediation([s.ListCredentials()[0].Id], true);
        void Check(bool validation, string value, MachineKeyChoice? choice = null) =>
            s.CheckRemediation([.. plan.Items.Where(i => i.MachineKey!.Validation == validation).Select(i => new RemediationEntry(i.CredentialIds, i.Label, value) { MachineKey = choice })]);
        Assert.Throws<ArgumentException>(() => Check(true, "not-hexadecimal"));
        Assert.Throws<ArgumentException>(() => Check(true, Hex('A', 38)));
        Assert.Throws<ArgumentException>(() => Check(false, Hex('1', 40)));
        Assert.Throws<ArgumentException>(() => Check(false, Hex('1', 16), MachineKeyChoice.Recommended)); // DES
        Assert.Throws<ArgumentException>(() => Check(false, Hex('1', 64), new("evil", "AES-256", "")));
        Check(false, Hex('1', 16));
        Check(true, Hex('1', 128), MachineKeyChoice.Recommended);
    }
}
