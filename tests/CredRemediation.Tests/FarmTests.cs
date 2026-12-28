using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class FarmTests
{
    private const string Site = @"C:\inetpub\shop\appsettings.json";

    private static Finding F(string value, string path = Site, string location = "Smtp:Password") => new()
    {
        Analyzer = "test", FilePath = path, Location = location, Name = location, Kind = CredentialKind.Password, Value = value,
    };

    private static GatherBundle B(string host, int day, params Finding[] findings) => new()
    {
        GatheredAtUtc = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddDays(day), Host = new HostInfo { MachineName = host }, Findings = [.. findings],
        Files = [.. findings.Select(f => f.FilePath).Append(Site).Distinct().Select(p => new ScannedFile { Path = p, Analyzer = "test" })],
    };

    private static IReadOnlyList<FarmDifference> Differences(CredentialStore s) => Assert.Single(s.FarmViews()).Differences;

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void Hosts_of_a_farm_that_disagree_are_found(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1"), F("fake-same", location: "Queue:Password")));
        s.Ingest(B("WEB02", 1, F("fake-value-2"), F("fake-same", location: "Queue:Password")));
        s.Ingest(B("WEB03", 1, F("fake-value-1"), F("fake-extra", location: "Only:Here")));
        s.Ingest(B("SQL01", 1, F("fake-value-3")));
        Assert.Empty(s.FarmViews()); // unrelated hosts may differ

        Assert.Equal("shop", s.LinkHosts(["web01", "WEB02", "WEB03"], "shop"));
        Assert.Equal(["shop", "shop", "shop"], s.ListHosts().Where(h => h.MachineName != "SQL01").Select(h => h.Farm));
        var d = Assert.Single(Differences(s));
        Assert.Equal("Smtp:Password", d.Name);
        Assert.Equal([("WEB01", 1), ("WEB02", 2), ("WEB03", 1)], d.Values.Select(v => (v.Host, v.Value)));
        Assert.Contains("value 1 on WEB01, WEB03; value 2 on WEB02", d.Text);

        s.Ingest(B("WEB02", 2, F("fake-value-1"), F("fake-same", location: "Queue:Password"))); // only what a host has now counts
        Assert.Empty(Differences(s));
    }

    [Fact]
    public void A_setting_that_is_gone_from_the_file_no_longer_differs()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1")));
        s.Ingest(B("WEB02", 1, F("fake-value-2")));
        s.LinkHosts(["WEB01", "WEB02"]);
        Assert.Single(Differences(s));
        s.Ingest(B("WEB02", 2));
        Assert.Empty(Differences(s));
    }

    [Fact]
    public void The_same_site_can_be_in_another_folder_but_two_sites_on_a_host_are_not_mixed_up()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1", "/srv/shop/appsettings.json")));
        s.Ingest(B("WEB02", 1, F("fake-value-2", "/opt/shop/appsettings.json")));
        s.LinkHosts(["WEB01", "WEB02"]);
        Assert.Single(Differences(s));

        s.Ingest(B("WEB02", 2, F("fake-value-1", "/srv/shop/appsettings.json"), F("fake-value-2", "/opt/shop/appsettings.json")));
        Assert.Empty(Differences(s));
    }

    [Fact]
    public void False_positives_are_no_alert()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1")));
        s.Ingest(B("WEB02", 1, F("fake-value-2")));
        s.LinkHosts(["WEB01", "WEB02"]);
        s.SetStatus(s.ListCredentials().Select(c => c.Id).ToList(), CredentialStatus.FalsePositive, null);
        Assert.Empty(Differences(s));
    }

    [Fact]
    public void A_host_is_in_one_farm_and_a_farm_has_at_least_two()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        foreach (var h in new[] { "A1", "A2", "B1", "B2" }) s.Ingest(B(h, 1));
        Assert.Throws<ArgumentException>(() => s.LinkHosts(["A1"]));
        Assert.Throws<ArgumentException>(() => s.LinkHosts(["A1", "NOPE"]));
        Assert.Equal("Web farm 1", s.LinkHosts(["A1", "A2"]));
        Assert.Equal("Web farm 1", s.LinkHosts(["A1", "B1"])); // joins the farm one of them is in
        Assert.Equal(["A1", "A2", "B1"], Assert.Single(s.Farms()).Hosts);
        Assert.Equal("other", s.LinkHosts(["B1", "B2"], "other"));
        Assert.Equal(["A1", "A2"], s.Farms().Single(f => f.Name == "Web farm 1").Hosts);
        Assert.Throws<ArgumentException>(() => s.RenameFarm("other", "WEB FARM 1")); // taken
        Assert.Throws<ArgumentException>(() => s.RenameFarm("other", " "));
        Assert.Throws<KeyNotFoundException>(() => s.RenameFarm("nope", "x"));
        Assert.Equal("Shop", s.RenameFarm("OTHER", " Shop "));
        Assert.Equal("Shop", s.ListHosts().Single(h => h.MachineName == "B2").Farm);
        Assert.Equal(1, s.UnlinkHosts(["b2"]));
        Assert.Equal("Web farm 1", Assert.Single(s.Farms()).Name);
    }

    [Fact]
    public async Task Details_and_Markdown_show_the_difference_and_no_secret()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1")));
        s.Ingest(B("WEB02", 1, F("fake-value-2")));
        using var viewer = new FindingsViewer(s);
        await viewer.LinkHostsAsync(["WEB01", "WEB02"], "shop|<b>");
        var id = (await viewer.CredentialsAsync())[0].Id;
        var detail = await viewer.DetailAsync(id);
        Assert.Single(detail.Differences);
        foreach (var md in new[] { MarkdownReport.Credential(detail), await MarkdownReport.FullAsync(viewer) })
        {
            Assert.Contains("## ⚠ Different values", md);
            Assert.Contains("| WEB02 | 2 |", md);
            Assert.DoesNotContain("fake-value", md);
            Assert.DoesNotContain("<b>", md);
        }
        Assert.Contains("## Web farms", await MarkdownReport.FullAsync(viewer));
        Assert.Equal(2, await viewer.UnlinkHostsAsync(["WEB01", "WEB02"]));
        Assert.Empty((await viewer.DetailAsync(id)).Differences);
    }

    [Fact]
    public async Task The_same_setting_on_hosts_outside_a_farm_is_proposed_whatever_its_value()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1")));
        s.Ingest(B("BATCH7", 1, F("fake-value-2")));
        s.Ingest(B("OTHER", 1, F("fake-value-3", @"D:\x\settings.json"))); // another file
        using var viewer = new FindingsViewer(s);
        var p = Assert.Single(await viewer.LinkBySettingAsync(false));
        Assert.Equal(2, p.CredentialIds.Count);
        Assert.Contains("Smtp:Password in " + Site, p.Reason);
        Assert.Contains("Their secrets differ", p.Warning);
        Assert.False(p.CanCheckAll);

        await viewer.LinkBySettingAsync(true); // never by itself: a person decides
        Assert.Empty(s.ListGroups());
        await viewer.ApplyProposalsAsync([p]);
        Assert.Equal(2, Assert.Single(s.ListGroups()).Members);
        Assert.Equal("already linked", Assert.Single(await viewer.LinkBySettingAsync(false)).Result);
    }

    [Theory]
    [InlineData("Password", false, false)] // too common to mean the same in another folder
    [InlineData("Password", true, true)]
    [InlineData("Stripe:SecretKey", false, true)]
    public void In_another_folder_the_name_or_a_farm_must_say_that_it_is_the_same(string key, bool farm, bool found)
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1", "/srv/a/app.json", key)));
        s.Ingest(B("WEB02", 1, F("fake-value-2", "/srv/b/app.json", key)));
        if (farm) s.LinkHosts(["WEB01", "WEB02"]);
        Assert.Equal(found ? 1 : 0, s.LinkBySetting(dryRun: true).Count);
    }

    [Fact]
    public void Another_login_in_the_same_setting_is_another_account()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        Finding Db(string login, string value) => F(value, location: "ConnectionStrings:Main") with { Scope = "sql|db1|" + login, Endpoint = new CredentialEndpoint { Service = "mssql", Host = "db1", Login = login } };
        s.Ingest(B("WEB01", 1, Db("app", "fake-value-1")));
        s.Ingest(B("WEB02", 1, Db("report", "fake-value-2")));
        s.Ingest(B("WEB03", 1, Db("app", "fake-value-3")));
        var p = Assert.Single(s.LinkBySetting(dryRun: true));
        Assert.DoesNotContain(s.ListCredentials().Single(c => c.EndpointLogin == "report").Id, p.CredentialIds);
    }

    [Fact]
    public void Farms_travel_with_the_project()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B("WEB01", 1, F("fake-value-1")));
        s.Ingest(B("WEB02", 1, F("fake-value-2")));
        s.LinkHosts(["WEB01", "WEB02"], "shop");
        var file = s.ExportProject();
        s.NewProject("empty", new ProjectOptions { SaveCurrent = false });
        Assert.Empty(s.Farms());
        s.ImportProject(file, null, new ProjectOptions { SaveCurrent = false });
        Assert.Single(Differences(s));
    }

    [Fact]
    public void Logs_opens_Seq_or_says_there_is_none()
    {
        List<string> opened = [];
        var cfg = new IntakeConfig 
        {
            Database = "x", DatabaseKeyFile = "x", PrivateKey = "x", PrivateKeyPasswordFile = "x", PublicKey = "x", Inbox = "x", TlsCertificate = "x", TlsCertificatePasswordFile = "x", UploadTokensFile = "x",
        };
        Assert.Contains("no log viewer", ViewerLink.OpenLogs(cfg, null, opened.Add));
        Assert.Contains("http://logs.corp.test:5341", ViewerLink.OpenLogs(cfg with { SeqUrl = "http://logs.corp.test:5341" }, null, null));
        Assert.Empty(opened);
        ViewerLink.OpenLogs(cfg with { SeqUrl = "http://logs.corp.test:5341" }, null, opened.Add);
        Assert.Equal(["http://logs.corp.test:5341"], opened);
        Assert.Throws<ArgumentException>(() => ViewerLink.OpenLogs(cfg with { SeqUrl = "calc.exe" }, null, opened.Add));
        Assert.Single(opened);
    }
}
