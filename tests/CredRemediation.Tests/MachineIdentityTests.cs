using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class MachineIdentityTests
{
    private static List<string> Id(string hw, string os, string drive, params string[] macs) =>
        [MachineIdentity.Item("hardware", hw), MachineIdentity.Item("os", os), MachineIdentity.Item("drive", drive), .. macs.Select(m => MachineIdentity.Item("network", m))];

    [Fact]
    public void This_computer_has_a_steady_identity_that_shows_no_raw_values()
    {
        var a = MachineIdentity.Collect();
        Assert.NotEmpty(a);
        Assert.Equal(a, MachineIdentity.Collect());
        Assert.All(a, i => Assert.Matches("^(hardware|os|drive|network):[0-9a-f]{64}$", i));
        if (OperatingSystem.IsWindows()) Assert.Equal(["drive", "hardware", "os"], a.Select(i => i.Split(':')[0]).Where(k => k != "network").Order());
    }

    [Fact]
    public void Metadata_names_the_parts_but_not_their_values()
    {
        var ctx = new CredRemediation.Core.Metadata.MetadataContext { CommandLine = [], MachineName = "A" };
        var f = CredRemediation.Core.Metadata.MetadataCollector.Collect(CredRemediation.Core.Metadata.MetadataCollector.Discover(), ctx)["fingerprint"]!;
        Assert.Equal(MachineIdentity.Version, (int)f["version"]!);
        Assert.Equal(MachineIdentity.Collect().Select(i => i.Split(':')[0]).Distinct(), f["parts"]!.AsArray().Select(x => (string)x!));
        Assert.All(MachineIdentity.Collect(), i => Assert.DoesNotContain(i.Split(':')[1], f.ToJsonString()));
    }

    [Fact]
    public void Changing_the_parts_later_does_not_break_remembered_computers()
    {
        var old = Id("h", "o", "d", "aa");
        List<string> next = [MachineIdentity.Item("hardware", "h"), MachineIdentity.Item("os", "o"), MachineIdentity.Item("tpm", "t")];
        string[] nextParts = ["hardware", "os", "tpm"]; // drops drive and network, adds tpm
        Assert.Empty(MachineIdentity.Differences(old, next, nextParts));
        Assert.Equal(["operating system id"], MachineIdentity.Differences(old, [next[0], MachineIdentity.Item("os", "x"), next[2]], nextParts));
        Assert.NotEmpty(MachineIdentity.Differences(old, next)); // the same bundle can't leave parts out by calling itself version 1
        Assert.Empty(MachineIdentity.Differences(next, old)); // an old gatherer after the update
        Assert.NotEmpty(MachineIdentity.Differences(old, [next[2]], ["tpm"])); // nothing to compare is not a match

        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.RememberMachine("A", old, 1);
        s.RememberMachine("A", next, 2);
        Assert.Empty(s.MachineDifferences("a", old));
        s.RememberMachine("A", old, 1); // an older gatherer doesn't undo the update
        Assert.Contains("network cards", MachineIdentity.Differences(old, next));
        Assert.Empty(s.MachineDifferences("A", Id("h", "o", "other", "bb")));
    }

    [Fact]
    public void A_newer_fingerprint_than_the_intake_knows_is_not_loaded()
    {
        using var dir = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        File.WriteAllBytes(dir.File("a.credbundle"), BundleSerializer.Write(new GatherBundle { Host = new HostInfo { MachineName = "A", Identity = Id("h", "o", "d"), IdentityVersion = 99 } }, pub));
        var intake = new Intake(s, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), true);
        Assert.Contains("Update credrem", Assert.Throws<InvalidDataException>(() => intake.IngestFile(dir.File("a.credbundle"))).Message);
        intake.Dispose();
    }

    [Theory]
    [InlineData("WEB01", "WEB01", "", null)]
    [InlineData("WEB01", null, null, null)]
    [InlineData("WEB01", "WEB01", "corp.example.test", "WEB01.corp.example.test")]
    [InlineData("WEB01", "web01.corp.example.test", "", "web01.corp.example.test")]
    [InlineData("WEB01", "host.docker.internal", "", null)]
    [InlineData("web01.example.test", "x", "", "web01.example.test")]
    public void Fqdn_is_a_full_name_or_nothing(string host, string? answer, string? domain, string? expected) =>
        Assert.Equal(expected, HostInfoCollector.FullName(host, answer, domain, null).Name);

    [Theory]
    [InlineData("WEB01", "", "WEB01.home.example.test", "network connection")] // no domain: what the network gives
    [InlineData("web01.corp.example.test", "", "web01.corp.example.test", "dns")]
    [InlineData("WEB01", "corp.example.test", "WEB01.corp.example.test", "computer domain")]
    public void The_connection_suffix_is_used_only_when_nothing_better_is_known(string answer, string domain, string expected, string source) =>
        Assert.Equal((expected, source), HostInfoCollector.FullName("WEB01", answer, domain, ".home.example.test."));

    [Fact]
    public void The_dns_name_of_the_address_is_used_when_it_is_this_computers()
    {
        (string?, string?) Name(params string[] names) => HostInfoCollector.FullName("WEB01", "WEB01", "", "home.example.test", names);
        Assert.Equal(("web01.corp.example.test", "dns"), Name("gateway.example.test", "web01.corp.example.test."));
        Assert.Equal(("WEB01.home.example.test", "network connection"), Name("gateway.example.test", "web012.example.test", "WEB01")); // someone else's name, or no domain
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_bare_name_is_not_stored_as_fqdn(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        string? After(string? fqdn) { s.Ingest(new GatherBundle { Host = new HostInfo { MachineName = "WEB01", Fqdn = fqdn } }); return s.ListHosts().Single().Fqdn; }
        Assert.Null(After("WEB01"));
        Assert.Equal("web01.example.test", After("web01.example.test"));
        Assert.Equal("web01.example.test", After("WEB01"));
    }

    [Fact]
    public void Every_value_must_match_but_one_shared_network_card_is_enough()
    {
        var known = Id("h", "o", "d", "aa", "bb");
        Assert.Empty(MachineIdentity.Differences(known, Id("H", "{O}", "d ", "bb", "dock")));
        Assert.Equal(["hardware id"], MachineIdentity.Differences(known, Id("x", "o", "d", "aa")));
        Assert.Equal(["operating system id"], MachineIdentity.Differences(known, Id("h", "x", "d", "aa")));
        Assert.Equal(["system drive serial number"], MachineIdentity.Differences(known, Id("h", "o", "x", "aa")));
        Assert.Equal(["network cards"], MachineIdentity.Differences(known, Id("h", "o", "d", "x")));
        Assert.Equal(["network cards"], MachineIdentity.Differences(known, Id("h", "o", "d")));
        Assert.Equal(4, MachineIdentity.Differences(known, []).Count);
    }

    [Fact]
    public void A_forged_bundle_cannot_mark_another_servers_secret_rotated()
    {
        using var dir = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        var intake = new Intake(s, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), true);
        var start = DateTimeOffset.UtcNow.AddHours(-1);
        string Bundle(int minute, string value, List<string>? id, string host = "SQL01")
        {
            var b = new GatherBundle
            {
                GatheredAtUtc = start.AddMinutes(minute), Host = new HostInfo { MachineName = host, Identity = id },
                Findings = [new Finding { Analyzer = "t", FilePath = "app.json", Location = "Api:Key", Name = "Api:Key", Kind = CredentialKind.ApiKey, Value = value }],
            };
            var file = dir.File($"{b.BundleId}.credbundle");
            File.WriteAllBytes(file, BundleSerializer.Write(b, pub));
            return file;
        }

        var (sql, web) = (Id("h1", "o1", "d1", "aa"), Id("h2", "o2", "d2", "bb"));
        intake.IngestFile(Bundle(1, "real", sql));
        intake.IngestFile(Bundle(1, "web", web, "WEB01"));
        foreach (var forged in new[] { web, null, [] })
            Assert.StartsWith("NOT LOADED", Assert.Throws<InvalidDataException>(() => intake.IngestFile(Bundle(2, "forged", forged, "sql01"))).Message);
        Assert.Contains("future", Assert.Throws<InvalidDataException>(() => intake.IngestFile(Bundle(600000, "forged", sql))).Message);
        Assert.Equal(CredentialStatus.NeedsRotation, s.ListCredentials().Single(c => c.SecretValue == "real").Status);

        // A new project still knows the computers. The real one still works, and new hardware works once accepted.
        s.NewProject("next", new ProjectOptions { SaveCurrent = false });
        Assert.Throws<InvalidDataException>(() => intake.IngestFile(Bundle(3, "forged", web)));
        intake.IngestFile(Bundle(4, "real", sql));
        var rebuilt = Id("h1", "o9", "d9", "aa");
        var file = Bundle(5, "changed", rebuilt);
        Assert.Contains("other operating system id, system drive serial number", Assert.Throws<InvalidDataException>(() => intake.IngestFile(file)).Message);
        Assert.Contains("1 rotated", intake.IngestFile(file, accept: true));
        intake.IngestFile(Bundle(6, "changed", rebuilt));
        Assert.Throws<InvalidDataException>(() => intake.IngestFile(Bundle(7, "real", sql)));
        intake.Dispose();
    }
}
