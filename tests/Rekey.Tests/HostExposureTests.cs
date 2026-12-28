using System.Text.Json.Nodes;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

/// <summary>Which credentials need rotation once people note which hosts are compromised.</summary>
public class HostExposureTests
{
    private static readonly DateTimeOffset Day = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static Finding F(string value, string location = "Api:Key", string path = "app.json") =>
        new() { Analyzer = "test", FilePath = path, Location = location, Name = location, Kind = CredentialKind.ApiKey, Value = value };

    private static GatherBundle B(int day, string host, params Finding[] findings) =>
        new() { GatheredAtUtc = Day.AddDays(day), Host = new HostInfo { MachineName = host }, Findings = [.. findings] };

    private static CredentialRow Of(CredentialStore s, string value) => s.ListCredentials(new() { Replacements = true }).Single(c => c.Holds(value));

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void The_hosts_decide_what_needs_rotation(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("both"), F("only-one", "Other:Key")));
        s.Ingest(B(1, "WEB02", F("both"), F("only-two", "Second:Key")));
        s.Ingest(B(1, "WEB03", F("only-three", "Third:Key")));
        Assert.Null(s.ExposureOf(Of(s, "both").Id));
        Assert.All(s.ListCredentials(), c => Assert.Equal(CredentialStatus.NeedsRotation, c.Status));

        // Nothing is called safe because of what is known about another host.
        var r = s.JudgeHosts(["web01"], HostVerdict.Compromised);
        Assert.Equal((0, 0, 2), (r.ToRotate, r.NotExposed, r.NotJudged));
        Assert.Contains("compromised host WEB01", s.ExposureOf(Of(s, "both").Id));
        Assert.Contains("WEB03 not judged", s.ExposureOf(Of(s, "only-three").Id));

        r = s.JudgeHosts(["WEB02", "WEB03"], HostVerdict.NotCompromised);
        Assert.Equal((0, 2, 0), (r.ToRotate, r.NotExposed, r.NotJudged));
        string[] Statuses() => [.. new[] { "both", "only-one", "only-two", "only-three" }.Select(v => Of(s, v).Status)];
        Assert.Equal([CredentialStatus.NeedsRotation, CredentialStatus.NeedsRotation, CredentialStatus.NotExposed, CredentialStatus.NotExposed], Statuses());
        Assert.Equal(2, s.Summary().NeedsRotation);
        Assert.Equal(["compromised", "not_compromised", "not_compromised"], s.ListHosts().Select(h => h.Verdict));

        // New findings follow what is known, and so does a host whose judgement changes.
        s.Ingest(B(2, "WEB03", F("only-three", "Third:Key"), F("later", "Later:Key")));
        Assert.Equal(CredentialStatus.NotExposed, Of(s, "later").Status);
        Assert.Equal(2, s.JudgeHosts(["WEB03"], null).ToRotate);
        Assert.Equal(CredentialStatus.NeedsRotation, Of(s, "only-three").Status);
        Assert.Equal(CredentialStatus.NotExposed, Of(s, "only-two").Status);
        s.JudgeHosts(["WEB01", "WEB02"], null);
        Assert.All(s.ListCredentials(), c => Assert.Equal(CredentialStatus.NeedsRotation, c.Status));

        Assert.Throws<ArgumentException>(() => s.JudgeHosts(["WEB09"], HostVerdict.Compromised));
        Assert.Throws<ArgumentException>(() => s.JudgeHosts(["WEB01"], "maybe"));
        Assert.Throws<ArgumentException>(() => s.SetStatus([Of(s, "both").Id], CredentialStatus.NotExposed, null));
    }

    [Fact]
    public void A_stolen_secret_counts_wherever_it_works()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("shared"), F("login-a", "Db:Password")));
        s.Ingest(B(1, "WEB02", F("shared", "Else:Token", "other.json"), F("login-b", "Db2:Password", "other.json"), F("own", "Own:Key")));
        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        s.JudgeHosts(["WEB02"], HostVerdict.NotCompromised);
        var elsewhere = s.ListCredentials().Single(c => c.Name == "Else:Token");
        Assert.Equal(CredentialStatus.NeedsRotation, elsewhere.Status);
        Assert.Contains("same secret", s.ExposureOf(elsewhere.Id));
        Assert.Equal(CredentialStatus.NotExposed, Of(s, "login-b").Status);

        Assert.Equal("uses 1 of the same secret(s)", Assert.Single(Assert.Single(s.AffectedBy("web01")).Reasons).Text);

        // The same login under another name.
        s.Link([Of(s, "login-a").Id, Of(s, "login-b").Id], "manual", null);
        var affected = Assert.Single(s.AffectedBy("WEB01"));
        Assert.Equal(("WEB02", HostVerdict.NotCompromised), (affected.Host, affected.Verdict));
        Assert.Equal([[elsewhere.Id], [Of(s, "login-b").Id]], affected.Reasons.Select(r => r.Credentials));
        Assert.Equal("WEB01", Assert.Single(s.AffectedBy("WEB02")).Host); // what would follow
        Assert.Equal(CredentialStatus.NeedsRotation, Of(s, "login-b").Status);
        s.Unlink(Of(s, "login-b").Id);
        Assert.Equal(CredentialStatus.NotExposed, Of(s, "login-b").Status);
        Assert.Equal(CredentialStatus.NotExposed, Of(s, "own").Status);

        // Gone from the host now, but it was there.
        s.Ingest(B(2, "WEB01", F("login-a", "Db:Password")));
        Assert.Equal(CredentialStatus.NeedsRotation, s.GetCredential(elsewhere.Id)!.Status);
        Assert.Contains("compromised", s.ExposureOf(elsewhere.Id));
    }

    [Fact]
    public void What_was_done_or_decided_stays()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("old"), F("risk", "Risk:Key"), F("wanted", "Wanted:Key"), F("never", "Never:Key")));
        s.SetStatus([Of(s, "risk").Id], CredentialStatus.AcceptedRisk, "known");
        s.SetStatus([Of(s, "wanted").Id], CredentialStatus.NeedsRotation, "do it anyway");
        s.Ingest(B(2, "WEB01", F("new"), F("risk", "Risk:Key"), F("wanted", "Wanted:Key"), F("never", "Never:Key")));
        string[] Statuses() => [.. new[] { "old", "new", "risk", "wanted", "never" }.Select(v => Of(s, v).Status)];

        s.JudgeHosts(["WEB01"], HostVerdict.NotCompromised);
        Assert.Equal([CredentialStatus.Rotated, CredentialStatus.Current, CredentialStatus.AcceptedRisk, CredentialStatus.NeedsRotation, CredentialStatus.NotExposed], Statuses());
        // Someone gets in after the rotation: then the new value is known too.
        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        Assert.Equal([CredentialStatus.Rotated, CredentialStatus.NeedsRotation, CredentialStatus.AcceptedRisk, CredentialStatus.NeedsRotation, CredentialStatus.NeedsRotation], Statuses());
        // The answer to that isn't exposed again, although the host still counts as compromised.
        s.Ingest(B(3, "WEB01", F("newer"), F("never2", "Never:Key")));
        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        Assert.Equal((CredentialStatus.Rotated, CredentialStatus.Current), (Of(s, "new").Status, Of(s, "newer").Status));
        Assert.Equal((CredentialStatus.Rotated, CredentialStatus.Current), (Of(s, "never").Status, Of(s, "never2").Status));
    }

    [Fact]
    public void A_changed_value_is_noticed_although_nobody_had_to_change_it()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("old")));
        s.JudgeHosts(["WEB01"], HostVerdict.NotCompromised);
        Assert.Equal(1, s.Ingest(B(2, "WEB01", F("new"))).Rotated);
        Assert.Equal((CredentialStatus.Rotated, CredentialStatus.Current), (Of(s, "old").Status, Of(s, "new").Status));
    }

    [Fact]
    public async Task A_host_that_trusts_a_stolen_SSH_key_gets_a_warning()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        const string print = "SHA256:abc";
        s.Ingest(B(1, "WEB01", new Finding { Analyzer = "t", FilePath = "/home/a/.ssh/id_rsa", Location = "line 1", Name = "key", Kind = CredentialKind.PrivateKey, Value = "the key", Metadata = new Dictionary<string, string> { [FindingKeys.SshKey] = print } }));
        s.Ingest(B(1, "DB01") with { Metadata = new JsonObject { ["sshTrust"] = JsonNode.Parse($$"""[{"file":"/home/ops/.ssh/authorized_keys","account":"ops","keys":[{"fingerprint":"{{print}}","limited":false}]}]""") } });
        Assert.Empty(s.WithinReach());
        Assert.Equal("lets in 1 SSH key(s) from there as ops", Assert.Single(Assert.Single(s.AffectedBy("WEB01")).Reasons).Text);
        Assert.Empty(s.AffectedBy("DB01"));
        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        using var viewer = new FindingsViewer(s);
        var w = Assert.IsType<WithinReachWarning>(Assert.Single((await viewer.HostWarningsAsync("DB01")).Newest));
        Assert.Contains("ops, with key #", Assert.Single(w.Ways));
        s.JudgeHosts(["DB01"], HostVerdict.Compromised);
        Assert.Empty(s.WithinReach());
    }
}
