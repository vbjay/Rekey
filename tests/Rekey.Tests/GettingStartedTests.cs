using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

public class GettingStartedTests
{
    private static SummaryView Summary(int credentials = 0, int toRotate = 0, int bundles = 0, string project = "") => new(credentials, toRotate, 0, bundles, bundles, 0, "Sqlite", "test.db", project);
    private static HostRow Host(string name, string? verdict = null) => new(1, name, null, null, "", "", "", "", 1, 1, null, verdict);
    private static AllowedHosts Allowed(params (string Name, string? Machine)[] hosts) => new([.. hosts.Select(h => new AllowedHost(h.Name, h.Machine, null))], []);

    [Fact]
    public void The_title_names_the_project_and_what_is_left()
    {
        Assert.Equal("Web farm: 3 to rotate - Rekey", ViewerTitle.Window(Summary(5, 3, 1, "Web farm")));
        Assert.Equal("Nothing to rotate - Rekey", ViewerTitle.Window(Summary(5, 0, 1)));
        Assert.StartsWith("Web farm: nothing found yet", ViewerTitle.Window(Summary(project: "Web farm")));
        Assert.StartsWith(ViewerTitle.Name, ViewerTitle.Window(null));
        Assert.Equal("Rekey: Web farm", ViewerTitle.Heading(Summary(project: "Web farm")));
        Assert.EndsWith("- Rekey", ViewerTitle.Window(Summary(project: new string('x', 200)))); // still visible behind a long name
    }

    [Fact]
    public void About_says_who_made_it_and_which_version_it_is()
    {
        Assert.Matches(@"^Copyright © \d{4} Jay Asbury$", About.Copyright);
        Assert.Matches(@"^\d+\.\d+\.\d+( \(build [0-9a-f]{8}\))?$", About.Version);
        Assert.Contains(About.Facts("web viewer"), f => f.Value == "Rekey, web viewer");
    }

    [Fact]
    public void Credentials_know_their_clouds()
    {
        VaultRow Row(long id, string service) => new(id, "x", true, "", false, [], new VaultView(service, "", null, null, false, null, null, null, false));
        var clouds = CloudMark.ByCredential([Row(1, "azure-key-vault"), Row(2, "aws-parameter-store"), Row(2, "azure-key-vault")], [new("aws", [new(3, "key", "", true, [], "", false)], [], [])]);
        Assert.Equal(("azure", "aws azure", "aws"), (clouds[1], clouds[2], clouds[3]));
        Assert.Equal(["AWS", "Azure"], CloudMark.Each(clouds[2]).Select(m => m.Name));
        Assert.Empty(CloudMark.Each(null));
    }

    [Fact]
    public void Steps_are_ticked_off_in_order()
    {
        string? Next(SummaryView s, HostRow[] hosts, AllowedHosts allowed, bool busy = false) => GettingStarted.Of(s, hosts, allowed, busy).Next?.Title;
        Assert.Equal("Allow your computers", Next(Summary(), [], AllowedHosts.None));
        // It names the button of the warning card, because a computer that isn't allowed waits for it and is not scanned.
        Assert.Contains("Add to allowed hosts", GettingStarted.Of(Summary(), [], AllowedHosts.None).Steps[0].Text);
        Assert.Equal("Build a gatherer", Next(Summary(), [], Allowed(("web01", null))));
        Assert.Equal("Run it on each computer", Next(Summary(4, 4, 1), [Host("WEB01")], Allowed(("web01", "WEB01"), ("web02", null))));
        var all = Allowed(("web01", "WEB01"));
        Assert.Equal("Say which hosts were compromised", Next(Summary(4, 4, 1), [Host("WEB01")], all));
        HostRow[] judged = [Host("WEB01", HostVerdict.Compromised)];
        Assert.Equal("Then rotate the secrets", Next(Summary(4, 4, 1), judged, all));
        Assert.Equal("Then rotate the secrets", Next(Summary(4, 0, 1), judged, all, busy: true)); // begun isn't done
        Assert.Null(Next(Summary(4, 0, 1), judged, all));
    }

    /// <summary>With the old access, whoever has it reads the new secrets too.</summary>
    [Fact]
    public void Access_to_a_cloud_comes_before_the_secrets()
    {
        VaultAccess Aws(bool open) => new("aws", [new(1, "key", "", open, ["WEB01"], "", open)], [], open ? ["WEB01 to AWS Parameter Store"] : []);
        GettingStarted Guide(params VaultAccess[] access) => GettingStarted.Of(Summary(4, 4, 1), [Host("WEB01", HostVerdict.Compromised)], Allowed(("web01", "WEB01")), access: access);

        var steps = Guide(Aws(open: true)).Steps.ToList();
        var first = steps.FindIndex(s => s.Title.StartsWith("Replace the access", StringComparison.Ordinal));
        Assert.Equal(steps[first], Guide(Aws(open: true)).Next);
        Assert.Contains("sign out, next account", steps[first + 1].Text);
        Assert.Equal("Then rotate the secrets", steps[first + 2].Title);
        Assert.Equal([GuideTarget.Aws], steps[first].Buttons.Select(b => b.Target));

        Assert.Equal("Then rotate the secrets", Guide(Aws(open: false)).Next?.Title);
        Assert.Null(Guide().Steps[first].Done); // nothing found of it, which doesn't say there is none
        Assert.Equal(2, Guide().Steps[first].Buttons.Count());
    }

    [Fact]
    public async Task Credentials_in_progress_are_not_replaced_yet()
    {
        using var file = new TestDb(StoreProvider.Sqlite);
        using var db = file.Open();
        using var viewer = new FindingsViewer(db);
        Assert.True(GettingStarted.ShowFirst(await viewer.SummaryAsync()));
        db.Ingest(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow, Host = new HostInfo { MachineName = "WEB01" }, Findings = [new() { Analyzer = "test", FilePath = "app.json", Location = "Api:Key", Name = "Api:Key", Kind = CredentialKind.ApiKey, Value = "fake-not-real" }] });
        await viewer.JudgeHostsAsync(["WEB01"], HostVerdict.Compromised);
        Assert.False(GettingStarted.ShowFirst(await viewer.SummaryAsync()));
        var id = (await viewer.CredentialsAsync()).Single().Id;
        async Task<bool?> Replaced() => (await GettingStarted.LoadAsync(viewer)).Steps.Single(s => s.Target == GuideTarget.Remediation).Done;
        await viewer.SetStatusAsync([id], CredentialStatus.InProgress, null, false);
        Assert.False(await Replaced());
        await viewer.SetStatusAsync([id], CredentialStatus.Rotated, null, false);
        Assert.True(await Replaced());
    }
}
