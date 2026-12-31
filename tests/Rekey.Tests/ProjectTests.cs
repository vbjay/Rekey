using System.Text;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

public class ProjectTests : ProjectRun
{
    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void New_project_starts_empty_and_keeps_dns_settings_unless_told_not_to(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        var bundle = Bundle();
        Fill(s, bundle);
        var r = s.NewProject("  Contoso  ", Discard);
        Assert.Equal(("Contoso", null), (r.Project, r.SavedTo));
        Assert.Equal("Contoso", s.ProjectName);
        Assert.Empty(s.ListCredentials());
        Assert.Empty(s.ListHosts());
        Assert.Empty(s.ListGroups());
        Assert.Equal(["corp.example.test"], s.ListDnsSuffixes());
        Assert.Equal("manual", Assert.Single(s.ListResolutions()).Source);
        Assert.False(s.Ingest(bundle).AlreadyIngested); // the same bundle can go into the new project
        Assert.True(s.ListCredentials()[0].Holds("fake-value-1"));

        s.NewProject(null, Discard with { KeepDnsSettings = false });
        Assert.False(s.ProjectHasData);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void New_project_saves_the_current_one_and_import_brings_it_back(StoreProvider provider)
    {
        using var dir = new TempDir();
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.ProjectsFolder = dir.File("projects");
        s.RenameProject("Contoso / web: tier?");
        Fill(s, Bundle());
        s.SetStatus([1], CredentialStatus.InProgress, "ticket 1");
        var saved = s.NewProject("Next", new ProjectOptions()).SavedTo!;
        Assert.StartsWith(Path.Combine(s.ProjectsFolder, "Contoso-web-tier-"), saved);
        Assert.Equal(saved, Assert.Single(s.ProjectFiles()).Path);
        Assert.NotEqual("SQLite format 3", Encoding.ASCII.GetString(File.ReadAllBytes(saved), 0, 15));
        Assert.Throws<InvalidDataException>(() => CredentialStore.Open(saved, "wrong-key", createIfMissing: false));
        s.Ingest(Bundle("WEB99", "fake-value-9"));

        var before = File.ReadAllBytes(saved);
        var r = s.ImportProject(saved, null, new ProjectOptions());
        Assert.Equal(("Contoso / web: tier?", 2, 1), (r.Project, r.Credentials, r.Hosts));
        Assert.Contains("Next-", r.SavedTo);
        Assert.Equal(before, File.ReadAllBytes(saved));
        Assert.Equal([true, true], s.ListCredentials().Select(c => c.Holds("fake-value-1")));
        Assert.Equal("ticket 1", s.GetCredential(1).StatusNote);
        Assert.Single(s.ListGroups());
        Assert.Equal(["corp.example.test"], s.ListDnsSuffixes());
        Assert.Empty(Directory.GetFiles(dir.Path, "*.partial*", SearchOption.AllDirectories));

        // An empty project has nothing to save.
        s.NewProject(null, Discard with { KeepDnsSettings = false });
        Assert.Null(s.ImportProject(r.SavedTo!, null, new ProjectOptions()).SavedTo);
        Assert.Equal("Next", s.ProjectName);
    }

    [Fact]
    public void Hashes_for_another_key_pair_are_refused_until_a_new_project()
    {
        using var dir = new TempDir();
        using var a = System.Security.Cryptography.RSA.Create(3072);
        using var s = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        s.ProjectsFolder = dir.File("projects");
        s.Ingest(Bundle());
        var export = s.ExportProject();
        s.HashFor(a); // as after setting up again, with new keys
        Assert.Contains("another key pair", Assert.Throws<InvalidDataException>(() => s.Ingest(Bundle())).Message);
        Assert.All(s.ListCredentials(), c => Assert.Equal(CredentialStatus.NeedsRotation, c.Status)); // and nothing counts as changed
        s.NewProject("next", new ProjectOptions { SaveCurrent = false });
        s.Ingest(Bundle());
        s.ImportProject(export, null, new ProjectOptions { SaveCurrent = false });
        Assert.Throws<InvalidDataException>(() => s.Ingest(Bundle()));
    }

    [Fact]
    public void Reset_key_then_export_uses_the_new_key()
    {
        using var dir = new TempDir();
        using var s = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        s.Ingest(Bundle());
        s.ResetDbKey(TestDb.Key, "second-key-not-real");
        using var copy = CredentialStore.Open(s.ExportProject(), "second-key-not-real", createIfMissing: false);
        Assert.True(copy.ListCredentials()[0].Holds("fake-value-1"));
    }

    [Fact]
    public void Nothing_is_replaced_when_saving_or_reading_fails()
    {
        using var dir = new TempDir();
        using var s = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        Fill(s, Bundle());
        File.WriteAllText(dir.File("junk.credproj"), new string('x', 5000));
        Assert.Throws<InvalidOperationException>(() => s.ImportProject(dir.File("junk.credproj"), null, new ProjectOptions()));
        Assert.Throws<InvalidOperationException>(() => s.ImportProject(dir.File("missing.credproj"), null, new ProjectOptions()));
        Assert.Throws<InvalidOperationException>(() => s.ImportProject(s.DatabasePath, null, new ProjectOptions()));
        Assert.Empty(s.ProjectFiles());
        File.WriteAllText(s.ProjectsFolder, "a file where the folder should go");
        Assert.ThrowsAny<Exception>(() => s.NewProject("x", new ProjectOptions()));
        Assert.Equal(2, s.ListCredentials().Count);
    }

    [Fact]
    public async Task Viewer_asks_before_discarding_and_refuses_changes_meant_for_another_project()
    {
        using var dir = new TempDir();
        using var s = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        using var s2 = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        s.Ingest(Bundle());
        var log = new TestLog();
        using var viewer = new FindingsViewer(s, log.Logger);
        using var other = new FindingsViewer(s2);
        await viewer.LinkAsync([1, 2], null);
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.NewProjectAsync("n", Discard, "yes"));
        Assert.Equal(2, s.ListCredentials().Count);
        var generation = viewer.Generation;
        await viewer.NewProjectAsync("n", Discard, " discard ");
        Assert.NotEqual(generation, viewer.Generation);
        Assert.Null(viewer.NextUndo);
        Assert.Contains(log.Lines, l => l.Contains("NOT saved"));

        // Same numbers, different project: the other window must refresh first.
        s.Ingest(Bundle("NEW", "fake-value-2"));
        await Assert.ThrowsAsync<InvalidOperationException>(() => other.SetStatusAsync([1], CredentialStatus.Rotated, null, false));
        await Assert.ThrowsAsync<InvalidOperationException>(() => other.LinkAsync([1, 2], null));
        Assert.Equal("n", (await other.SummaryAsync()).Project);
        await other.SetStatusAsync([1], CredentialStatus.Rotated, null, false);
    }
}

/// <summary>Projects go from one database to another, whole.</summary>
public class ProjectMoveTests : ProjectRun
{
    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_password_export_opens_in_another_database_and_open_connections_follow(StoreProvider provider)
    {
        using var dir = new TempDir();
        var file = dir.File("handover.credproj");
        using (var a = CredentialStore.Open(dir.File("a.db"), "first-db-key-not-real"))
        {
            Fill(a, Bundle());
            Assert.Throws<ArgumentException>(() => a.ExportProject(file, "short"));
            Assert.Equal(file, a.ExportProject(file, Password));
            Assert.Throws<InvalidOperationException>(() => a.ExportProject(file, Password)); // never overwrites
        }

        using var db = new TestDb(provider);
        using var b = db.Open();
        using var intake = db.Open(); // like 'serve', opened before the import
        b.Ingest(Bundle("OLD", "fake-value-7"));
        foreach (var wrong in new[] { null, "wrong-password-here" })
            Assert.Throws<InvalidOperationException>(() => b.ImportProject(file, wrong, Discard));
        Assert.True(b.ListCredentials()[0].Holds("fake-value-7"));

        b.ImportProject(file, Password, Discard);
        // The other connection reads and writes with the imported project's own data key.
        Assert.True(intake.ListCredentials()[0].Holds("fake-value-1"));
        Assert.Equal(0, intake.Ingest(Bundle("WEB02")).NewCredentials);
        Assert.Equal(1, intake.Ingest(new GatherBundle { Host = new HostInfo { MachineName = "WEB03" }, Findings = [F("fake-value-3", "z.json", "Other:Thing")] }).NewCredentials);
        Assert.Contains(b.ListCredentials(), c => c.Holds("fake-value-3"));
        b.Dispose();
        intake.Dispose();
        using var again = db.Open();
        Assert.Equal(3, again.ListCredentials().Count);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_project_moves_between_engines_with_everything_in_it(StoreProvider provider)
    {
        using var dir = new TempDir();
        using var db = new TestDb(provider);
        using var server = db.Open();
        server.ProjectsFolder = dir.File("projects");
        server.Ingest(Bundle("GONE", "fake-value-0")); // so the numbers don't start at 1
        server.NewProject("Moved", Discard);
        Fill(server, Bundle());
        server.SetStatus([server.ListCredentials()[0].Id], CredentialStatus.Rotated, "ticket 1");
        var report = Everything(server);

        using var file = CredentialStore.Open(dir.File("file.db"), TestDb.Key);
        file.ImportProject(server.ExportProject(password: Password), Password, Discard);
        Assert.Equal(report, Everything(file));

        server.NewProject("Other", Discard with { KeepDnsSettings = false });
        server.ImportProject(file.ExportProject(), null, Discard);
        Assert.Equal(report, Everything(server));

        // New rows get numbers of their own, also in tables that were only copied into.
        var highest = server.ListCredentials().Max(c => c.Id);
        server.Ingest(Bundle("WEB02", "fake-value-2"));
        server.LinkBySecret(dryRun: false);
        Assert.True(server.ListCredentials().Max(c => c.Id) > highest);
    }

    private static string Everything(CredentialStore s) => System.Text.Json.JsonSerializer.Serialize(new
    {
        s.ProjectName, Credentials = s.ListCredentials().Select(c => new { c, Findings = s.FindingsFor(c.Id), History = s.HistoryFor(c.Id) }),
        Hosts = s.ListHosts(), Links = s.ListGroups().Select(g => s.LinksFor(g.GroupId)), Suffixes = s.ListDnsSuffixes(), Names = s.ListResolutions().Select(r => r.ToString()),
    });

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Nothing_written_during_an_export_or_a_replacement_is_lost(StoreProvider provider)
    {
        using var dir = new TempDir();
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.ProjectsFolder = dir.File("projects");
        s.Ingest(Bundle());
        using var stop = new CancellationTokenSource();
        var hosts = 0;
        var writer = Task.Run(() =>
        {
            using var intake = db.Open();
            while (!stop.IsCancellationRequested) intake.Ingest(Bundle($"H{++hosts:000}", $"fake-value-h{hosts}"));
        });
        var saved = Enumerable.Range(1, 4).Select(i => { Thread.Sleep(50); return s.NewProject($"p{i}", new ProjectOptions()).SavedTo; }).OfType<string>().ToList();
        stop.Cancel();
        await writer;
        // Every host is in exactly one project, with a value that its key opens.
        var values = s.ListCredentials().Select(c => c.SecretHash).ToList();
        foreach (var f in saved)
        {
            using var old = CredentialStore.Open(f, TestDb.Key, createIfMissing: false);
            values.AddRange(old.ListCredentials().Select(c => c.SecretHash));
        }
        Assert.Equal(2 * (hosts + 1), values.Count);
        Assert.Equal(hosts + 1, values.Distinct().Count());
    }
}

public abstract class ProjectRun
{
    protected const string Password = "export-password-not-real";
    protected static readonly ProjectOptions Discard = new() { SaveCurrent = false };

    protected static Finding F(string value, string file, string location) =>
        new() { Analyzer = "t", FilePath = file, Location = location, Name = "ApiKey", Kind = CredentialKind.ApiKey, Value = value };

    protected static GatherBundle Bundle(string host = "WEB01", string value = "fake-value-1") => new()
    {
        Host = new HostInfo { MachineName = host },
        Findings = [F(value, "a.json", "Stripe:ApiKey"), F(value, "b.json", "Payments:Stripe:ApiKey")],
        Files = [new ScannedFile { Path = "a.json", Analyzer = "t", Size = 1, }],
        Errors = [new GatherError("c.json", "denied")],
        DnsResolutions = [new DnsResolution { Name = "sql01", Addresses = ["10.0.0.1"] }],
    };

    protected static void Fill(CredentialStore s, GatherBundle b)
    {
        s.Ingest(b);
        s.LinkBySecret(dryRun: false);
        s.AddDnsSuffix("corp.example.test");
        s.AddAlias("sql01", "10.0.0.2");
    }
}
