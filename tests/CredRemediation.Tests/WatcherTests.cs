using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class WatcherTests(KeyPairFixture keys) : IClassFixture<KeyPairFixture>
{
    [Fact]
    public async Task Bad_bundles_are_set_aside_and_good_ones_still_load()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pub = keys.Public;
        GatherBundle B() => new() { Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } };
        void Put(string name, byte[] b) => File.WriteAllBytes(inbox.File(name + ".credbundle"), b);

        Put("1-empty", []);
        Put("2-null", "null"u8.ToArray());
        Put("3-incomplete", System.Text.Encoding.UTF8.GetBytes($$"""{"format":"credrem-bundle","version":1,"encryption":"{{BundleSerializer.EncryptionRsaAesGcm}}","keyId":"{{BundleKeys.KeyId(pub)}}","payload":"AAAA"}"""));
        Put("4-null-finding", BundleSerializer.Write(B() with { Findings = [null!] }, pub));
        Put("5-null-list", BundleSerializer.Write(B() with { Roots = null! , Files = [null!] }, pub));
        Put("6-wrong-key", "{\"format\":\"credrem-bundle\",\"version\":1,\"encryption\":\"x\\nFAKE LOG LINE\",\"payload\":\"\"}"u8.ToArray());
        Put("7-good", BundleSerializer.Write(B(), pub));

        var log = new TestLog();
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.FromSeconds(1), once: true, autoLink: false, log.Logger, default);
        intake.Dispose();

        Assert.Empty(Directory.GetFiles(inbox.Path, "*.credbundle"));
        Assert.Equal("7-good.credbundle", Path.GetFileName(Assert.Single(Directory.GetFiles(inbox.File("processed")))));
        Assert.Equal(6, Directory.GetFiles(inbox.File("failed"), "*.error.txt").Length);
        Assert.Single(s.ListHosts()); // a bundle that fails part-way leaves nothing behind
        Assert.DoesNotContain(log.Lines, l => l.Contains('\n'));
    }

    [Fact]
    public async Task A_file_in_use_is_tried_again_instead_of_failing()
    {
        if (!OperatingSystem.IsWindows()) return; // other systems don't lock open files
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pub = keys.Public;
        var file = inbox.File("a.credbundle");
        File.WriteAllBytes(file, BundleSerializer.Write(new GatherBundle { Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } }, pub));
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddMinutes(-1));
        var retried = new TaskCompletionSource();
        var intake = keys.OpenIntake(s);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        Task watch;
        using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.None))
        {
            watch = Task.Run(() => intake.WatchAsync(inbox.Path, TimeSpan.FromMilliseconds(500), false, false, new TestLog(m => { if (m.Contains("will try again")) retried.TrySetResult(); }).Logger, cts.Token));
            await retried.Task.WaitAsync(cts.Token);
        }
        while (!File.Exists(inbox.File("processed/a.credbundle"))) await Task.Delay(100, cts.Token);
        await cts.CancelAsync();
        await watch;
        intake.Dispose();
    }

    private static GatherBundle From(string host, params Finding[] findings) =>
        new() { Host = new HostInfo { MachineName = host, Identity = MachineIdentity.Collect() }, Findings = [.. findings] };

    [Fact]
    public async Task Bundles_are_loaded_in_order_of_arrival_whatever_they_are_called()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        string[] hosts = ["THIRD-BY-NAME", "A", "M", "B"];
        foreach (var host in hosts)
        {
            File.WriteAllBytes(inbox.File(host + ".pending"), BundleSerializer.Write(From(host), keys.Public));
            BundleQueue.Add(inbox.File(host + ".pending"), inbox.File(host + ".credbundle"));
        }
        File.WriteAllBytes(inbox.File("still-uploading.pending"), BundleSerializer.Write(From("UNFINISHED"), keys.Public));

        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        intake.Dispose();
        Assert.Equal(hosts, s.ListHosts().OrderBy(h => h.Id).Select(h => h.MachineName));
        Assert.Equal(["queue.json", "still-uploading.pending"], Directory.GetFiles(inbox.Path).Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task The_viewers_see_how_far_the_queue_is()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        using var viewer = new FindingsViewer(s, inbox: inbox.Path);
        Assert.False((await new FindingsViewer(s).QueueAsync()).Known);
        Assert.Equal("No bundles waiting", (await viewer.QueueAsync()).Text);

        File.WriteAllText(inbox.File("1-bad.credbundle"), "x");
        File.WriteAllBytes(inbox.File("2-good.credbundle"), BundleSerializer.Write(From("A"), keys.Public));
        File.WriteAllBytes(inbox.File("3-good.credbundle"), BundleSerializer.Write(From("B"), keys.Public));
        File.WriteAllText(inbox.File("4.pending"), "");
        var before = await viewer.QueueAsync();
        Assert.Equal((3, 1, 0, 3), (before.Waiting, before.Uploading, before.Finished, before.Total));

        List<QueueStatus> during = [];
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog(_ => during.Add(QueueStatus.Read(inbox.Path))).Logger, default);
        intake.Dispose();
        var last = during.Last(q => q.Current is not null);
        Assert.Equal(("3-good", 1, 1, 3), (last.Current, last.Loaded, last.Held, last.Total));
        Assert.All(during.Where(q => q.Finished > 0), q => Assert.Equal(3, q.Total)); // also while a file is being moved

        File.Delete(inbox.File("4.pending"));
        var after = await viewer.QueueAsync();
        Assert.False(after.Busy);
        Assert.StartsWith("No bundles waiting, the latest finished", after.Text);

        // The next ones don't start with the count of these.
        File.WriteAllText(inbox.File("5.credbundle"), "x");
        Assert.Equal((0, 1), ((await viewer.QueueAsync()).Finished, (await viewer.QueueAsync()).Total));

        // Nothing takes it: the intake isn't running.
        File.WriteAllText(inbox.File("5.credbundle"), "x");
        new QueueStatus.Progress(null, 0, 0, DateTime.UtcNow.AddHours(-1)).Save(inbox.Path);
        Assert.False((await viewer.QueueAsync()).Stalled);
        File.SetCreationTimeUtc(inbox.File("5.credbundle"), DateTime.UtcNow.AddMinutes(-5));
        File.SetLastWriteTimeUtc(inbox.File("5.credbundle"), DateTime.UtcNow.AddMinutes(-5));
        if (OperatingSystem.IsWindows()) Assert.True((await viewer.QueueAsync()).Stalled); // elsewhere the creation time can't be set back
    }

    [Fact]
    public async Task Different_bundles_with_the_same_name_are_all_loaded_and_kept()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var intake = keys.OpenIntake(s);
        foreach (var host in new[] { "ONE", "TWO", "THREE" })
        {
            File.WriteAllBytes(inbox.File("scan.credbundle"), BundleSerializer.Write(From(host), keys.Public));
            await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        }
        intake.Dispose();
        Assert.Equal(3, s.ListHosts().Count);
        Assert.Equal(["scan-2.credbundle", "scan-3.credbundle", "scan.credbundle"], Directory.GetFiles(inbox.File("processed")).Select(f => Path.GetFileName(f)!).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task A_run_over_one_folder_says_nothing_about_another_folder()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        Finding F(string file, string value) => new() { Analyzer = "appsettings.json", FilePath = file, Location = "Smtp:Password", Name = "Smtp:Password", Kind = CredentialKind.Password, Value = value };
        // Loaded newest first: the dates decide, not the order.
        var now = DateTimeOffset.UtcNow;
        File.WriteAllBytes(inbox.File("1.credbundle"), BundleSerializer.Write(From("WEB01", F("/srv/a/appsettings.json", "a-new")) with { GatheredAtUtc = now }, keys.Public));
        File.WriteAllBytes(inbox.File("2.credbundle"), BundleSerializer.Write(From("WEB01", F("/srv/b/appsettings.json", "b-value")) with { GatheredAtUtc = now.AddMinutes(-1) }, keys.Public));
        File.WriteAllBytes(inbox.File("3.credbundle"), BundleSerializer.Write(From("WEB01", F("/srv/a/appsettings.json", "a-old")) with { GatheredAtUtc = now.AddMinutes(-2) }, keys.Public));
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        intake.Dispose();
        string Status(string value) => s.ListCredentials(new() { Replacements = true }).Single(c => c.SecretValue == value).Status;
        Assert.Equal((CredentialStatus.Rotated, CredentialStatus.NeedsRotation), (Status("a-old"), Status("b-value")));
        Assert.Single(s.ListHosts());
    }

    [Theory]
    [InlineData("1", true)]  // a restart at a bad moment
    [InlineData("2", false)] // it stopped the intake twice
    public async Task A_bundle_that_was_loading_when_the_intake_died_is_set_aside_the_second_time(string marker, bool loads)
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var bundle = From("WEB01");
        File.WriteAllBytes(inbox.File("carried.credbundle"), BundleSerializer.Write(bundle, keys.Public));
        File.WriteAllText(inbox.File("carried.credbundle.loading"), marker);
        File.WriteAllBytes(inbox.File("next.credbundle"), BundleSerializer.Write(From("WEB02"), keys.Public));
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        intake.Dispose();
        Assert.Equal(loads, s.ListHosts().Any(h => h.MachineName == "WEB01"));
        Assert.Contains(s.ListHosts(), h => h.MachineName == "WEB02"); // the ones behind it still load
        Assert.Equal("queue.json", Path.GetFileName(Assert.Single(Directory.GetFiles(inbox.Path))));
        if (loads) return;
        var held = Assert.Single(HeldUploads.Read(inbox.Path).Newest);
        Assert.Contains("stopped 2 times", held.Reason);
        Assert.Contains($"accept {bundle.BundleId}", held.AcceptCommand);
    }
}
