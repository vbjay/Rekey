using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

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
        Put("3-incomplete", System.Text.Encoding.UTF8.GetBytes($$"""{"format":"rekey-bundle","version":2,"encryption":"{{BundleSerializer.EncryptionRsaAesGcm}}","keyId":"{{BundleKeys.KeyId(pub)}}"}""" + "\n"));
        Put("4-null-finding", BundleSerializer.Write(B() with { Findings = [null!] }, pub));
        Put("5-null-list", BundleSerializer.Write(B() with { Roots = null! , Files = [null!] }, pub));
        Put("6-wrong-key", "{\"format\":\"rekey-bundle\",\"version\":2,\"encryption\":\"x\\nFAKE LOG LINE\"}\n"u8.ToArray());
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

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_bundle_that_turns_out_bad_at_its_end_leaves_nothing_behind(StoreProvider provider)
    {
        using var dir = new TempDir();
        using var db = new TestDb(provider);
        using var s = db.Open();
        var intake = keys.OpenIntake(s);
        using var file = new MemoryStream();
        var head = From("WEB01");
        // Good findings, then an entry that is none.
        var parts = Enumerable.Range(0, 200).Select(i => new BundlePart { Finding = Secret("/srv/a" + i, "fake-" + i) }).Append(new BundlePart());
        BundleSerializer.Write(file, head, parts, keys.Public, "WEB01", head.GatheredAtUtc);
        File.WriteAllBytes(dir.File("a.credbundle"), file.ToArray());
        Assert.Contains("empty or unknown", Assert.Throws<InvalidDataException>(() => intake.IngestFile(dir.File("a.credbundle"))).Message);
        Assert.Empty(s.ListHosts());
        Assert.Empty(s.ListCredentials(new()));

        File.WriteAllBytes(dir.File("b.credbundle"), BundleSerializer.Write(head with { Findings = [Secret("/srv/a", "fake-1")] }, keys.Public));
        intake.IngestFile(dir.File("b.credbundle")); // and the database still takes the next one
        Assert.Single(s.ListCredentials(new()));
        intake.Dispose();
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

    private static Finding Secret(string file, string value) =>
        new() { Analyzer = "appsettings.json", FilePath = file, Location = "Smtp:Password", Name = "Smtp:Password", Kind = CredentialKind.Password, Value = value };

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

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task No_broken_bundle_stops_the_intake_or_leaves_anything_behind(StoreProvider provider)
    {
        using var inbox = new TempDir();
        using var db = new TestDb(provider);
        using var s = db.Open();
        var number = 0;
        void Put(byte[] b) => File.WriteAllBytes(inbox.File($"{++number:000}.credbundle"), b);

        // Damaged files: always the same "random" ones.
        var good = BundleSerializer.Write(From("DAMAGED", Secret("/srv/a", "fake-1")), keys.Public);
        var random = new Random(1);
        for (var i = 0; i < 60; i++)
        {
            byte[] b = [.. good];
            for (var n = random.Next(1, 4); n > 0; n--) b[random.Next(b.Length)] ^= (byte)random.Next(1, 256);
            Put(i % 3 == 0 ? b[..random.Next(b.Length)] : b);
        }
        foreach (var field in new[] { "format", "version", "encryption", "keyId", "bundleId", "host", "gatheredAtUtc", "encryptedKey" })
            foreach (var value in new[] { null, "", "x", "AAAA", new string('9', 5000) })
                Put(TestHelpers.Header(good, field, value));
        Put([.. good[..(Array.IndexOf(good, (byte)'\n') + 1)], .. new byte[] { 0xff, 0xff, 0xff, 0xff }, .. new byte[100]]);
        Put(new byte[100_000]);

        // Correctly encrypted, but the contents are nonsense.
        var head = From("NONSENSE");
        void PutParts(GatherBundle h, params BundlePart[] parts)
        {
            using var ms = new MemoryStream();
            h = h with { BundleId = Guid.NewGuid() }; // or the next ones would only be "already loaded"
            BundleSerializer.Write(ms, h, parts, keys.Public, "NONSENSE", h.GatheredAtUtc);
            Put(ms.ToArray());
        }
        var first = new BundlePart { Finding = Secret("/srv/b", "fake-2") };
        PutParts(head, first, new BundlePart());
        PutParts(head, first, new BundlePart { Head = head });
        PutParts(head, first, new BundlePart { Finding = Secret(null!, "fake-3") });
        PutParts(head, first, new BundlePart { Finding = Secret("/srv/b", "fake-3") with { Kind = (CredentialKind)999 } });
        PutParts(head, first, new BundlePart { File = new ScannedFile { Path = "/srv/b", Analyzer = null! } });
        PutParts(head, first, new BundlePart { Dns = new DnsResolution { Name = null! } });
        PutParts(head, first, new BundlePart { Error = new GatherError(null!, null!) });
        PutParts(head with { Host = null! }, first);
        PutParts(head with { GatheredAtUtc = DateTimeOffset.MaxValue }, first);

        File.WriteAllBytes(inbox.File("999.credbundle"), BundleSerializer.Write(From("GOOD", Secret("/srv/c", "fake-9")), keys.Public));
        var log = new TestLog();
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, log.Logger, default);
        intake.Dispose();

        Assert.Equal("999.credbundle", string.Join(" ", Directory.GetFiles(inbox.File("processed")).Select(Path.GetFileName).Order()));
        Assert.Equal((number, number), (Directory.GetFiles(inbox.File("failed"), "*.credbundle").Length, Directory.GetFiles(inbox.File("failed"), "*.error.txt").Length));
        Assert.Empty(Directory.GetFiles(inbox.File("processing")));
        Assert.Equal("GOOD", Assert.Single(s.ListHosts()).MachineName);
        Assert.Single(s.ListCredentials(new()));
        Assert.DoesNotContain(log.Lines, l => l.Contains("stopped early"));
    }

    [Fact]
    public async Task An_upload_is_loaded_when_it_arrives_and_not_at_the_next_look()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var intake = keys.OpenIntake(s);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var watch = Task.Run(() => intake.WatchAsync(inbox.Path, TimeSpan.FromHours(1), once: false, autoLink: false, new TestLog().Logger, stop.Token));
        while (!File.Exists(inbox.File("queue.json"))) await Task.Delay(50, stop.Token);
        await Task.Delay(1000, stop.Token); // it has looked, and there was nothing
        File.WriteAllBytes(inbox.File("a.pending"), BundleSerializer.Write(From("WEB01"), keys.Public));
        new Receipt("").Write(inbox.File("a.credbundle"), KeyPairFixture.ReceiptKey);
        BundleQueue.Add(inbox.File("a.pending"), inbox.File("a.credbundle"));
        while (!File.Exists(inbox.File("processed/a.credbundle")) || Directory.GetFiles(inbox.Path, "*.receipt", SearchOption.AllDirectories).Length > 0) await Task.Delay(50, stop.Token);
        await stop.CancelAsync();
        await watch;
        intake.Dispose();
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

        // A viewer loads the findings again when a bundle is done, but not for each of a long queue.
        Assert.True(after.ShouldReload(before, TimeSpan.Zero));
        Assert.False(after.ShouldReload(after, TimeSpan.FromHours(1)));
        var one = last with { LatestUtc = DateTime.UtcNow.AddDays(1) };
        Assert.Equal((false, true), (one.ShouldReload(last, TimeSpan.FromSeconds(1)), one.ShouldReload(last, TimeSpan.FromSeconds(5))));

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
        // Loaded newest first: the dates decide, not the order.
        var now = DateTimeOffset.UtcNow;
        File.WriteAllBytes(inbox.File("1.credbundle"), BundleSerializer.Write(From("WEB01", Secret("/srv/a/appsettings.json", "a-new")) with { GatheredAtUtc = now }, keys.Public));
        File.WriteAllBytes(inbox.File("2.credbundle"), BundleSerializer.Write(From("WEB01", Secret("/srv/b/appsettings.json", "b-value")) with { GatheredAtUtc = now.AddMinutes(-1) }, keys.Public));
        File.WriteAllBytes(inbox.File("3.credbundle"), BundleSerializer.Write(From("WEB01", Secret("/srv/a/appsettings.json", "a-old")) with { GatheredAtUtc = now.AddMinutes(-2) }, keys.Public));
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        intake.Dispose();
        string Status(string value) => s.ListCredentials(new() { Replacements = true }).Single(c => c.Holds(value)).Status;
        Assert.Equal((CredentialStatus.Rotated, CredentialStatus.NeedsRotation), (Status("a-old"), Status("b-value")));
        Assert.Single(s.ListHosts());
    }

    [Theory]
    [InlineData(1, true)]  // a restart at a bad moment
    [InlineData(2, false)] // it stopped the intake twice
    public async Task A_bundle_that_was_loading_when_the_intake_died_is_set_aside_the_second_time(int times, bool loads)
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var bundle = From("WEB01");
        Directory.CreateDirectory(inbox.File("processing"));
        File.WriteAllBytes(inbox.File("processing/carried.credbundle"), BundleSerializer.Write(bundle, keys.Public));
        if (times == 2) File.WriteAllText(inbox.File("processing/carried.credbundle.again"), "");
        File.WriteAllBytes(inbox.File("next.credbundle"), BundleSerializer.Write(From("WEB02"), keys.Public));
        var intake = keys.OpenIntake(s);
        await intake.WatchAsync(inbox.Path, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        intake.Dispose();
        Assert.Equal(loads, s.ListHosts().Any(h => h.MachineName == "WEB01"));
        Assert.Contains(s.ListHosts(), h => h.MachineName == "WEB02"); // the ones behind it still load
        Assert.Equal("queue.json", Path.GetFileName(Assert.Single(Directory.GetFiles(inbox.Path))));
        Assert.Empty(Directory.GetFiles(inbox.File("processing")));
        if (loads) return;
        var held = Assert.Single(HeldUploads.Read(inbox.Path).Newest);
        Assert.Contains("stopped twice", held.Reason);
        Assert.Contains($"accept {bundle.BundleId}", held.AcceptCommand);
    }
}
