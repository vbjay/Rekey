using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class WatcherTests
{
    [Fact]
    public async Task Bad_bundles_are_set_aside_and_good_ones_still_load()
    {
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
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
        var intake = new Intake(s, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), true);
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
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        var file = inbox.File("a.credbundle");
        File.WriteAllBytes(file, BundleSerializer.Write(new GatherBundle { Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } }, pub));
        File.SetLastWriteTimeUtc(file, DateTime.UtcNow.AddMinutes(-1));
        var retried = new TaskCompletionSource();
        var intake = new Intake(s, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), true);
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
}
