using System.Net;
using System.Net.Sockets;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Core.Transport;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

[Collection("environment")]
public class AllowedHostTests(MemoryIntakeFixture intake) : IClassFixture<MemoryIntakeFixture>
{
    [Theory]
    [InlineData("web01", "WEB01", null, true)]
    [InlineData("web01", "WEB01", "web01.corp.test", true)]
    [InlineData("web01", "WEB010", null, false)]
    [InlineData("web01.corp.test", "WEB01", "web01.corp.test", true)]
    [InlineData("web01.corp.test", "WEB01", "web01.other.test", false)]
    [InlineData("web01.corp.test", "WEB01", null, false)]
    [InlineData("web01.corp.test", "EVIL", "web01.corp.test", false)] // the findings would be kept under EVIL
    [InlineData("web01", "EVIL", "web01.corp.test", false)]
    [InlineData("web01.corp.test", "web01.corp.test", null, true)] // --host-name
    [InlineData("longservername-prod-01", "LONGSERVERNAME-", null, true)] // Windows keeps 15 characters
    [InlineData("longservername-prod-01", "LONGSERVERNAME-", "longservername-prod-02.corp.test", false)]
    public void A_name_fits_the_right_computer(string expected, string machine, string? fqdn, bool fits) => Assert.Equal(fits, AllowedHosts.Fits(expected, machine, fqdn));

    [Fact]
    public void Names_come_from_lines_commas_and_files_with_comments()
    {
        Assert.Equal(["web01", "sql02.corp.test", "app_7", "db1"], AllowedHosts.Parse("\uFEFF# all servers\r\nweb01\r\nsql02.corp.test.  # the old one\n\n app_7, WEB01;db1"));
        foreach (var bad in new[] { "web01\n../x", "a..b", "https://web01", ".x" }) Assert.Contains("Nothing was changed", Assert.Throws<ArgumentException>(() => AllowedHosts.Parse(bad)).Message);
    }

    private GatherBundle From(string machine) => new() { Host = new() { MachineName = machine, Identity = [MachineIdentity.Item("os", machine)] }, GatheredAtUtc = DateTimeOffset.UtcNow };

    [Fact]
    public async Task A_host_not_on_the_list_is_held_until_it_is_added_and_then_loads_without_being_sent_again()
    {
        var (config, inbox) = (intake.Config, intake.Inbox);
        string At(string folder, GatherBundle b) => Path.Combine(inbox, folder, $"{b.BundleId}.credbundle");
        async Task<byte[]> Send(GatherBundle b)
        {
            var bytes = BundleSerializer.Write(b, intake.PublicKey, config.UploadToken);
            var r = await intake.SendAsync(config, bytes);
            Assert.True(r.StatusCode == 202, r.Message);
            await intake.CheckInboxAsync();
            return bytes;
        }
        using var viewer = new FindingsViewer(intake.Store, inbox: inbox);
        var first = From("SEEN01");
        await Send(first);
        Assert.True(File.Exists(At("failed", first))); // nobody is allowed yet
        Assert.StartsWith("No hosts are allowed yet, so every bundle is held.", (await viewer.AllowedHostsAsync()).Text);

        // The command takes names and a file.
        var file = Path.Combine(intake.Dir, "hosts.txt");
        File.WriteAllText(file, "# servers\nweb01\nsql02.corp.test\n");
        Assert.Equal(0, Setup.AllowHosts(intake.Dir, ["seen01"], [file]));
        await intake.CheckInboxAsync();
        Assert.True(File.Exists(At("processed", first)));
        var list = await viewer.AllowedHostsAsync();
        Assert.Equal((3, "SEEN01"), (list.Hosts.Count, list.Hosts.Single(h => h.Machine is not null).Machine));
        Assert.Equal(["sql02.corp.test", "web01"], list.Waiting);
        Assert.StartsWith("1 of 3 allowed hosts have reported. Waiting for sql02.corp.test, web01.", list.Text);

        var (stranger, other) = (From("APP07"), From("APP08"));
        await Send(stranger);
        await Send(other);
        var card = (await viewer.WarningsAsync()).Newest.OfType<HeldUploadWarning>().Single(w => w.Upload.Host == "APP07").Upload;
        Assert.True(card.NotListed);
        Assert.Contains(HeldUploads.NotAllowed, card.Reason, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(1, await viewer.AddAllowedHostsAsync([card.Host!]));
        Assert.False(File.Exists(At("failed", stranger)) || File.Exists(At("failed", stranger) + ".error.txt"));
        Assert.True(File.Exists(At("failed", other)));
        await intake.CheckInboxAsync();
        Assert.True(File.Exists(At("processed", stranger)));

        // Accepting one by hand puts its host on the list too.
        Assert.Equal(0, Setup.Accept(intake.Dir, other.BundleId.ToString()));
        Assert.True(intake.Store.IsAllowed("APP08", null));

        // Sent again, it takes the place of the held copy, also when that was long ago.
        var late = From("LATE01") with { GatheredAtUtc = DateTimeOffset.UtcNow.AddHours(-3) };
        var bytes = BundleSerializer.Write(late, intake.PublicKey, config.UploadToken);
        Assert.Equal(422, (await intake.SendAsync(config, bytes)).StatusCode);
        File.WriteAllBytes(At("failed", late), bytes);
        File.WriteAllText(At("failed", late) + ".error.txt", "NOT LOADED: x");
        Assert.Equal(202, (await intake.SendAsync(config, bytes)).StatusCode);
        Assert.False(File.Exists(At("failed", late)));
        await intake.CheckInboxAsync();
        Assert.True(File.Exists(At("failed", late))); // checked again, and still not allowed

        // Taking the last one off doesn't open the intake to everyone.
        foreach (var h in (await viewer.AllowedHostsAsync()).Hosts) await viewer.RemoveAllowedHostAsync(h.Name);
        Assert.Contains("SEEN01", (await viewer.AllowedHostsAsync()).NotListed);
        var again = From("SEEN01");
        await Send(again);
        Assert.True(File.Exists(At("failed", again)) && File.Exists(At("failed", late)));
    }

    [Fact]
    public async Task A_check_in_holds_no_findings_and_ties_the_name_to_its_computer()
    {
        var (config, inbox) = (intake.Config, intake.Inbox);
        GatherBundle Hello(string id) => new() { CheckIn = true, Host = new() { MachineName = "NEW01", Identity = [MachineIdentity.Item("os", id)] }, GatheredAtUtc = DateTimeOffset.UtcNow.AddDays(-2) }; // its clock doesn't matter
        async Task<string> Send(GatherBundle b, string? forged = null)
        {
            var bytes = BundleSerializer.Write(b, intake.PublicKey, config.UploadToken);
            Assert.Equal(202, (await intake.SendAsync(config, bytes)).StatusCode);
            await intake.CheckInboxAsync();
            var error = Path.Combine(inbox, "failed", $"{b.BundleId}.credbundle.error.txt");
            return File.Exists(error) ? File.ReadAllText(error) : "";
        }
        Assert.Contains("wants to send its findings, but may not yet", await Send(Hello("a")));
        intake.Store.AddAllowedHosts(["NEW01"]);
        Assert.Equal("", await Send(Hello("a")));
        Assert.DoesNotContain(intake.Store.ListHosts(), h => h.MachineName == "NEW01"); // that is for computers with findings
        Assert.Contains("a different computer", await Send(Hello("b")));
        Assert.Contains("a different computer", await Send(Hello("b") with { CheckIn = null, BundleId = Guid.NewGuid(), GatheredAtUtc = DateTimeOffset.UtcNow }));
        Assert.Contains("only a check-in", await Send(Hello("a") with { Errors = [new("x", "y")] }));

        // Closing the card turns the computer away: all its check-ins go.
        await Send(Hello("b"));
        using var viewer = new FindingsViewer(intake.Store, inbox: inbox);
        var cards = (await viewer.WarningsAsync()).Newest.OfType<HeldUploadWarning>().Where(w => w.Upload is { CheckIn: true, Host: "NEW01" }).ToList();
        await viewer.CloseWarningAsync(Assert.Single(cards));
        Assert.DoesNotContain(HeldUploads.Read(inbox).Newest, h => h is { CheckIn: true, Host: "NEW01" });
        intake.Store.RemoveAllowedHost("NEW01"); // the other test here starts without any
    }

    [Theory]
    [InlineData("10.0.0.5", "10.0.0.5", null)]
    [InlineData("::ffff:10.0.0.5", "10.0.0.5", null)]
    [InlineData(null, "10.0.0.5", null)]
    [InlineData("127.0.0.1", "10.0.0.5", null)] // from the intake's own computer
    [InlineData("10.0.0.5", null, null)] // DNS doesn't know it: nothing to compare
    [InlineData("10.0.0.5", "127.0.1.1", null)] // a hosts file
    [InlineData("10.0.0.9", "10.0.0.5", "sent from 10.0.0.9")]
    [InlineData("10.0.0.5", "10.0.0.8", "DNS says web01.corp.test is 10.0.0.8")]
    public void The_sender_and_dns_are_compared_with_the_addresses_in_the_bundle(string? from, string? dns, string? problem)
    {
        var host = new HostInfo { MachineName = "WEB01", Fqdn = "web01.corp.test", IpAddresses = ["10.0.0.5", "fe80::1%3"] };
        var a = Arrival.Check(host, from is null ? null : IPAddress.Parse(from), _ => dns is null ? throw new SocketException((int)SocketError.HostNotFound) : [IPAddress.Parse(dns)]);
        Assert.Equal("web01.corp.test", a.Name);
        if (problem is null) Assert.Null(a.Problem); else Assert.Contains(problem, a.Problem);
        Assert.Equal(dns is null or "127.0.1.1", a.DnsError is not null);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task An_address_that_does_not_fit_is_a_warning_and_dns_answers_are_kept(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var dir = new TempDir();
        using var store = db.Open();
        using var viewer = new FindingsViewer(store);
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        var (answer, asked) = ("10.0.0.8", 0);
        Intake Open() => new(store, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), lookup: _ => { asked++; return [IPAddress.Parse(answer)]; }, receiptKey: KeyPairFixture.ReceiptKey);
        var intake = Open();
        void Load(double days, bool lies = false)
        {
            var b = From("WEB01") with { GatheredAtUtc = DateTimeOffset.UtcNow.AddDays(days), Metadata = lies ? new() { ["arrival"] = new System.Text.Json.Nodes.JsonObject { ["problem"] = "made up" } } : null };
            b = b with { Host = b.Host with { Fqdn = "web01.corp.test", IpAddresses = ["10.0.0.5"] } };
            var bytes = BundleSerializer.Write(b, pub);
            File.WriteAllBytes(dir.File($"{b.BundleId}.credbundle"), bytes);
            new Receipt(BundleSerializer.FileHash(bytes), From: "10.0.0.5").Write(dir.File($"{b.BundleId}.credbundle"), KeyPairFixture.ReceiptKey);
            intake.IngestFile(dir.File($"{b.BundleId}.credbundle"));
        }
        Load(-3);
        Load(-2);
        Assert.Equal(1, asked); // once for a queue
        var w = Assert.IsType<AddressWarning>(Assert.Single((await viewer.WarningsAsync()).Newest));
        Assert.Equal(("WEB01", true), (w.Host, w.Problem.Contains("DNS says web01.corp.test is 10.0.0.8")));
        Assert.Equal(("web01.corp.test", "10.0.0.8", "intake", "WEB01"), store.ListResolutions().Select(r => (r.Name, r.Address, r.Source, r.Host)).Single());
        Assert.Equal("10.0.0.5", (string?)(await viewer.BundlesAsync("WEB01"))[0].Metadata!["arrival"]!["sentFrom"]);

        // DNS was corrected; the old answer goes, and a bundle can't write this section itself.
        intake.Dispose();
        (answer, intake) = ("10.0.0.5", Open());
        Load(-1, lies: true);
        Assert.Equal(0, (await viewer.WarningsAsync()).Total);
        Assert.Equal("10.0.0.5", store.ListResolutions().Single().Address);
        intake.Dispose();
    }

    [Fact]
    public async Task Resend_without_a_bundle_says_so()
    {
        using var dir = new TempDir();
        Assert.Equal(2, await Gatherer.BundleSender.ResendAsync(intake.Config, dir.Path, keep: false, intake.Log.Logger, default));
    }
}
