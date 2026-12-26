using CredRemediation.Core.Bundles;
using CredRemediation.Core.Models;
using CredRemediation.Core.Transport;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class PublicTimeServersTests(DeploymentFixture setup) : IClassFixture<DeploymentFixture>
{
    private static readonly DateTimeOffset Recorded = new(2026, 12, 26, 18, 8, 3, TimeSpan.Zero);

    /// <summary>A real answer from DigiCert for this bundle id, so the check runs without the internet.</summary>
    private static GatherBundle Bundle(string id = "6f1d2c3b-0000-4000-8000-00000000d1c1")
    {
        using var r = new StreamReader(typeof(PublicTimeServersTests).Assembly.GetManifestResourceStream("digicert-timestamp.txt")!);
        return new() { BundleId = Guid.Parse(id), StartTimestamp = r.ReadToEnd().Trim(), Host = new HostInfo { MachineName = "A" } };
    }

    [Fact]
    public void A_public_signer_is_trusted_only_when_that_was_chosen()
    {
        var (stamp, problem) = BundleTimestamp.CheckStart(Bundle(), Recorded, [PublicTimeServers.Setting]);
        Assert.Null(problem);
        Assert.Equal(Recorded, stamp!.Time);
        Assert.Contains("DigiCert", stamp.CertificateName);
        Assert.Contains("doesn't trust", BundleTimestamp.CheckStart(Bundle(), Recorded, [new string('0', 64)]).Problem);
        Assert.Contains("not valid for this bundle", BundleTimestamp.CheckStart(Bundle(Guid.NewGuid().ToString()), Recorded, [PublicTimeServers.Setting]).Problem);
    }

    [Fact]
    public async Task A_certificate_nobody_vouches_for_is_not_trusted()
    {
        await using var own = await TimeServer.StartAsync();
        var id = Guid.NewGuid();
        var bundle = Bundle(id.ToString()) with { StartTimestamp = (await BundleTimestamp.StartAsync(id, own.Url)).Timestamp };
        Assert.Contains("doesn't trust", BundleTimestamp.CheckStart(bundle, DateTimeOffset.UtcNow, [PublicTimeServers.Setting]).Problem);
        Assert.Null(BundleTimestamp.CheckStart(bundle, DateTimeOffset.UtcNow, [own.CertificateSha256]).Problem);
    }

    [Fact]
    public async Task The_next_server_is_asked_when_one_fails()
    {
        var asked = new List<string>();
        Task<byte[]> Ask(string url, params string[] up)
        {
            asked.Add(url);
            return up.Contains(url) ? Task.FromResult(new byte[] { 1 }) : throw new HttpRequestException("down");
        }
        var urls = PublicTimeServers.Servers.Select(s => s.Url).ToArray();
        Assert.Equal([1], await BundleTimestamp.FirstAsync(PublicTimeServers.Servers, u => Ask(u, urls[1], urls[2])));
        Assert.Equal(urls[..2], asked);
        var none = await Assert.ThrowsAsync<IOException>(() => BundleTimestamp.FirstAsync(PublicTimeServers.Servers, u => Ask(u)));
        Assert.All(PublicTimeServers.Servers, s => Assert.Contains(s.Name + ": down", none.Message));
    }

    [Fact]
    public async Task Internet_addresses_can_not_be_set_and_options_do_not_mix()
    {
        await Assert.ThrowsAsync<InternetAddressException>(() => BundleTimestamp.ProbeAsync("http://203.0.113.9/tsa"));
        await Assert.ThrowsAsync<ArgumentException>(() => Setup.Timestamp(setup.Dir, PublicTimeServers.Setting, null, false, default));
        await Assert.ThrowsAsync<ArgumentException>(() => Setup.Timestamp(setup.Dir, "http://127.0.0.1/", null, false, default, usePublic: true));
        await Assert.ThrowsAsync<ArgumentException>(() => Setup.Timestamp(setup.Dir, null, "ab", false, default, usePublic: true));
        Assert.Null(setup.Config.TimestampUrl);
    }

    [Fact, Trait("Category", "Integration")]
    public async Task At_least_one_answers_and_is_trusted() => Assert.Contains(await BundleTimestamp.ProbePublicAsync(), s => s.Stamp?.PubliclyTrusted == true);
}
