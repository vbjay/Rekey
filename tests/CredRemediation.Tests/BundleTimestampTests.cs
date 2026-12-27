using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using CredRemediation.Tool;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace CredRemediation.Tests;

/// <summary>A minimal RFC 3161 time server on this computer, with a clock tests can set.</summary>
internal sealed class TimeServer : IAsyncDisposable
{
    private readonly WebApplication _app;
    private readonly X509Certificate2 _cert;
    public TimeSpan ClockOffset { get; set; }
    public string Url => _app.Urls.First() + "/tsa";
    public string CertificateSha256 => _cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

    private TimeServer(WebApplication app, X509Certificate2 cert) => (_app, _cert) = (app, cert);

    public static async Task<TimeServer> StartAsync()
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=Test time server", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.8")], critical: true));
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1));
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        var server = new TimeServer(app, cert);
        app.MapPost("/tsa", async (HttpContext http) =>
        {
            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms);
            return Results.Bytes(server.Answer(ms.ToArray()), "application/timestamp-reply");
        });
        await app.StartAsync();
        return server;
    }

    private byte[] Answer(byte[] query)
    {
        if (!Rfc3161TimestampRequest.TryDecode(query, out var q, out _)) throw new InvalidDataException();
        // The serial number starts with a fixed byte: some random ones (00 01, FF 90...) are not valid integers.
        var info = new Rfc3161TimestampTokenInfo(new Oid("1.2.3.4"), q.HashAlgorithmId, q.GetMessageHash(), new byte[] { 0x11 }.Concat(RandomNumberGenerator.GetBytes(8)).ToArray(), DateTimeOffset.UtcNow + ClockOffset, nonce: q.GetNonce());
        var cms = new SignedCms(new ContentInfo(new Oid("1.2.840.113549.1.9.16.1.4"), info.Encode()));
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, _cert) { IncludeOption = X509IncludeOption.EndCertOnly, DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1") };
        var ess = new AsnWriter(AsnEncodingRules.DER); // SigningCertificateV2
        using (ess.PushSequence()) using (ess.PushSequence()) using (ess.PushSequence()) ess.WriteOctetString(_cert.GetCertHash(HashAlgorithmName.SHA256));
        signer.SignedAttributes.Add(new AsnEncodedData(new Oid("1.2.840.113549.1.9.16.2.47"), ess.Encode()));
        cms.ComputeSignature(signer);
        var reply = new AsnWriter(AsnEncodingRules.DER);
        using (reply.PushSequence())
        {
            using (reply.PushSequence()) reply.WriteInteger(0); // granted
            reply.WriteEncodedValue(cms.Encode());
        }
        return reply.Encode();
    }

    public async ValueTask DisposeAsync()
    {
        await _app.DisposeAsync();
        _cert.Dispose();
    }
}

public class BundleTimestampTests
{
    [Fact]
    public async Task Bundles_carried_by_hand_need_a_timestamp_and_get_its_date()
    {
        await using var clock = await TimeServer.StartAsync();
        await using var stranger = await TimeServer.StartAsync();
        using var dir = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        Intake New(params string[] trusted) => new(s, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), true, () => [new UploadToken { Name = "a", Sha256 = UploadToken.Hash("t") }], trusted);
        var intake = New(clock.CertificateSha256);
        async Task<GatherBundle> Started(TimeServer server) { var id = Guid.NewGuid(); return New2(id, (await BundleTimestamp.StartAsync(id, server.Url)).Timestamp); }
        GatherBundle New2(Guid id, string? start) => new() { BundleId = id, StartTimestamp = start, StartedAtUtc = DateTimeOffset.UtcNow, Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } };
        async Task<byte[]> Finish(GatherBundle b, TimeServer server) => (await BundleTimestamp.AddAsync(BundleSerializer.Write(b, pub, "t"), server.Url)).Bundle;
        byte[] Make(TimeSpan age) => BundleSerializer.Write(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow - age, Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } }, pub, "t");
        async Task<byte[]> Stamped(TimeSpan age, TimeServer server) => await Finish(await Started(server) with { GatheredAtUtc = DateTimeOffset.UtcNow - age }, server);
        string Load(Intake i, byte[] b, bool accept = false)
        {
            var f = dir.File(Guid.NewGuid() + ".credbundle");
            File.WriteAllBytes(f, b);
            return i.IngestFile(f, accept: accept);
        }
        string Held(byte[] b) => Assert.Throws<InvalidDataException>(() => Load(intake, b)).Message;

        Assert.Contains("signed with token 'a'", Load(intake, await Stamped(TimeSpan.Zero, clock)));
        Assert.Contains("has no timestamp", Held(Make(TimeSpan.Zero)));
        Assert.DoesNotContain("read from", Load(New(), await Stamped(TimeSpan.Zero, stranger))); // no time server set: none is needed, and a stranger's proves nothing
        // Backdated or dated ahead by a false or wrong clock: the time server's time is stored instead, and uploads need no time limit.
        foreach (var age in new[] { TimeSpan.FromDays(30), TimeSpan.FromDays(-30000) })
        {
            var b = await Stamped(age, clock);
            Assert.Null(IntakeServer.DateProblem(BundleSerializer.ReadEnvelope(b), [clock.CertificateSha256]));
            Assert.NotNull(IntakeServer.DateProblem(BundleSerializer.ReadEnvelope(b), [stranger.CertificateSha256]));
            Assert.NotNull(IntakeServer.DateProblem(BundleSerializer.ReadEnvelope(Make(age)), [clock.CertificateSha256]));
            Load(intake, b);
        }
        Assert.All(s.BundlesFor("A"), b => Assert.InRange(DateTimeOffset.Parse(b.GatheredAt), DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(1)));
        Assert.Contains("doesn't trust", Held(await Stamped(TimeSpan.Zero, stranger)));
        Assert.Contains("accepted although", Load(intake, Make(TimeSpan.Zero), accept: true));

        // The start must be stamped too, for this bundle, by the same server, and before the end.
        var first = await Started(clock);
        Assert.Contains("has no timestamp for when reading started", Held(await Finish(New2(Guid.NewGuid(), null), clock)));
        Assert.Contains("not valid for this bundle for when reading started", Held(await Finish(New2(Guid.NewGuid(), first.StartTimestamp), clock)));
        Assert.Contains("doesn't trust for when reading started", Held(await Finish(await Started(stranger), clock)));
        clock.ClockOffset = TimeSpan.FromHours(-2);
        Assert.Contains("started after it finished", Held(await Finish(first, clock)));
        var slow = await Started(clock);
        clock.ClockOffset = TimeSpan.Zero;
        Assert.Contains($"read from {DateTimeOffset.UtcNow.AddHours(-2):yyyy-MM-dd HH}", Load(intake, await Finish(slow with { StartedAtUtc = DateTimeOffset.UnixEpoch, Metadata = new JsonObject { ["dates"] = "forged" } }, clock)));
        JsonNode Dates(Guid id) => JsonNode.Parse(s.BundlesFor("A").Single(b => b.BundleId == id.ToString()).Metadata!)!["dates"]!;
        var dates = Dates(slow.BundleId);
        var server = Assert.Single(dates["timeServers"]!.AsArray())!; // one entry when both times come from the same server
        Assert.Equal(clock.CertificateSha256, (string)server["certificateSha256"]!);
        Assert.StartsWith("CN=", (string)server["name"]!);
        Assert.NotNull(server["certificateExpires"]);
        Assert.Null(dates["notConfirmedBecause"]);

        // Loaded without confirmed times: the metadata says why, and names only servers that were checked and trusted.
        async Task<JsonNode> LoadedAnyway(Intake i, GatherBundle b, TimeServer? by)
        {
            Load(i, by is null ? BundleSerializer.Write(b, pub, "t") : await Finish(b, by), accept: true);
            return Dates(b.BundleId);
        }
        var noStart = await LoadedAnyway(intake, New2(Guid.NewGuid(), null), clock);
        Assert.Equal((false, true, 1), ((bool)noStart["startConfirmed"]!, (bool)noStart["finishConfirmed"]!, noStart["timeServers"]!.AsArray().Count));
        Assert.Contains("when reading started", (string)noStart["notConfirmedBecause"]!);
        var untrusted = await LoadedAnyway(intake, await Started(stranger), stranger);
        Assert.Empty(untrusted["timeServers"]!.AsArray());
        Assert.Contains("doesn't trust", (string)untrusted["notConfirmedBecause"]!);
        var notSet = await LoadedAnyway(New(), New2(Guid.NewGuid(), null), null);
        Assert.Empty(notSet["timeServers"]!.AsArray());
        Assert.Contains("no trusted time server was set", (string)notSet["notConfirmedBecause"]!);
        Assert.True((bool)dates["startConfirmed"]! && (bool)dates["finishConfirmed"]!);
        Assert.StartsWith(DateTimeOffset.UtcNow.AddHours(-2).ToString("yyyy-MM-dd HH"), (string)dates["readingStarted"]!);

        // A stamp from one bundle can't be moved to another.
        var (one, two) = (JsonNode.Parse(await Stamped(TimeSpan.Zero, clock))!.AsObject(), JsonNode.Parse(Make(TimeSpan.Zero))!.AsObject());
        two["timestamp"] = (string)one["timestamp"]!;
        Assert.Contains("not valid for this bundle", Held(Encoding.UTF8.GetBytes(two.ToJsonString())));
        two["timestamp"] = "AAAA";
        Assert.Contains("not valid for this bundle", Held(Encoding.UTF8.GetBytes(two.ToJsonString())));

        // Stamped a month ago and carried in now: fine, and dated a month ago.
        clock.ClockOffset = TimeSpan.FromDays(-30);
        Assert.Contains($"read from {DateTimeOffset.UtcNow.AddDays(-30):yyyy-MM-dd}", Load(intake, await Stamped(TimeSpan.Zero, clock)));

        // Uploads were dated on arrival, and without a time server nothing changes.
        var uploaded = Make(TimeSpan.Zero);
        intake.Uploaded(BundleSerializer.FileHash(uploaded));
        Assert.Contains("signed with token 'a'", Load(intake, uploaded));
        Assert.Contains("signed with token 'a'", Load(New(), Make(TimeSpan.Zero)));
        intake.Dispose();
    }

    [Fact]
    public async Task An_option_changes_for_one_run_what_the_config_says()
    {
        await using var clock = await TimeServer.StartAsync();
        using var dir = new TempDir();
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        var config = new GathererConfig { PublicKeyPem = pair.PublicKeyPem, KeyId = BundleKeys.KeyId(pub), TimestampUrl = clock.Url };
        File.WriteAllText(dir.File("with.json"), config.ToJson());
        File.WriteAllText(dir.File("without.json"), (config with { TimestampUrl = null }).ToJson());
        File.WriteAllText(dir.File("appsettings.json"), "{}");

        async Task<(int Exit, bool Stamped)> Gather(string file, params string[] more)
        {
            var bundle = dir.File(Guid.NewGuid() + ".credbundle");
            using var p = System.Diagnostics.Process.Start(ToolFinder.Dotnet([TestHelpers.GathererDll, "--config", dir.File(file), "--root", dir.File("appsettings.json"),
                "--no-dns", "--dotnet-user-secrets", "Off", "--out", bundle, .. more])!)!;
            var (o, e) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
            await p.WaitForExitAsync();
            await Task.WhenAll(o, e);
            return (p.ExitCode, File.Exists(bundle) && BundleSerializer.ReadEnvelope(File.ReadAllBytes(bundle)).Timestamp is not null);
        }
        Assert.Equal((0, true), await Gather("with.json"));
        Assert.Equal((0, true), await Gather("with.json", "--timestamp")); // the config's server, not the public ones
        Assert.Equal((0, false), await Gather("with.json", "--no-timestamp"));
        Assert.Equal((0, false), await Gather("without.json"));
        Assert.Equal((2, false), await Gather("with.json", "--timestamp", "--no-timestamp"));
    }

    [Fact]
    public async Task Time_server_is_set_with_its_certificate_kept_by_setup_and_put_in_new_configs()
    {
        await using var clock = await TimeServer.StartAsync();
        using var dir = new TempDir();
        var options = new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], 8443, "local", [], false);
        Setup.Run(options);
        var d = new Deployment(dir.Path);
        await Assert.ThrowsAsync<ArgumentException>(() => Setup.Timestamp(dir.Path, clock.Url, new string('0', 64), false, default));
        Assert.Null(IntakeConfig.Load(d.IntakeConfig).TimestampUrl);
        await Assert.ThrowsAsync<InternetAddressException>(() => Setup.Timestamp(dir.Path, "http://203.0.113.9/tsa", null, false, default));
        await Assert.ThrowsAsync<ArgumentException>(() => Setup.Timestamp(dir.Path, "ftp://127.0.0.1/", null, false, default));

        Assert.Equal(0, await Setup.Timestamp(dir.Path, clock.Url, clock.CertificateSha256.ToUpperInvariant(), false, default));
        Setup.Run(options);
        var cfg = IntakeConfig.Load(d.IntakeConfig);
        Assert.Equal((clock.Url, clock.CertificateSha256), (cfg.TimestampUrl, Assert.Single(cfg.TimestampCertificates)));
        Setup.GathererConfigCommand(dir.Path, "a", null, null, offline: false);
        Assert.Equal(clock.Url, GathererConfig.Load(Path.Combine(d.Gatherers, "a.json")).TimestampUrl);
        Assert.Equal(0, await Setup.Timestamp(dir.Path, null, null, off: true, default));
        Assert.Empty(IntakeConfig.Load(d.IntakeConfig).TimestampCertificates);
    }
}
