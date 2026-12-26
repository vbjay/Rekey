using System.Net;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Models;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using CredRemediation.Tool;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace CredRemediation.Tests;

/// <summary>Answers requests in the test itself, so nothing goes over a network.</summary>
internal sealed class FakeConnection(Func<HttpRequestMessage, string, HttpResponseMessage> answer) : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
        answer(request, request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct));
}

/// <summary>The intake's own endpoints and the gatherer's own uploader, joined in memory: no port, certificate or running server.</summary>
[Collection("environment")]
public class MockedUploadTests
{
    [Fact]
    public async Task Uploads_are_checked_loaded_refused_and_logged()
    {
        using var dir = new TempDir();
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], 9000, "local", [], false));
        Setup.GathererConfigCommand(dir.Path, "batch1", "https://localhost:9000", null, offline: false);
        var deploy = new Deployment(dir.Path);
        var cfg = IntakeConfig.Load(deploy.IntakeConfig);
        var config = GathererConfig.Load(Path.Combine(deploy.Gatherers, "batch1.json"));
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);

        string Read(string f) => File.ReadAllText(f).Trim();
        var dbKey = Read(cfg.DatabaseKeyFile);
        using var store = CredentialStore.Open(cfg.Provider, Read(cfg.Database[5..]), dbKey, createIfMissing: true);
        var intake = new Intake(store, () => BundleKeys.LoadPrivate(File.ReadAllText(cfg.PrivateKey), Read(cfg.PrivateKeyPasswordFile)), true, () => UploadToken.Load(cfg.UploadTokensFile));
        var log = new TestLog();

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        IntakeServer.AddLimits(builder.Services);
        await using var app = builder.Build();
        IntakeServer.MapEndpoints(app, cfg, deploy.Inbox, config.KeyId, intake.Uploaded, log.Logger);
        await app.StartAsync();
        using var http = app.GetTestClient();
        Task<BundleUploader.UploadResult> Send(GathererConfig c, byte[] b) => BundleUploader.UploadAsync(c, b, "t", log.Logger, attempts: 1, http: http);
        Task CheckInbox() => intake.WatchAsync(deploy.Inbox, TimeSpan.Zero, once: true, autoLink: false, log.Logger, default);

        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions
        {
            Roots = [TestHelpers.SamplesDir], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, Log = log.Logger,
        });
        var bytes = BundleSerializer.Write(bundle, pub, config.UploadToken);
        Assert.Equal(202, (await Send(config, bytes)).StatusCode);
        await CheckInbox();
        Assert.True(File.Exists(Path.Combine(deploy.Inbox, "processed", $"{bundle.BundleId}.credbundle")));
        Assert.Equal(200, (await Send(config, bytes)).StatusCode); // already received

        GatherBundle Another(DateTimeOffset at) => bundle with { BundleId = Guid.NewGuid(), GatheredAtUtc = at };
        var now = DateTimeOffset.UtcNow;
        const string wrong = "crt_wrong-but-secret";
        Assert.Equal(401, (await Send(config with { UploadToken = wrong }, bytes)).StatusCode);
        Assert.Equal(422, (await Send(config, BundleSerializer.Write(Another(now), pub, "crt_other"))).StatusCode);
        Assert.Equal(422, (await Send(config, BundleSerializer.Write(Another(now.AddDays(-2)), pub, config.UploadToken))).StatusCode);
        Assert.Equal(400, (await Send(config, "not a bundle"u8.ToArray())).StatusCode);

        // A different computer using this one's name is received, then held.
        var impostor = Another(now) with { Host = bundle.Host with { Identity = [MachineIdentity.Item("os", "other")] } };
        Assert.Equal(202, (await Send(config, BundleSerializer.Write(impostor, pub, config.UploadToken))).StatusCode);
        await CheckInbox();
        using var ask = new HttpRequestMessage(HttpMethod.Get, $"/api/v1/bundles/{impostor.BundleId}");
        ask.Headers.Authorization = new("Bearer", config.UploadToken);
        Assert.Contains("a different computer", await (await http.SendAsync(ask)).Content.ReadAsStringAsync());

        Setup.TokenRevoke(dir.Path, "batch1");
        Assert.Equal(401, (await Send(config, bytes)).StatusCode);
        intake.Dispose();

        string? Fact(Serilog.Events.LogEvent e, string name) => (e.Properties.GetValueOrDefault(name) as Serilog.Events.ScalarValue)?.Value?.ToString();
        var loaded = Assert.Single(log.Events, e => Fact(e, "Outcome") == "Loaded");
        Assert.Equal((bundle.BundleId.ToString(), "batch1"), (Fact(loaded, "BundleId"), Fact(loaded, "TokenName")));
        Assert.Equal(5, log.Events.Count(e => Fact(e, "Outcome") == "Refused"));
        Assert.Equal(impostor.BundleId.ToString(), Fact(Assert.Single(log.Events, e => Fact(e, "Outcome") == "NotLoaded"), "BundleId"));

        // Nothing gathered, and nothing that opens anything, is in the log: neither in the text nor in the facts behind it.
        var logged = string.Join("\n", log.Lines) + string.Join("\n", log.Events.SelectMany(e => e.Properties.Values));
        var secrets = bundle.Findings.Select(f => f.Value).OfType<string>().Where(v => v.Length >= 8).ToList();
        Assert.True(secrets.Count > 5);
        Assert.All([.. secrets, config.UploadToken!, wrong, dbKey, Read(cfg.PrivateKeyPasswordFile)], s => Assert.DoesNotContain(s, logged));
    }

    [Fact]
    public async Task The_uploader_tries_again_after_a_fault_but_not_after_a_refusal()
    {
        var cfg = new GathererConfig { IntakeUrl = "https://intake.example:8443", UploadToken = "crt_test", ServerCertificateSha256 = new string('0', 64), PublicKeyPem = "", KeyId = "" };
        async Task<(BundleUploader.UploadResult Result, int Calls, TestLog Log)> Send(params HttpStatusCode?[] answers)
        {
            var (calls, log) = (0, new TestLog());
            using var http = new HttpClient(new FakeConnection((r, _) =>
            {
                Assert.Equal("Bearer crt_test", r.Headers.Authorization!.ToString());
                return answers[calls++] is { } code ? new HttpResponseMessage(code) { Content = new StringContent("{}") } : throw new HttpRequestException("cable unplugged");
            }));
            return (await BundleUploader.UploadAsync(cfg, [1, 2], "x", log.Logger, http: http, retryAfter: TimeSpan.Zero), calls, log);
        }

        var recovered = await Send(null, HttpStatusCode.ServiceUnavailable, HttpStatusCode.Accepted);
        Assert.True(recovered.Result.Ok);
        Assert.Equal(3, recovered.Calls);
        Assert.Equal("Upload attempt 1 failed (cable unplugged); retrying.", recovered.Log.Lines.First());
        Assert.Equal(1, (await Send(HttpStatusCode.Unauthorized)).Calls);
        Assert.False((await Send(null, null, null)).Result.Ok);
    }

    [Fact]
    public void A_certificate_from_something_in_between_is_named()
    {
        Assert.Contains("antivirus", BundleUploader.WrongCertificate("CN=intake", "CN=Some Web Shield"));
        Assert.Contains("CN=Some Web Shield", BundleUploader.WrongCertificate("CN=intake", "CN=Some Web Shield"));
        Assert.DoesNotContain("antivirus", BundleUploader.WrongCertificate("CN=intake", "CN=intake")); // another intake, or a new certificate
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("10.0.0.5", true)]
    [InlineData("203.0.113.9", false)]
    public async Task Connections_from_internet_addresses_are_dropped(string from, bool passed)
    {
        var (log, reached) = (new TestLog(), false);
        var listen = new ConnectionBuilder(new ServiceCollection().BuildServiceProvider());
        listen.OnlyPrivateNetworks(log.Logger);
        listen.Run(_ => { reached = true; return Task.CompletedTask; });
        var connection = new DefaultConnectionContext { RemoteEndPoint = new IPEndPoint(IPAddress.Parse(from), 5000) };
        await listen.Build()(connection);
        Assert.Equal(passed, reached);
        Assert.Equal(passed ? 0 : 1, log.Lines.Count);
    }
}

[Collection("environment")]
public class MockedSeqTests
{
    private static string Capture(Action a)
    {
        var before = Console.Out;
        var output = new StringWriter();
        Console.SetOut(TextWriter.Synchronized(output));
        try { a(); } finally { Console.SetOut(before); }
        return output.ToString();
    }

    [Fact]
    public void Events_go_to_Seq_with_the_key_and_to_the_console()
    {
        var sent = new List<string>();
        var seq = new FakeConnection((r, body) =>
        {
            Assert.Equal("fake-seq-key-123456", r.Content!.Headers.GetValues("X-Seq-ApiKey").Single());
            lock (sent) sent.Add(body);
            return new HttpResponseMessage(HttpStatusCode.Created);
        });
        var output = Capture(() =>
        {
            using var log = SeqLogs.Create("test", new KnownSecrets().Add("fake-db-key-1"), "http://seq", () => "fake-seq-key-123456", seq);
            log.Information("upload from {Host} with {Oops}", "WEB01", "fake-db-key-1");
        });
        var all = string.Join("\n", sent);
        Assert.True(all.Length > 0, output);
        Assert.Contains("\"Host\":\"WEB01\"", all);
        Assert.Contains("\"Program\":\"test\"", all);
        Assert.Contains("upload from WEB01 with ***", output);
        Assert.DoesNotContain("fake-", all + output);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(null)]
    public void A_Seq_that_refuses_or_is_down_only_costs_a_warning(HttpStatusCode? status)
    {
        var seq = new FakeConnection((_, _) => status is { } s ? new HttpResponseMessage(s) : throw new HttpRequestException("nobody there"));
        var output = Capture(() =>
        {
            using var log = SeqLogs.Create("test", new KnownSecrets(), "http://seq", () => "fake-seq-key-123456", seq);
            log.Information("still here");
        });
        Assert.Contains("still here", output);
        Assert.Contains("Seq isn't taking logs", output);
        Assert.DoesNotContain("fake-seq-key", output);
    }

    [Fact]
    public void Without_a_readable_key_logs_stay_on_the_console()
    {
        var output = Capture(() =>
        {
            using var log = SeqLogs.Create("test", new KnownSecrets(), "http://seq", () => throw new FileNotFoundException("no key file"), new FakeConnection((_, _) => throw new InvalidOperationException("must not be called")));
            log.Information("still here");
        });
        Assert.Contains("not to Seq: no key file", output);
        Assert.Contains("still here", output);
    }
}
