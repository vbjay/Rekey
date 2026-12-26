using System.Net;
using System.Text.Json.Nodes;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using CredRemediation.Tool;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Serilog.Events;

namespace CredRemediation.Tests;

[Collection("environment")] // listening is per process, so nothing else runs meanwhile
public class TracingTests
{
    private static object? Fact(LogEvent e, string name) => (e.Properties.GetValueOrDefault(name) as ScalarValue)?.Value;
    private static bool IsSpan(LogEvent e) => e.Properties.ContainsKey("SpanStartTimestamp");
    private static LogEvent Span(TestLog log, string name) => log.Events.First(e => IsSpan(e) && e.RenderMessage() == name);

    [Fact]
    public async Task An_upload_and_what_became_of_it_are_one_trace_without_secrets()
    {
        using var dir = new TempDir();
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], 9000, "local", [], false));
        Setup.GathererConfigCommand(dir.Path, "batch1", "https://localhost:9000", null, offline: false);
        var deploy = new Deployment(dir.Path);
        var cfg = IntakeConfig.Load(deploy.IntakeConfig);
        var config = GathererConfig.Load(Path.Combine(deploy.Gatherers, "batch1.json"));
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);
        string Read(string f) => File.ReadAllText(f).Trim();

        var log = new TestLog(level: LogEventLevel.Verbose);
        using var spans = WebSpans.Listen(log.Logger);
        using var store = CredentialStore.Open(cfg.Provider, Read(cfg.Database[5..]), Read(cfg.DatabaseKeyFile), createIfMissing: true);
        var intake = new Intake(store, () => BundleKeys.LoadPrivate(File.ReadAllText(cfg.PrivateKey), Read(cfg.PrivateKeyPasswordFile)), true, () => UploadToken.Load(cfg.UploadTokensFile));
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        IntakeServer.AddLimits(builder.Services);
        await using var app = builder.Build();
        IntakeServer.MapEndpoints(app, cfg, deploy.Inbox, config.KeyId, intake.Uploaded, log.Logger);
        await app.StartAsync();
        using var http = app.GetTestClient();
        http.DefaultRequestHeaders.Add("traceparent", "00-11111111111111111111111111111111-2222222222222222-01");

        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions
        {
            Roots = [TestHelpers.SamplesDir], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, Log = log.Logger,
        });
        Assert.True((await BundleUploader.UploadAsync(config, BundleSerializer.Write(bundle, pub, config.UploadToken), "t", log.Logger, attempts: 1, http: http)).Ok);
        await intake.WatchAsync(deploy.Inbox, TimeSpan.Zero, once: true, autoLink: false, log.Logger, default);
        using var viewer = new FindingsViewer(store, log.Logger);
        var id = (await viewer.CredentialsAsync())[0].Id;
        await viewer.Reveal(id, "test");
        await viewer.SetStatusAsync([id], "rotated", null, false);
        await Assert.ThrowsAnyAsync<Exception>(() => viewer.DetailAsync(-1));
        intake.Dispose();

        // The gatherer's side: folder and files belong to the scan.
        var scan = Span(log, "scan");
        Assert.Equal(bundle.Findings.Count, Fact(scan, "Findings"));
        Assert.Equal(scan.TraceId, Span(log, "read file").TraceId);
        // The intake's side: what was received and how it was loaded are one trace, and not the one a sender asks for.
        var request = log.Events.First(e => IsSpan(e) && Equals(Fact(e, "RequestMethod"), "POST"));
        Assert.Equal((bundle.BundleId.ToString(), 202), (Fact(request, "BundleId")?.ToString(), Fact(request, "StatusCode")));
        Assert.NotEqual("11111111111111111111111111111111", request.TraceId!.Value.ToHexString());
        foreach (var step in new[] { "load bundle", "decrypt bundle", "store bundle", "detect rotations", "sql" })
            Assert.Contains(log.Events, e => IsSpan(e) && e.RenderMessage() == step && e.TraceId == request.TraceId);
        Assert.Equal(request.TraceId, log.Events.Single(e => Equals(Fact(e, "Outcome"), "Loaded") && !IsSpan(e)).TraceId);
        Assert.Equal(LogEventLevel.Error, Span(log, "viewer: Detail").Level);
        Assert.NotNull(Span(log, "viewer: SetStatus"));

        var logged = string.Join("\n", log.Lines) + string.Join("\n", log.Events.SelectMany(e => e.Properties.Values)) + string.Join("\n", log.Events.Select(e => e.Exception));
        var secrets = bundle.Findings.Select(f => f.Value).OfType<string>().Where(v => v.Length >= 8).ToList();
        Assert.True(secrets.Count > 5);
        Assert.All([.. secrets, config.UploadToken!, Read(cfg.DatabaseKeyFile), Read(cfg.PrivateKeyPasswordFile)], s => Assert.DoesNotContain(s, logged));
    }

    [Fact]
    public async Task Query_strings_stay_out_of_request_spans()
    {
        var log = new TestLog();
        using var spans = WebSpans.Listen(log.Logger);
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync();
        await app.GetTestClient().GetStringAsync("/?token=fake-viewer-token");
        Assert.Contains(log.Lines, l => l.StartsWith("GET / ("));
        Assert.DoesNotContain("fake-viewer-token", string.Join("\n", log.Lines));
    }

    [Theory]
    [InlineData(LogEventLevel.Debug, true)]
    [InlineData(LogEventLevel.Warning, false)]
    public void Seq_gets_spans_and_details_while_the_console_stays_readable(LogEventLevel level, bool detailed)
    {
        var sent = new List<string>();
        var seq = new FakeConnection((_, body) => { lock (sent) sent.Add(body); return new HttpResponseMessage(HttpStatusCode.Created); });
        string Run(LogEventLevel console)
        {
            var before = Console.Out;
            var output = new StringWriter();
            Console.SetOut(TextWriter.Synchronized(output));
            try
            {
                using var log = SeqLogs.Create("test", new KnownSecrets().Add("fake-db-key-1"), "http://seq", () => "fake-seq-key-123456", seq, level, console);
                using var spans = Spans.Listen(log);
                using var outer = Spans.Start("outer step").With("Key", "fake-db-key-1");
                using (Spans.Start("inner step")) log.Debug("a detail");
                using (Spans.Read("regular refresh")) log.Information("usual line");
            }
            finally { Console.SetOut(before); }
            return output.ToString();
        }

        var normal = Run(LogEventLevel.Information);
        Assert.Contains("usual line", normal);
        Assert.DoesNotContain("step", normal);
        Assert.DoesNotContain("a detail", normal);

        var events = string.Join("\n", sent).Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => JsonNode.Parse(l)!).ToList();
        if (detailed)
        {
            JsonNode Named(string text) => events.Single(e => ((string?)e["@mt"] ?? (string?)e["@m"]) == text);
            var (outer, inner) = (Named("outer step"), Named("inner step"));
            Assert.NotNull(outer["@st"]);
            Assert.Equal((string?)outer["@sp"], (string?)inner["@ps"]);
            Assert.Equal((string?)outer["@tr"], (string?)Named("a detail")["@tr"]);
            Assert.Equal("***", (string?)outer["Key"]);
        }
        else Assert.Empty(events);
        Assert.DoesNotContain("regular refresh", string.Join("\n", sent)); // level Verbose only

        var verbose = Run(LogEventLevel.Debug);
        Assert.Matches(@"inner step \(\d", verbose);
        Assert.Contains("a detail", verbose);
        Assert.DoesNotContain("fake-", verbose);
    }

    [Fact]
    public async Task The_bundle_says_how_long_each_part_of_a_scan_took()
    {
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        var t = bundle.Metadata!["timings"]!;
        Assert.True((int)t["filesSeen"]! >= bundle.Files.Count && (long)t["totalMs"]! >= (long)t["readFilesMs"]!);
    }
}
