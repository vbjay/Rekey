using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using CredRemediation.Tool;
using Serilog.Events;

namespace CredRemediation.Tests;

[Collection("environment")]
public class LogTests
{
    private const string Key = "fake-seq-key-123456";

    /// <summary>Stands in for Seq: takes events only with the right key, and keeps what it was sent.</summary>
    private sealed class FakeSeq : IDisposable
    {
        private readonly HttpListener _http = new();
        public string Url { get; }
        public ConcurrentQueue<string> Bodies { get; } = [];
        public string All => string.Join("\n", Bodies);

        public FakeSeq()
        {
            Url = $"http://localhost:{FreePort()}";
            _http.Prefixes.Add(Url + "/");
            _http.Start();
            _ = Task.Run(async () =>
            {
                while (_http.IsListening)
                {
                    HttpListenerContext c;
                    try { c = await _http.GetContextAsync(); } catch (Exception ex) when (ex is HttpListenerException or ObjectDisposedException) { return; }
                    var allowed = c.Request.Headers["X-Seq-ApiKey"] == Key;
                    if (allowed) Bodies.Enqueue(await new StreamReader(c.Request.InputStream).ReadToEndAsync());
                    c.Response.StatusCode = allowed ? 201 : 401;
                    c.Response.Close("{}"u8.ToArray(), false);
                }
            });
        }

        public void Dispose() => _http.Close();
    }

    private static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }

    private static async Task<(string Output, string[] Secrets, Guid Bundle)> RunIntake(TempDir dir, string seqUrl, bool keyFile = true)
    {
        var port = FreePort();
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], port, "local", [], false));
        Setup.GathererConfigCommand(dir.Path, "batch1", $"https://localhost:{port}", null, offline: false);
        var deploy = new Deployment(dir.Path);
        if (keyFile) File.WriteAllText(dir.File("seq.txt"), Key + "\n");
        (IntakeConfig.Load(deploy.IntakeConfig) with { SeqUrl = seqUrl, SeqApiKeyFile = dir.File("seq.txt") }).Save(deploy.IntakeConfig);
        var config = GathererConfig.Load(Path.Combine(deploy.Gatherers, "batch1.json"));
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);

        var before = Console.Out;
        var output = new StringWriter();
        Console.SetOut(TextWriter.Synchronized(output));
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(1));
            var server = IntakeServer.RunAsync(IntakeConfig.Load(deploy.IntakeConfig), f => File.ReadAllText(f).Trim(), cts.Token);
            for (var up = false; !up;)
            {
                Assert.False(server.IsCompleted);
                try { using var c = new TcpClient(); await c.ConnectAsync(IPAddress.Loopback, port, cts.Token); up = true; }
                catch (SocketException) { await Task.Delay(200, cts.Token); }
            }
            Assert.Equal(401, (await BundleUploader.UploadAsync(config with { UploadToken = "crt_wrong-but-secret" }, [1], "t", null, 1)).StatusCode);
            Assert.Equal(202, (await BundleUploader.UploadAsync(config, BundleSerializer.Write(bundle, pub, config.UploadToken), "t", null, 1)).StatusCode);
            Assert.Equal(BundleState.Loaded, (await BundleUploader.WaitForResultAsync(config, bundle.BundleId, TimeSpan.FromSeconds(40))).State);
            await cts.CancelAsync();
            await server;
        }
        finally { Console.SetOut(before); }

        var values = bundle.Findings.Select(f => f.Value).OfType<string>().Where(v => v.Length >= 8);
        return (output.ToString(), [.. values, config.UploadToken!, "crt_wrong-but-secret", Key,
            .. new[] { "db_key", "key_password", "tls_password" }.Select(n => File.ReadAllText(deploy.Secret(n)).Trim())], bundle.BundleId);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Intake_events_reach_Seq_with_their_facts_and_without_any_secret()
    {
        using var dir = new TempDir();
        using var seq = new FakeSeq();
        var (output, secrets, bundle) = await RunIntake(dir, seq.Url);
        var events = seq.All.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => System.Text.Json.Nodes.JsonNode.Parse(l)!.AsObject()).ToList();
        var loaded = Assert.Single(events, e => (string?)e["Outcome"] == "Loaded");
        Assert.Equal(bundle.ToString(), (string?)loaded["BundleId"]);
        Assert.Equal("batch1", (string?)loaded["TokenName"]);
        Assert.Equal("credrem", (string?)loaded["Program"]);
        Assert.Contains(events, e => (string?)e["Outcome"] == "Received");
        Assert.Contains(events, e => (string?)e["Outcome"] == "Refused" && (string?)e["@l"] == "Warning");
        Assert.True(secrets.Length > 10);
        Assert.All(secrets, s => { Assert.DoesNotContain(s, seq.All); Assert.DoesNotContain(s, output); });

        // Setting up again keeps where the logs go.
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["localhost"], 9000, "local", [], true));
        Assert.Equal(seq.Url, IntakeConfig.Load(new Deployment(dir.Path).IntakeConfig).SeqUrl);
    }

    [Theory]
    [InlineData(true, "Seq isn't taking logs")] // nothing listens there
    [InlineData(false, "not to Seq")] // the key file is missing
    [Trait("Category", "Integration")]
    public async Task Uploads_work_without_Seq_and_the_console_says_so(bool keyFile, string expected)
    {
        using var dir = new TempDir();
        var (output, _, _) = await RunIntake(dir, $"http://localhost:{FreePort()}", keyFile);
        Assert.Contains(expected, output);
        Assert.Contains("received bundle", output);
    }

    [Fact]
    public void Logs_are_never_sent_to_an_internet_address()
    {
        var before = Console.Out;
        var output = new StringWriter();
        Console.SetOut(TextWriter.Synchronized(output));
        try { using var log = SeqLogs.Create("test", new KnownSecrets(), "http://203.0.113.9", () => Key); log.Information("hello"); }
        finally { Console.SetOut(before); }
        Assert.Contains("is an internet address", output.ToString());
        Assert.Throws<ArgumentException>(() => SeqLogs.CheckUrl("http://admin:pw@localhost"));
        Assert.Throws<ArgumentException>(() => SeqLogs.CheckUrl("localhost:8545"));
    }

    [Fact]
    public void Known_secrets_are_masked_wherever_a_library_puts_them()
    {
        var secrets = new KnownSecrets().AddConnectionString("Host=db;Username=u;Password=fake-Pa55/word").Add("abc");
        var log = new TestLog(secrets: secrets);
        log.Logger.Error(new InvalidOperationException("outer", new IOException("login fake-Pa55/word failed")), "bad {Value} {@Nested} {List}",
            "x fake-Pa55/word", new { Inner = "fake-Pa55/word", Link = new Uri("http://h/?p=fake-Pa55%2Fword") }, new[] { "fake-Pa55/word", "abc" });
        log.Logger.Information("a library wrote fake-Pa55/word into its text");
        var e = log.Events.First();
        Assert.DoesNotContain("Pa55", string.Join("\n", log.Lines) + e.Exception + string.Join("", e.Properties.Values));
        Assert.Contains("IOException", e.Exception!.ToString()); // still says what went wrong
        Assert.Contains("abc", log.Lines.First()); // too short to mask without garbling text
    }

    [Fact]
    public void One_event_is_one_line_and_says_how_serious_it_is()
    {
        var at = new LogEvent(DateTimeOffset.UnixEpoch, LogEventLevel.Warning, new Exception("a\nb"), new Serilog.Parsing.MessageTemplateParser().Parse("from {Host}"),
            [new LogEventProperty("Host", new ScalarValue("x\r\n2026 FAKE\u001b[31m")), new LogEventProperty(Logs.Area, new ScalarValue("viewer"))]);
        var text = new StringWriter();
        new Logs.OneLine().Format(at, text);
        Assert.StartsWith("1970-01-01T00:00:00.0000000Z WARNING viewer: from x  2026 FAKE", text.ToString());
        Assert.DoesNotContain(text.ToString().TrimEnd('\r', '\n'), char.IsControl);
    }
}
