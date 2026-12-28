using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;
using Serilog.Events;

namespace CredRemediation.Tests;

/// <summary>What the log says for reading back later: which part, which analyzer, who, and which credential. Never a value.</summary>
public class AuditTests
{
    private static object? Fact(LogEvent e, string name) => e.Properties.GetValueOrDefault(name) is ScalarValue s ? s.Value : e.Properties.GetValueOrDefault(name)?.ToString();

    private static string All(TestLog log) => string.Join("\n", log.Events.Select(e => e.RenderMessage() + string.Join(" ", e.Properties.Select(p => $"{p.Key}={p.Value}")) + e.Exception));

    [Fact]
    public async Task Everything_a_viewer_does_is_noted_with_who_and_what_but_no_values()
    {
        await using var api = await TestApi.StartAsync();
        var viewer = api.Viewer(api.Config("alex"));
        var all = await viewer.CredentialsAsync();
        var (a, b) = (all[0].Id, all[1].Id);
        var before = api.Store.ListCredentials().Select(c => c.SecretValue).OfType<string>().Where(v => v.Length >= 6).ToList();
        await viewer.DetailAsync(a);
        await viewer.DetailAsync(a);
        await viewer.RevealAsync(a);
        await viewer.SetStatusAsync([a], "rotated", "typed-note-with-a-password", false);
        await viewer.LinkAsync([a, b], "typed-note-with-a-password");
        await viewer.UnlinkAsync([a]);
        await viewer.AddAliasAsync("alias-x", "server-y");
        await viewer.AddSuffixAsync("corp.example");
        await viewer.ExportProjectAsync("export-password-1", "export-password-1");
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.ExportProjectAsync("export-password-1", "another"));

        var audit = api.Log.Events.Where(e => Fact(e, "Audit") is true).ToList();
        Assert.All(audit, e => { Assert.Equal("alex", Fact(e, "Viewer")); Assert.Equal(Parts.Api, Fact(e, LogContext.Part)); });
        var actions = audit.Select(e => (string)Fact(e, "Action")!).ToList();
        foreach (var expected in new[] { "OpenViewer", "Reveal", "SetStatus", "Link", "Unlink", "AddAlias", "AddSuffix" }) Assert.Single(actions, expected);
        Assert.Single(actions, "Detail"); // not again for each refresh
        Assert.Equal(["Failed", null], audit.Where(e => (string?)Fact(e, "Action") == "ExportProject").Select(e => (string?)Fact(e, "Outcome")).Order().Reverse());
        Assert.Contains($"#{a} {all[0].DisplayName}", audit.Single(e => (string?)Fact(e, "Action") == "Reveal").Properties["Credentials"].ToString().Replace("\\\"", "\"").Replace(@"\\", @"\"));

        var text = All(api.Log);
        Assert.True(before.Count > 5);
        Assert.All(before.Append("typed-note-with-a-password").Append("export-password-1"), v => Assert.DoesNotContain(v, text));
    }

    [Fact]
    public async Task A_viewers_own_log_comes_through_the_API_under_the_name_of_its_token()
    {
        await using var api = await TestApi.StartAsync();
        var config = api.Config("alex");
        using (var connection = api.Connect(config))
        {
            using (var log = ViewerLog.Create("credrem-desktop", Parts.DesktopViewer, new KnownSecrets().Add(config.Token), connection))
            {
                log.Audit("OpenViewer").Information("opened with {Token}", config.Token);
                log.ForContext("Viewer", "somebody else").ForContext("Part", Parts.Intake).ForContext("Count", 3).Warning(new InvalidOperationException("broken"), "claims to be another");
            }
            var events = api.Log.Events.Where(e => (string?)Fact(e, "Program") == "credrem-desktop").ToList();
            Assert.Equal(2, events.Count);
            Assert.All(events, e => { Assert.Equal("alex", Fact(e, "Viewer")); Assert.Equal(Parts.DesktopViewer, Fact(e, LogContext.Part)); });
            var here = CredRemediation.Core.Metadata.RunBy.Current;
            Assert.All(api.Log.Events, e => Assert.Equal((here.Fqdn ?? here.Machine, here.User), ((string?)Fact(e, "MachineName"), (string?)Fact(e, "UserName"))));
            Assert.Equal((LogEventLevel.Warning, 3L), (events[1].Level, Fact(events[1], "Count")));
            Assert.Contains("broken", events[1].Exception!.ToString());
            Assert.DoesNotContain(config.Token, All(api.Log));
        }
        var before = api.Log.Events.Count();
        api.Tokens.Clear();
        using var revoked = api.Connect(config);
        using (var log = ViewerLog.Create("credrem-web", Parts.WebViewer, new KnownSecrets(), revoked)) log.Information("not wanted");
        Assert.DoesNotContain(api.Log.Events.Skip(before), e => e.RenderMessage().Contains("not wanted"));
    }

    [Fact]
    public void A_step_of_a_viewer_stays_a_step()
    {
        var facts = new Dictionary<string, System.Text.Json.JsonElement>
        {
            ["SpanStartTimestamp"] = System.Text.Json.JsonSerializer.SerializeToElement(new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc)),
            ["ParentSpanId"] = System.Text.Json.JsonSerializer.SerializeToElement("00f067aa0ba902b7"),
            ["not a name"] = System.Text.Json.JsonSerializer.SerializeToElement("x"),
        };
        var e = ViewerLog.Read(new(DateTimeOffset.UtcNow, LogEventLevel.Information, "ask API: Link", facts, null, "4bf92f3577b34da6a3ce929d0e0e4736", "b7ad6b7169203331"), "something", "alex");
        Assert.Equal("4bf92f3577b34da6a3ce929d0e0e4736", e.TraceId?.ToHexString());
        Assert.Equal("b7ad6b7169203331", e.SpanId?.ToHexString());
        Assert.IsType<DateTime>(Fact(e, "SpanStartTimestamp"));
        Assert.IsType<System.Diagnostics.ActivitySpanId>(Fact(e, "ParentSpanId"));
        Assert.Equal("viewer", Fact(e, LogContext.Part));
        Assert.False(e.Properties.ContainsKey("not a name"));
        Assert.Equal("unknown", Fact(e, LogContext.MachineName)); // not the API's
        Assert.Null(ViewerLog.Read(new(DateTimeOffset.UtcNow, LogEventLevel.Information, "x", facts, null, "zz", "0000000000000000"), Parts.WebViewer, "alex").TraceId is { } t && t != default ? t : null);
    }

    private sealed class Chatty(string name, bool fails) : IFileAnalyzer
    {
        public Serilog.ILogger? Log { get; set; }
        public string Name => name;
        public bool CanAnalyze(string filePath) => filePath.EndsWith(".txt", StringComparison.Ordinal);
        public IEnumerable<Finding> Analyze(FileAnalysisContext context)
        {
            Log!.Information("said by a library that {Who} uses", name);
            return fails ? throw new NotSupportedException("quotes the file: hunter2-secret") : [];
        }
    }

    [Fact]
    public async Task What_is_logged_during_an_analysis_names_the_analyzer()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("a.txt"), "x");
        var log = new TestLog();
        Chatty[] analyzers = [new("first", false) { Log = log.Logger }, new("second", true) { Log = log.Logger }];
        var bundle = await new ConfigScanner(new AnalyzerRegistry().Register(analyzers[0]).Register(analyzers[1])).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, Log = log.Logger });
        foreach (var a in analyzers) Assert.Equal(a.Name, Fact(log.Events.Single(e => e.RenderMessage().Contains($"\"{a.Name}\" uses")), LogContext.Analyzer));
        Assert.Equal("second", Fact(Assert.Single(log.Events, e => e.Level == LogEventLevel.Warning), LogContext.Analyzer));
        Assert.Equal("second", Assert.Single(bundle.Errors, e => e.Path.EndsWith("a.txt")).Analyzer);
        Assert.DoesNotContain("hunter2", All(log));
        log.Logger.Information("afterwards");
        Assert.False(log.Events.Last().Properties.ContainsKey(LogContext.Analyzer));
    }

    [Fact]
    public void A_command_is_noted_without_arguments_that_could_be_secret()
    {
        var (name, password, ids) = (new System.CommandLine.Option<string>("--name"), new System.CommandLine.Option<string>("--password"), new System.CommandLine.Argument<long[]>("ids"));
        var sub = new System.CommandLine.Command("mark") { name, password, ids };
        sub.SetAction(_ => 0);
        var root = new System.CommandLine.RootCommand { sub };
        var (command, arguments) = CliAudit.Describe(root.Parse(["mark", "4", "7", "--name", "x", "--password", "hunter2"]))!.Value;
        Assert.Equal("credrem mark", command);
        Assert.Equal(["--name x", "ids 4 7"], arguments.Order());
        Assert.Null(CliAudit.Describe(root.Parse(["mark", "--help"])));
    }
}
