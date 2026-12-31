using System.Reflection;
using System.Reflection.Emit;
using Rekey.Core.Analyzers;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Logging;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tool;
using Serilog.Events;

namespace Rekey.Tests;

/// <summary>Analyzers of your own: DLLs that are read without being run, what the viewers show about them, and what they log.</summary>
public class ExtraAnalyzerTests
{
    /// <summary>A DLL made here, with classes that have no code at all: running anything in it would fail.</summary>
    private static byte[] Dll(string name, string[] analyzers, Type? uses = null, string? needs = null, string? analyzerBase = null)
    {
        var assembly = new PersistedAssemblyBuilder(new AssemblyName(name) { Version = new(1, 0) }, typeof(object).Assembly);
        var module = assembly.DefineDynamicModule(name);
        var parent = typeof(object);
        if (analyzerBase is not null)
        {
            var b = module.DefineType(analyzerBase, TypeAttributes.Public | TypeAttributes.Abstract, typeof(object), [typeof(IFileAnalyzer)]);
            foreach (var m in typeof(IFileAnalyzer).GetMethods().Where(m => m.IsAbstract))
                b.DefineMethod(m.Name, MethodAttributes.Public | MethodAttributes.Virtual | MethodAttributes.Abstract, m.ReturnType, [.. m.GetParameters().Select(p => p.ParameterType)]);
            parent = b.CreateType();
        }
        foreach (var a in analyzers)
        {
            var t = module.DefineType(a, TypeAttributes.Public, parent, analyzerBase is null ? [typeof(IFileAnalyzer)] : []);
            foreach (var m in typeof(IFileAnalyzer).GetMethods().Where(m => m.IsAbstract))
            {
                var body = t.DefineMethod(m.Name, MethodAttributes.Public | MethodAttributes.Virtual, m.ReturnType, [.. m.GetParameters().Select(p => p.ParameterType)]).GetILGenerator();
                body.Emit(OpCodes.Ldnull);
                body.Emit(OpCodes.Throw);
            }
            t.CreateType();
        }
        var other = module.DefineType("Other", TypeAttributes.Public);
        if (uses is not null) other.DefineField("Uses", uses, FieldAttributes.Public);
        if (needs is not null)
        {
            var needed = new PersistedAssemblyBuilder(new AssemblyName(needs), typeof(object).Assembly).DefineDynamicModule(needs).DefineType("Needed", TypeAttributes.Public);
            other.DefineField("Needs", needed.CreateType(), FieldAttributes.Public);
        }
        other.CreateType();
        using var to = new MemoryStream();
        assembly.Save(to);
        return to.ToArray();
    }

    [Fact]
    public void A_DLL_is_read_and_never_run()
    {
        var dll = AnalyzerDll.Read(Dll("Acme.Packs", ["Acme.B", "Acme.A"], needs: "Acme.Shared"), "a.dll");
        Assert.Equal(("Acme.Packs", "Acme.A, Acme.B", "Acme.Shared"), (dll.Name, string.Join(", ", dll.Analyzers), string.Join(", ", dll.Needs)));
        Assert.Equal(["Acme.C"], AnalyzerDll.Read(Dll("Acme.Base", ["Acme.C"], analyzerBase: "Acme.Common"), "a.dll").Analyzers);
        Assert.Empty(AnalyzerDll.Read(Dll("Acme.Log", ["A"], uses: typeof(Serilog.ILogger)), "a.dll").Needs); // a gatherer has it
        Assert.Empty(AnalyzerDll.Read(Dll("Acme.Xml", ["A"], uses: typeof(System.Xml.Linq.XElement)), "a.dll").Needs);
        Assert.Contains("Microsoft.Data.Sqlite", AnalyzerDll.Read(Dll("Acme.Sql", ["A"], uses: typeof(Microsoft.Data.Sqlite.SqliteConnection)), "a.dll").Needs); // the intake has it, a gatherer doesn't
        Assert.DoesNotContain(AppDomain.CurrentDomain.GetAssemblies(), a => a.GetName().Name is "Acme.Packs" or "Acme.Base" or "Acme.Log" or "Acme.Xml" or "Acme.Sql");
    }

    [Theory]
    [InlineData("../../keys/x")]
    [InlineData("Rekey.Extra")]
    [InlineData("Serilog")]
    [InlineData("a;b")]
    [InlineData("..")]
    public void A_name_that_would_reach_or_replace_other_files_is_refused(string name) => Assert.Throws<ArgumentException>(() => AnalyzerDll.Read(Dll(name, ["A"]), "a.dll"));

    [Fact]
    public void Anything_else_is_refused()
    {
        foreach (var junk in new[] { [], new byte[4000], [.. "MZ"u8, .. new byte[500]], Dll("Acme.Packs", ["A"])[..600] })
            Assert.Contains("isn't a .NET assembly", Assert.Throws<InvalidDataException>(() => AnalyzerDll.Read(junk, "a.dll")).Message);
    }

    private static AnalyzerBuild Built(string? sha256, params byte[][] dlls) => new(dlls, sha256);

    [Fact]
    public async Task Viewers_only_choose_what_is_built_and_the_log_says_who()
    {
        using var dir = new TempDir();
        TestSetup.Run(dir.Path, 9000);
        var d = new Deployment(dir.Path);
        var packs = new AnalyzerPacks(d);
        var log = new TestLog();
        using var store = CredentialStore.Open(dir.File("v.db"), "test-db-key-not-real");
        using var viewer = new FindingsViewer(store, log.Logger, who: "web", gatherers: new GathererMaker(d, IntakeConfig.Load(d.IntakeConfig), "aa"));

        // A name, never a path: which code can be built is up to whoever writes in src/Analyzers/3rdParty.
        foreach (var name in new[] { "../src/Rekey.Core", dir.Path, "Acme.Nowhere", "" })
            Assert.Contains("no project named", (await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddGathererAnalyzersAsync(name, null))).Message);
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddGathererAnalyzersAsync("a\"/>", "1.0.0"));
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddGathererAnalyzersAsync("Acme.Packs", "1.*"));
        Assert.Empty(packs.List());

        packs.Add(Built("s1", Dll("Acme.Packs", ["Acme.A"], needs: "Acme.Shared"), Dll("Acme.Shared", [])), "Acme.Packs", null);
        packs.Remove(AnalyzerPacks.Own[0]);
        Assert.Contains($"{AnalyzerPacks.Own[0]}: left out", (await viewer.GathererAnalyzersAsync()).Select(a => a.Text));
        Assert.True(await viewer.RemoveGathererAnalyzersAsync("Acme.Packs"));
        Assert.True(await viewer.RemoveGathererAnalyzersAsync(AnalyzerPacks.Own[0])); // puts it back
        Assert.False(await viewer.RemoveGathererAnalyzersAsync("Acme.Packs"));
        Assert.Empty(packs.List());
        Assert.Empty(Directory.GetFiles(Path.Combine(d.Config, "analyzers"), "*.dll")); // also the one that only it needed
        Assert.Contains(log.Events, e => e.RenderMessage().Contains("\"Acme.Packs\" set back by \"web\"") && e.Properties.ContainsKey("Audit"));
    }

    [Fact]
    public void Projects_are_offered_and_only_used_once_they_are_added()
    {
        using var dir = new TempDir();
        void Write(string file, string text) { Directory.CreateDirectory(Path.GetDirectoryName(dir.File(file))!); File.WriteAllText(dir.File(file), text); }
        Write("analyzers/Acme.Packs/Acme.Packs.csproj", "<Project/>");
        Write("analyzers/Acme.Packs/A.cs", "class A;");
        Write("analyzers/Acme.Packs.Tests/Acme.Packs.Tests.csproj", "<Project/>");
        Write("analyzers/notes/readme.md", "no project");
        var packs = new AnalyzerPacks(new Deployment(dir.Path));
        IReadOnlyList<AnalyzerProject> Projects() => AnalyzerBuilder.ProjectsIn(dir.File("analyzers"));

        var offered = Assert.Single(packs.Overview(Projects()));
        Assert.Equal((ExtraAnalyzersState.Available, "Acme.Packs", true), (offered.State, offered.Name, offered.CanAdd));
        Assert.Null(packs.WriteBuildFile(dir.File("p.props")));

        packs.Add(Built(Projects()[0].Sha256, Dll("Acme.Packs", ["Acme.A"], needs: "Acme.Gone")), "Acme.Packs", null);
        Write("analyzers/Acme.Packs/obj/x.cs", "left by a build");
        var added = Assert.Single(packs.Overview(Projects()));
        Assert.Equal((ExtraAnalyzersState.Added, "Acme.Packs. Needs Acme.Gone too", false), (added.State, added.Text, added.CanAdd));
        Assert.Contains("Acme.Packs", File.ReadAllText(packs.WriteBuildFile(dir.File("p.props"))!));

        Write("analyzers/Acme.Packs/A.cs", "class B;");
        Assert.Equal((ExtraAnalyzersState.Changed, true), packs.Overview(Projects()).Select(a => (a.State, a.CanAdd)).Single());
        packs.Add(Built(Projects()[0].Sha256, Dll("Acme.Packs", ["Acme.A", "Acme.New"])), "Acme.Packs", null);
        Assert.Equal(["Acme.A", "Acme.New"], Assert.Single(packs.List()).Analyzers);
        Assert.Equal(ExtraAnalyzersState.Added, Assert.Single(packs.Overview(Projects())).State);
    }

    [Fact]
    public void A_list_that_was_changed_outside_Rekey_is_not_used()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        var packs = new AnalyzerPacks(d);
        packs.Add(Built("s", Dll("Acme.Packs", ["Acme.A"])), "Acme.Packs", null);
        var (file, props, key) = (dir.File("config/analyzers/packs.json"), dir.File("p.props"), File.ReadAllText(d.ConfigSigningPublicKey));
        var signed = File.ReadAllText(file);
        void Refused() { foreach (var use in new Action[] { () => packs.List(), () => packs.WriteBuildFile(props), () => packs.Remove("Acme.Packs"), () => packs.Dlls(), () => packs.Add(Built("s", Dll("Acme.More", ["Acme.B"])), "Acme.More", null) }) Assert.Contains("changed outside Rekey", Assert.Throws<InvalidDataException>(use).Message); }

        var other = new Deployment(dir.File("other")); // someone who can write there, with a key of their own
        new AnalyzerPacks(other).Add(Built("s", Dll("Evil.Packs", ["Evil.A"])), "Evil.Packs", null);
        foreach (var changed in new[] { signed.Replace("Acme.A", "Acme.B"), File.ReadAllText(Path.Combine(other.Config, "analyzers/packs.json")), "[]", "", "nonsense" })
        {
            File.WriteAllText(file, changed);
            Refused();
            Assert.Null(AnalyzerPacks.Read(changed, key));
            Assert.Contains("signature", Assert.Throws<InvalidDataException>(() => new AnalyzerPacks(new Deployment(dir.File("builder"))).Restore(changed, key, new Dictionary<string, byte[]>())).Message);
        }

        // The DLL is covered by its hash in the list, also in the builder.
        File.WriteAllText(file, signed);
        Assert.NotNull(packs.WriteBuildFile(props));
        var there = new AnalyzerPacks(new Deployment(dir.File("builder")));
        there.Restore(signed, key, packs.Dlls());
        Assert.NotNull(there.WriteBuildFile(props));
        there.Restore(signed, key, new Dictionary<string, byte[]> { ["Acme.Packs"] = Dll("Acme.Packs", ["Acme.A", "Evil.A"]) });
        Assert.Contains("not the file that was added", Assert.Throws<InvalidDataException>(() => there.WriteBuildFile(props)).Message);

        packs.Remove("Acme.Packs");
        Assert.False(File.Exists(file)); // nothing left to sign
    }

    [Fact]
    public void Only_analyzers_and_what_they_need_are_taken_from_a_build()
    {
        using var dir = new TempDir();
        void Write(string name, params string[] analyzers) => File.WriteAllBytes(dir.File(name + ".dll"), Dll(name, analyzers, needs: name == "Acme.Packs" ? "Acme.Shared" : null));
        Write("Acme.Other");
        Assert.Contains("no analyzers in x", Assert.Throws<InvalidDataException>(() => AnalyzerPacks.Pick(dir.Path, "x")).Message);
        Write("Acme.Packs", "Acme.A");
        Write("Acme.Shared");
        Write("Serilog", "Acme.B"); // a gatherer has its own
        Assert.Equal(["Acme.Packs", "Acme.Shared"], AnalyzerPacks.Pick(dir.Path, "x").Select(c => AnalyzerDll.Read(c, "x").Name));
    }

    [Fact]
    public async Task The_container_answers_with_the_DLLs_or_with_what_went_wrong()
    {
        var log = new TestLog();
        await using var app = AnalyzerBuilder.Create(r => r.Name == "bad" ? throw new InvalidDataException("the tests of bad failed") : Built("s", [1, 2, 3]), () => [new("Acme.Packs", "s")], "key-of-analyzers", log.Logger, k => k.Listen(System.Net.IPAddress.Loopback, 0));
        await app.StartAsync();
        using var http = new HttpClient { BaseAddress = new Uri(app.Urls.First()) }.With("key-of-analyzers");
        Assert.Contains("Acme.Packs", await http.GetStringAsync("/"));
        using var good = await http.PostAsync("/", new StringContent("""{"name":"Acme.Packs"}"""));
        Assert.Equal([1, 2, 3], System.Text.Json.JsonSerializer.Deserialize<AnalyzerBuild>(await good.Content.ReadAsStringAsync(), IntakeConfig.Json)!.Dlls[0]);
        foreach (var (body, says) in new[] { ("""{"name":"bad"}""", "the tests of bad failed"), ("nonsense", "can't be read") })
        {
            using var refused = await http.PostAsync("/", new StringContent(body));
            Assert.Equal((422, true), ((int)refused.StatusCode, (await refused.Content.ReadAsStringAsync()).Contains(says)));
        }
    }

    private sealed class Chatty : IFileAnalyzer
    {
        public string Name => "chatty";
        public bool CanAnalyze(string filePath) => filePath.EndsWith(".chat", StringComparison.Ordinal);

        public IEnumerable<Finding> Analyze(FileAnalysisContext context)
        {
            context.Log.Debug("only for the console");
            context.Log.Information("{User} has {Secret}", "uploader", "made-up-1"); // a mistake that must not get out
            context.Log.Warning(new InvalidDataException("made-up-1 quoted"), "odd line {Line}", 7);
            context.Log.Information("password=Zx9-another-one");
            yield return new Finding { Analyzer = Name, FilePath = context.FilePath, Location = "l", Name = "n", Kind = CredentialKind.Password, Value = "made-up-1" };
        }
    }

    [Fact]
    public async Task What_an_analyzer_logs_is_shown_and_goes_into_the_bundle_without_secrets()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("a.chat"), "text");
        var own = new TestLog(level: LogEventLevel.Debug);
        var bundle = await new ConfigScanner(TestHelpers.Analyzers().Register(new Chatty())).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, Log = own.Logger });

        Assert.Equal(["uploader has ***", "odd line 7 (InvalidDataException)", "password=***"], bundle.AnalyzerLog.Select(e => e.Message));
        Assert.Equal(("chatty", "Warning", "7", dir.File("a.chat")), (bundle.AnalyzerLog[1].Analyzer, bundle.AnalyzerLog[1].Level, bundle.AnalyzerLog[1].Properties["Line"], bundle.AnalyzerLog[1].Path));
        Assert.Contains(own.Lines, l => l.Contains("only for the console"));
        Assert.Contains(own.Lines, l => l.Contains("odd line 7"));
        Assert.DoesNotContain("made-up-1", System.Text.Json.JsonSerializer.Serialize(bundle.AnalyzerLog) + string.Join("\n", own.Lines));
        Assert.Equal(3, BundlePart.Of(bundle).Count(p => p.Log is not null));
    }

    [Fact]
    public void The_intake_logs_it_as_said_by_the_other_computer()
    {
        var log = new TestLog();
        AnalyzerLog.Write(log.Logger, new AnalyzerLogEntry
        {
            Level = "Fatal", Analyzer = "chatty", Path = "/srv/a.chat", Message = "two\nlines " + new string('x', 5000),
            Properties = new() { ["Audit"] = "true", ["Part"] = "intake", ["Line"] = "7" },
        });
        var e = Assert.Single(log.Events);
        Assert.Equal(LogEventLevel.Error, e.Level);
        Assert.DoesNotContain("Audit", e.Properties.Keys); // it can't pass for an entry of the audit trail
        Assert.Contains("\"Line\": \"7\"", e.Properties["AnalyzerProperties"].ToString());
        Assert.True(e.RenderMessage().Length < 2200);
        Assert.DoesNotContain("\n", e.RenderMessage());
    }

    [Fact]
    public async Task A_chatty_analyzer_does_not_fill_the_bundle()
    {
        using var dir = new TempDir();
        for (var i = 0; i < 400; i++) File.WriteAllText(dir.File($"{i}.chat"), "text");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers().Register(new Chatty())).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false });
        Assert.Equal(AnalyzerLog.MostEntries + 1, bundle.AnalyzerLog.Count);
        Assert.Contains("left out", bundle.AnalyzerLog[^1].Message);
    }

    [Fact]
    public void What_the_gatherer_says_goes_along_without_secrets()
    {
        var said = new GathererLog();
        using (var log = Logs.ForGatherer(quiet: true, kept: said))
        {
            log.Information("Scanning {Root}", "/srv/app");
            log.Debug("only with --verbose");
            log.Warning(new IOException("quotes made-up-1"), "Could not read {Path}: {Error}", "/srv/b", "near made-up-1");
            log.Information("{Analyzer}: {AnalyzerMessage} ({Path})", "chatty", "is in the bundle already", "/srv/c");
        }
        var entries = said.Take([new Finding { Analyzer = "t", FilePath = "/srv/b", Location = "l", Name = "n", Kind = CredentialKind.Password, Value = "made-up-1" }]);
        Assert.Equal([("Information", "Scanning /srv/app"), ("Warning", "Could not read /srv/b: near *** (IOException)")], entries.Select(e => (e.Level, e.Message)));

        var bundle = new GatherBundle { Host = new HostInfo { MachineName = "WEB01" }, GathererLog = entries };
        Assert.Equal(2, BundlePart.Of(bundle).Count(p => p.Said is not null));

        var intake = new TestLog();
        GathererLog.Write(intake.Logger, entries[1] with { Message = "two\nlines {Part}" }, "WEB01");
        var e = Assert.Single(intake.Events);
        Assert.Equal(Serilog.Events.LogEventLevel.Warning, e.Level);
        Assert.DoesNotContain("\n", e.RenderMessage());
        Assert.Contains("WEB01", e.RenderMessage());
    }

    [Fact]
    public void A_chatty_gatherer_does_not_fill_the_bundle()
    {
        var said = new GathererLog();
        using (var log = Logs.ForGatherer(quiet: true, kept: said)) for (var i = 0; i < GathererLog.MostEntries + 5; i++) log.Information("line {Number}", i);
        var entries = said.Take([]);
        Assert.Equal(GathererLog.MostEntries + 1, entries.Count);
        Assert.Contains("5 more", entries[^1].Message);
    }

    [Fact]
    public void A_container_without_Seq_writes_its_log_to_a_file_and_goes_on_when_it_can_not()
    {
        using var dir = new TempDir();
        var file = dir.File("log.clef");
        using (var log = Logs.Create("rekey-aws", new KnownSecrets().Add("made-up-secret"), to => to.Sink(new Rekey.Store.LogFile(file)), part: Parts.Vaults))
        {
            log.Warning("looked up {Place} in {Seconds}", "x made-up-secret", 1.5);
            log.Information("two\nlines");
        }
        var lines = File.ReadAllLines(file);
        Assert.Equal(2, lines.Length);
        var first = System.Text.Json.Nodes.JsonNode.Parse(lines[0])!;
        Assert.Equal(("looked up {Place} in {Seconds}", "Warning", "x ***", 1.5), ((string?)first["@mt"], (string?)first["@l"], (string?)first["Place"], (double)first["Seconds"]!));

        // A step of a trace, in the form that Seq knows.
        File.Delete(file);
        var (trace, span) = (System.Diagnostics.ActivityTraceId.CreateRandom(), System.Diagnostics.ActivitySpanId.CreateRandom());
        new Rekey.Store.LogFile(file).Emit(new(DateTimeOffset.UtcNow, Serilog.Events.LogEventLevel.Information, null, new Serilog.Parsing.MessageTemplateParser().Parse("step"),
            [new("SpanStartTimestamp", new Serilog.Events.ScalarValue(new DateTime(2026, 12, 31, 1, 2, 3, DateTimeKind.Utc))), new("ParentSpanId", new Serilog.Events.ScalarValue(span))], trace, span));
        var step = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(file))!;
        Assert.Equal((trace.ToHexString(), span.ToHexString(), span.ToHexString(), "2026-12-31T01:02:03.0000000Z"), ((string?)step["@tr"], (string?)step["@sp"], (string?)step["@ps"], (string?)step["@st"]));
        Assert.Null(step["SpanStartTimestamp"]);

        File.WriteAllText(file, new string('x', 2 << 20));
        using (var log = Logs.Create("t", new KnownSecrets(), to => to.Sink(new Rekey.Store.LogFile(file)))) log.Information("after");
        Assert.Contains("after", Assert.Single(File.ReadAllLines(file)));
        using (var log = Logs.Create("t", new KnownSecrets(), to => to.Sink(new Rekey.Store.LogFile(dir.File("no/such/folder"))))) log.Information("lost");
    }
}
