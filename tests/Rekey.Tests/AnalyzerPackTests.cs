using System.Reflection;
using System.Security.Cryptography;
using System.Xml.Linq;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class AnalyzerPackTests
{
    private static string DllOf(Type t) => t.Assembly.Location;

    [Fact]
    public void Rekey_scan_composes_exactly_the_packs_built_into_it()
    {
        var gatherer = Assembly.Load("rekey-scan");
        var named = gatherer.GetCustomAttributes<AssemblyMetadataAttribute>().Where(m => m.Key == AnalyzerRegistry.PackAttribute).Select(m => m.Value!).Order(StringComparer.Ordinal);
        Assert.Equal(AnalyzerPacks.Own, named);
        Assert.Equal(["appsettings.json", "ini", "key-value", "login-file", "script", "sql", "text", "user-secrets", "web-code", "web-server", "web.config", "xml", "yaml"], TestHelpers.Analyzers().Analyzers.Select(a => a.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(typeof(IFileAnalyzer).Assembly.GetTypes(), t => t.IsClass && typeof(IFileAnalyzer).IsAssignableFrom(t));
    }

    [Fact]
    public void Each_of_them_works_without_the_others()
    {
        foreach (var t in new[] { typeof(XmlConfigAnalyzer), typeof(WebServerAnalyzer), typeof(AppSettingsJsonAnalyzer), typeof(ProjectUserSecretsAnalyzer), typeof(SqlScriptAnalyzer), typeof(IniAnalyzer), typeof(KeyValueAnalyzer),
                     typeof(YamlAnalyzer), typeof(ScriptAnalyzer), typeof(XmlFileAnalyzer), typeof(LoginFileAnalyzer), typeof(PlainTextAnalyzer) })
            Assert.Single(AnalyzerRegistry.Compose(t.Assembly).Analyzers, a => a.GetType() == t);
        Assert.Contains("has no analyzers", Assert.Throws<InvalidOperationException>(() => AnalyzerRegistry.Compose(typeof(IFileAnalyzer).Assembly)).Message);
    }

    [Fact]
    public void Packs_are_added_left_out_and_written_for_the_build()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        var packs = new AnalyzerPacks(d);
        var props = dir.File("p.props");
        Assert.Null(packs.WriteBuildFile(props));

        // A DLL that isn't one of ours, made here: the smallest class library there is.
        Assert.Throws<ArgumentException>(() => packs.AddDlls([DllOf(typeof(XmlConfigAnalyzer))])); // already part of rekey-scan
        Assert.Contains("no analyzers", Assert.Throws<InvalidDataException>(() => packs.AddDlls([DllOf(typeof(FactAttribute))])).Message);
        File.WriteAllText(dir.File("x.dll"), "not a dll");
        Assert.Contains("isn't a .NET assembly", Assert.Throws<InvalidDataException>(() => packs.AddDlls([dir.File("x.dll")])).Message);
        Assert.Empty(packs.List());

        Assert.Throws<ArgumentException>(() => packs.AddPackage("Acme.Packs", "1.*"));
        Assert.Throws<ArgumentException>(() => packs.AddPackage("a\"/>", "1.0.0"));
        packs.Remove(AnalyzerPacks.Own[1].ToLowerInvariant());
        var written = XDocument.Load(packs.WriteBuildFile(props)!).Descendants().Where(e => e.HasAttributes).Select(e => $"{e.Name} {string.Join(" ", e.Attributes())}").ToList();
        Assert.Contains($"AnalyzerPack Remove=\"{AnalyzerPacks.Own[1]}\"", written);
        Assert.True(packs.PutBack(AnalyzerPacks.Own[1]));
        Assert.Null(packs.WriteBuildFile(props));

        foreach (var own in AnalyzerPacks.Own[..^1]) packs.Remove(own);
        Assert.Throws<ArgumentException>(() => packs.Remove(AnalyzerPacks.Own[^1])); // nothing would be left
    }

    public sealed class Broken : IFileAnalyzer
    {
        public string Name => "broken";
        public bool CanAnalyze(string filePath) => filePath.EndsWith("web.config", StringComparison.OrdinalIgnoreCase);
        public IEnumerable<Finding> Analyze(FileAnalysisContext context) => throw new NotSupportedException("quotes hunter2-secret");
    }

    [Fact]
    public async Task One_analyzer_that_fails_does_not_stop_the_others_or_leak_the_file()
    {
        var bundle = await new ConfigScanner(TestHelpers.Analyzers().Register(new Broken())).ScanAsync(new ScanOptions { Roots = [TestHelpers.Sample("site1")], ResolveDns = false });
        Assert.NotEmpty(bundle.Findings);
        Assert.Contains(bundle.Errors, e => e.ToString().Contains("broken: failed with NotSupportedException"));
        Assert.DoesNotContain(bundle.Errors, e => e.ToString().Contains("hunter2"));
    }

    [Fact]
    public void The_gatherer_carries_a_readme_that_explains_its_goal()
    {
        using var readme = new StreamReader(Assembly.Load("rekey-scan").GetManifestResourceStream("README.md")!);
        var text = readme.ReadToEnd();
        Assert.Contains("## The goal", text);
        Assert.All(text, c => Assert.True(c < 128)); // any console can show it
    }

    /// <summary>The whole way with a real build: an analyzer in its own class library, added to a deployment, built into rekey-scan and used by it.</summary>
    [Fact, Trait("Category", "Integration")]
    public void An_added_analyzer_is_built_into_the_gatherer()
    {
        using var dir = new TempDir();
        string Run(params string[] args)
        {
            var psi = ToolFinder.Dotnet(args)!;
            using var p = System.Diagnostics.Process.Start(psi)!;
            var (o, e) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, o.Result + e.Result);
            return o.Result;
        }
        // The example that comes with Rekey, tested and built from src/Analyzers/3rdParty.
        var source = GathererBuilder.FindSource(AppContext.BaseDirectory)!;
        var packs = new AnalyzerPacks(new Deployment(dir.Path));
        var added = Assert.Single(packs.AddProject("acme.analyzers")); // and nothing that a gatherer has already
        Assert.Equal(["Acme.Analyzers.AcmeLoginAnalyzer"], added.Analyzers);
        Assert.Empty(added.Needs);
        Assert.Equal(ExtraAnalyzersState.Added, packs.Overview().Single(a => a.Project == "Acme.Analyzers").State);

        // One whose tests fail isn't added.
        GathererBuilder.CopySource(Path.Combine(source, "src/Analyzers/3rdParty"), dir.File("mine/src/Analyzers/3rdParty"));
        GathererBuilder.CopySource(Path.Combine(source, "src/Rekey.Core"), dir.File("mine/src/Rekey.Core"));
        File.Copy(Path.Combine(source, "Directory.Build.props"), dir.File("mine/Directory.Build.props"));
        File.WriteAllText(dir.File("mine/src/Analyzers/3rdParty/Acme.Analyzers.Tests/Bad.cs"), "public class Bad { [Fact] public void Fails() => Assert.True(false); }");
        Assert.Contains("The tests of Acme.Analyzers failed", Assert.Throws<InvalidDataException>(() => packs.AddProjectIn(dir.File("mine/src/Analyzers/3rdParty/Acme.Analyzers"))).Message);
        Assert.Single(packs.List());
        packs.Remove("Rekey.Analyzers.UserSecrets");
        var props = packs.WriteBuildFile(dir.File("packs.props"))!;

        // In a copy of the source, so no other build is in the way.
        GathererBuilder.CopySource(Path.Combine(source, "src"), dir.File("copy/src"));
        File.Copy(Path.Combine(source, "Directory.Build.props"), dir.File("copy/Directory.Build.props"));
        Run("build", dir.File("copy/src/Rekey.Gatherer/Rekey.Gatherer.csproj"), $"-p:AnalyzerPacks={props}", "-o", dir.File("made"), "-nodeReuse:false");
        var listed = Run(dir.File("made/rekey-scan.dll"), "--list-analyzers");
        Assert.Contains("acme-login", listed);
        Assert.Contains("(Acme.Analyzers 1.0.0)", listed);
        Assert.Contains("web.config", listed);
        Assert.DoesNotContain("user-secrets", listed);
        Assert.False(File.Exists(dir.File("made/Rekey.Analyzers.UserSecrets.dll")));

        // The DLL in the deployment was swapped after it was added.
        File.WriteAllBytes(dir.File("config/analyzers/Acme.Analyzers.dll"), RandomNumberGenerator.GetBytes(64));
        Assert.Contains("not the file that was added", Assert.Throws<InvalidDataException>(() => packs.WriteBuildFile(props)).Message);
    }
}
