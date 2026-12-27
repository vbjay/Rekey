using System.Reflection;
using System.Security.Cryptography;
using System.Xml.Linq;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class AnalyzerPackTests
{
    private static string DllOf(Type t) => t.Assembly.Location;

    [Fact]
    public void Credgather_composes_exactly_the_packs_built_into_it()
    {
        var gatherer = Assembly.Load("credgather");
        var named = gatherer.GetCustomAttributes<AssemblyMetadataAttribute>().Where(m => m.Key == AnalyzerRegistry.PackAttribute).Select(m => m.Value!).Order(StringComparer.Ordinal);
        Assert.Equal(AnalyzerPacks.Own, named);
        Assert.Equal(["appsettings.json", "key-value", "login-file", "script", "sql", "text", "user-secrets", "web-code", "web.config", "xml", "yaml"], TestHelpers.Analyzers().Analyzers.Select(a => a.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(typeof(IFileAnalyzer).Assembly.GetTypes(), t => t.IsClass && typeof(IFileAnalyzer).IsAssignableFrom(t));
    }

    [Fact]
    public void Each_of_them_works_without_the_others()
    {
        foreach (var t in new[] { typeof(XmlConfigAnalyzer), typeof(AppSettingsJsonAnalyzer), typeof(ProjectUserSecretsAnalyzer), typeof(SqlScriptAnalyzer), typeof(KeyValueAnalyzer),
                     typeof(YamlAnalyzer), typeof(ScriptAnalyzer), typeof(XmlFileAnalyzer), typeof(LoginFileAnalyzer), typeof(PlainTextAnalyzer) })
            Assert.IsType(t, Assert.Single(AnalyzerRegistry.Compose(t.Assembly).Analyzers));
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
        Assert.Throws<ArgumentException>(() => packs.AddDlls([DllOf(typeof(XmlConfigAnalyzer))])); // already part of credgather
        Assert.Contains("no analyzers", Assert.Throws<InvalidDataException>(() => packs.AddDlls([DllOf(typeof(FactAttribute))])).Message);
        File.WriteAllText(dir.File("x.dll"), "not a dll");
        Assert.Contains("isn't a .NET assembly", Assert.Throws<InvalidDataException>(() => packs.AddDlls([dir.File("x.dll")])).Message);
        Assert.Empty(packs.List());

        Assert.Throws<ArgumentException>(() => packs.AddPackage("Acme.Packs", "1.*"));
        Assert.Throws<ArgumentException>(() => packs.AddPackage("a\"/>", "1.0.0"));
        packs.AddPackage("Acme.Packs", "1.2.0");
        packs.Remove(AnalyzerPacks.Own[1].ToLowerInvariant());
        var written = XDocument.Load(packs.WriteBuildFile(props)!).Descendants().Where(e => e.HasAttributes).Select(e => $"{e.Name} {string.Join(" ", e.Attributes())}").ToList();
        Assert.Contains("PackageReference Include=\"Acme.Packs\" Version=\"[1.2.0]\"", written);
        Assert.Contains("AnalyzerPackage Include=\"Acme.Packs\"", written);
        Assert.Contains($"AnalyzerPack Remove=\"{AnalyzerPacks.Own[1]}\"", written);
        packs.Remove("acme.packs");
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
        using var readme = new StreamReader(Assembly.Load("credgather").GetManifestResourceStream("README.md")!);
        var text = readme.ReadToEnd();
        Assert.Contains("## The goal", text);
        Assert.All(text, c => Assert.True(c < 128)); // any console can show it
    }

    /// <summary>The whole way with a real build: an analyzer in its own class library, added to a deployment, built into credgather and used by it.</summary>
    [Fact, Trait("Category", "Integration")]
    public void An_added_analyzer_is_built_into_the_gatherer()
    {
        using var dir = new TempDir();
        Directory.CreateDirectory(dir.File("lib"));
        File.WriteAllText(dir.File("lib/Acme.DotEnv.csproj"), $"""
            <Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net10.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>
            <ItemGroup><Reference Include="CredRemediation.Core"><HintPath>{DllOf(typeof(IFileAnalyzer))}</HintPath><Private>false</Private></Reference></ItemGroup></Project>
            """);
        File.WriteAllText(dir.File("lib/DotEnv.cs"), """
            using CredRemediation.Core.Analyzers;
            using CredRemediation.Core.Models;
            public sealed class DotEnvAnalyzer : IFileAnalyzer
            {
                public string Name => ".env";
                public bool CanAnalyze(string filePath) => Path.GetFileName(filePath).Equals(".env", StringComparison.OrdinalIgnoreCase);
                public IEnumerable<Finding> Analyze(FileAnalysisContext ctx) => ctx.Content.Split('\n').Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
                    .SelectMany(p => FindingFactory.FromSetting(Name, ctx, p[0].Trim(), p[0].Trim(), p[1].Trim()));
            }
            """);
        string Run(params string[] args)
        {
            var psi = ToolFinder.Dotnet(args)!;
            using var p = System.Diagnostics.Process.Start(psi)!;
            var (o, e) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
            p.WaitForExit();
            Assert.True(p.ExitCode == 0, o.Result + e.Result);
            return o.Result;
        }
        Run("build", dir.File("lib/Acme.DotEnv.csproj"), "-o", dir.File("lib/out"), "-nodeReuse:false");
        var packs = new AnalyzerPacks(new Deployment(dir.Path));
        var added = Assert.Single(packs.AddDlls([dir.File("lib/out/Acme.DotEnv.dll")]));
        Assert.Equal([".env"], added.Analyzers);
        packs.Remove("CredRemediation.Analyzers.UserSecrets");
        var props = packs.WriteBuildFile(dir.File("packs.props"))!;

        // In a copy of the source, so no other build is in the way.
        var source = GathererBuilder.FindSource(AppContext.BaseDirectory)!;
        GathererBuilder.CopySource(Path.Combine(source, "src"), dir.File("copy/src"));
        File.Copy(Path.Combine(source, "Directory.Build.props"), dir.File("copy/Directory.Build.props"));
        Run("build", dir.File("copy/src/CredRemediation.Gatherer/CredRemediation.Gatherer.csproj"), $"-p:AnalyzerPacks={props}", "-o", dir.File("made"), "-nodeReuse:false");
        var listed = Run(dir.File("made/credgather.dll"), "--list-analyzers");
        Assert.Contains("(Acme.DotEnv 1.0.0)", listed);
        Assert.Contains("web.config", listed);
        Assert.DoesNotContain("user-secrets", listed);
        Assert.False(File.Exists(dir.File("made/CredRemediation.Analyzers.UserSecrets.dll")));

        // The DLL in the deployment was swapped after it was added.
        File.WriteAllBytes(dir.File("config/analyzers/Acme.DotEnv.dll"), RandomNumberGenerator.GetBytes(64));
        Assert.Contains("not the file that was added", Assert.Throws<InvalidDataException>(() => packs.WriteBuildFile(props)).Message);
    }
}
