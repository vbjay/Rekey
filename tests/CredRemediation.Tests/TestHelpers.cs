using System.Net;
using System.Net.Sockets;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

internal static class TestHelpers
{
    /// <summary>A bundle with something else in its first line.</summary>
    public static byte[] Header(byte[] bundle, string field, string? value)
    {
        var end = Array.IndexOf(bundle, (byte)'\n');
        return [.. Changed(bundle[..end], field, value), .. bundle[end..]];
    }

    /// <summary>A bundle with something else in the line after its contents: the signature or timestamp.</summary>
    public static byte[] Seal(byte[] bundle, string field, string? value)
    {
        var start = (int)CredRemediation.Core.Bundles.BundleSerializer.ReadEnvelope(bundle).ContentLength;
        return [.. bundle[..start], .. Changed(bundle[start..], field, value)];
    }

    private static byte[] Changed(byte[] json, string field, string? value)
    {
        var j = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
        j[field] = value;
        return System.Text.Encoding.UTF8.GetBytes(j.ToJsonString());
    }

    public static string SamplesDir => TestFiles.Folder;

    public static string Sample(params string[] parts) => Path.Combine([SamplesDir, .. parts]);

    /// <summary>The gatherer in its own build folder: the copy beside the tests misses libraries that ASP.NET Core brings for them.</summary>
    public static string GathererDll
    {
        get
        {
            var net = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(System.IO.Path.DirectorySeparatorChar)); // tests/<project>/bin/<configuration>/<framework>
            return System.IO.Path.Combine(net.Parent!.Parent!.Parent!.Parent!.Parent!.FullName, "src", "CredRemediation.Gatherer", "bin", net.Parent.Name, net.Name, "credgather.dll");
        }
    }

    /// <summary>The analyzers credgather comes with, found the way it finds them.</summary>
    public static AnalyzerRegistry Analyzers() => AnalyzerRegistry.BuiltInto(System.Reflection.Assembly.Load("credgather"));

    public static List<Finding> Analyze(IFileAnalyzer analyzer, string path, string machine = "WEB01", bool followLinks = true) =>
        analyzer.Analyze(new FileAnalysisContext
        {
            FilePath = path,
            Content = File.ReadAllText(path),
            MachineName = machine,
            ReadLinkedFile = followLinks ? p => File.Exists(p) ? File.ReadAllText(p) : null : null,
        }).ToList();

    public static Finding Single(this IEnumerable<Finding> findings, string name, CredentialKind kind) =>
        findings.Single(f => f.Name == name && f.Kind == kind);
}

/// <summary>A temp folder deleted at the end of a test.</summary>
internal sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "credrem-tests-" + Guid.NewGuid().ToString("N"));
    public TempDir() => Directory.CreateDirectory(Path);
    public string File(string name) => System.IO.Path.Combine(Path, name);
    public void Dispose()
    {
        try { Directory.Delete(Path, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

/// <summary>What 'credrem setup' makes: SQLite, for this computer only.</summary>
internal static class TestSetup
{
    public static void Run(string dir, int port = 9000, string mode = "local", bool force = false, params string[] suffixes) =>
        Setup.Run(new Setup.Options(dir, StoreProvider.Sqlite, null, ["localhost"], port, mode, suffixes, force));

    public static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }
}
