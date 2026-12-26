using System.Net;
using System.Net.Sockets;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

internal static class TestHelpers
{
    public static string SamplesDir => Path.Combine(AppContext.BaseDirectory, "Samples");

    public static string Sample(params string[] parts) => Path.Combine([SamplesDir, .. parts]);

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
