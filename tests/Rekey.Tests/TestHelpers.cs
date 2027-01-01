using System.Net;
using System.Net.Sockets;
using Rekey.Core.Analyzers;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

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
        var start = (int)Rekey.Core.Bundles.BundleSerializer.ReadEnvelope(bundle).ContentLength;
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
            return System.IO.Path.Combine(net.Parent!.Parent!.Parent!.Parent!.Parent!.FullName, "src", "Rekey.Gatherer", "bin", net.Parent.Name, net.Name, "rekey-scan.dll");
        }
    }

    /// <summary>The analyzers rekey-scan comes with, found the way it finds them.</summary>
    public static AnalyzerRegistry Analyzers() => AnalyzerRegistry.BuiltInto(System.Reflection.Assembly.Load("rekey-scan"));

    public static List<Finding> Analyze(IFileAnalyzer analyzer, string path, string machine = "WEB01") =>
        analyzer.Analyze(new FileAnalysisContext
        {
            FilePath = path,
            Content = File.ReadAllText(path),
            MachineName = machine,
        }).ToList();

    /// <summary>What the gatherer finds with only this analyzer, also in the files that this one names.</summary>
    public static async Task<List<Finding>> ScanAsync(IFileAnalyzer analyzer, string path, bool followLinks = true) =>
        (await new ConfigScanner(new AnalyzerRegistry().Register(analyzer)).ScanAsync(new ScanOptions { Roots = [path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, FollowLinkedFiles = followLinks })).Findings.ToList();

    public static Finding Single(this IEnumerable<Finding> findings, string name, CredentialKind kind) =>
        findings.Single(f => f.Name == name && f.Kind == kind);
}

/// <summary>A temp folder deleted at the end of a test.</summary>
internal sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "rekey-tests-" + Guid.NewGuid().ToString("N"));
    public TempDir() => Directory.CreateDirectory(Path);
    public string File(string name) => System.IO.Path.Combine(Path, name);
    public void Dispose()
    {
        try { Directory.Delete(Path, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

/// <summary>One key pair for all tests that only use it: making an RSA key of 4096 bits takes seconds. Tests about keys, and those that need two, make their own.</summary>
internal static class TestKeys
{
    private const string Password = "test-key-password-not-real";
    private static readonly Lazy<BundleKeys.KeyPairPem> One = new(() => BundleKeys.Generate(null));
    private static readonly Lazy<BundleKeys.KeyPairPem> Locked = new(() => BundleKeys.Generate(Password));

    public static BundleKeys.KeyPairPem Pair => One.Value;

    /// <summary>Before the first setup in a folder. Setup keeps keys that are there.</summary>
    public static void PutIn(string dir)
    {
        var d = new Deployment(dir);
        if (Directory.Exists(d.Keys) || Directory.Exists(d.Secrets)) return;
        Directory.CreateDirectory(d.Keys);
        Directory.CreateDirectory(d.Secrets);
        File.WriteAllText(d.PublicKey, Locked.Value.PublicKeyPem);
        File.WriteAllText(d.PrivateKey, Locked.Value.PrivateKeyPem);
        File.WriteAllText(d.Secret("key_password"), Password);
    }
}

/// <summary>What 'rekey setup' makes: SQLite, for this computer only.</summary>
internal static class TestSetup
{
    /// <summary>Setup with the key pair of <see cref="TestKeys"/>.</summary>
    public static int Make(Setup.Options options)
    {
        TestKeys.PutIn(options.Dir);
        return Setup.Run(options);
    }

    public static void Run(string dir, int port = 9000, string mode = "local", bool force = false, params string[] suffixes) =>
        Make(new Setup.Options(dir, StoreProvider.Sqlite, null, ["localhost"], port, mode, suffixes, force));

    public static int FreePort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        return ((IPEndPoint)l.LocalEndpoint).Port;
    }
}
