using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Rekey.Tool;
using Serilog.Events;

namespace Rekey.Tests;

/// <summary>The builder container: what goes to it, what comes back, and what it logs. The compiler itself is replaced here.</summary>
public class BuilderTests
{
    private const string Token = "crt_made_up_upload_token";

    private static BuildRequest Request(string name = "site-a", string runtime = "linux-x64", string? pack = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var bundles = RSA.Create(3072);
        var config = System.Text.Json.JsonSerializer.Serialize(new GathererConfig { KeyId = Rekey.Core.Bundles.BundleKeys.KeyId(bundles), PublicKeyPem = bundles.ExportSubjectPublicKeyInfoPem(), IntakeUrl = "https://localhost:8443", UploadToken = Token, ServerCertificateSha256 = new string('a', 64) },
            new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web));
        return new(name, "viewer web", runtime, SignedConfig.Sign(config, key), key.ExportSubjectPublicKeyInfoPem(), pack is null ? null : AnalyzerPacks.Sign([new() { Name = pack }], key), new Dictionary<string, byte[]>());
    }

    private const string ServiceKey = "made-up-key-of-the-builder-container-1";

    private static async Task<(WebApplication App, string Address)> StartAsync(Func<BuildRequest, (string?, string, string?)> compile, TestLog log, KnownSecrets? secrets = null)
    {
        int port;
        using (var free = new TcpListener(IPAddress.Loopback, 0)) { free.Start(); port = ((IPEndPoint)free.LocalEndpoint).Port; }
        var app = BuilderService.Create(compile, ServiceKey, log.Logger, secrets ?? new(), k => k.Listen(IPAddress.Loopback, port));
        await app.StartAsync();
        return (app, $"http://127.0.0.1:{port}");
    }

    [Fact]
    public async Task The_program_comes_back_and_nothing_stays_at_the_builder()
    {
        using var dir = new TempDir();
        var (log, work, got) = (new TestLog(), dir.File("work"), (BuildRequest?)null);
        var (app, address) = await StartAsync(r =>
        {
            got = r;
            Directory.CreateDirectory(work);
            File.WriteAllText(Path.Combine(work, "rekey-scan"), "program");
            return (Path.Combine(work, "rekey-scan"), work, null);
        }, log);
        await using var _ = app;

        var request = Request(pack: "Acme.dll") with { Dlls = new Dictionary<string, byte[]> { ["Acme.dll"] = [1, 2, 3] } };
        var file = dir.File("gatherers/site-a/rekey-scan");
        Assert.Null(await BuilderService.BuildAsync(address, ServiceKey, request, file));

        Assert.Equal("program", File.ReadAllText(file));
        Assert.Equal([file], Directory.GetFiles(Path.GetDirectoryName(file)!));
        if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(file));
        Assert.Equal(request.SignedConfig, got!.SignedConfig);
        Assert.Equal([1, 2, 3], got.Dlls["Acme.dll"]);
        await app.StopAsync(); // the answer arrives before the clean-up is done
        Assert.False(Directory.Exists(work));

        var built = Assert.Single(log.Events, e => e.Properties.TryGetValue("Outcome", out var o) && o is ScalarValue { Value: "Built" });
        foreach (var (name, value) in new[] { ("Action", "Build"), ("Gatherer", "site-a"), ("Runtime", "linux-x64"), ("AskedBy", "viewer web") })
            Assert.Equal(value, Assert.IsType<ScalarValue>(built.Properties[name]).Value);
        Assert.Contains(log.Lines, l => l.EndsWith("extra analyzers: with Acme.dll", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_failed_build_says_why_and_the_log_never_has_the_token()
    {
        using var dir = new TempDir();
        var secrets = new KnownSecrets();
        var log = new TestLog(secrets: secrets);
        var (app, address) = await StartAsync(r => (null, "", $"error CS1: {Token}"), log, secrets);
        await using var _ = app;

        var problem = await BuilderService.BuildAsync(address, ServiceKey, Request(), dir.File("out/rekey-scan"));
        Assert.StartsWith("error CS1", problem);
        Assert.False(File.Exists(dir.File("out/rekey-scan")));
        Assert.Contains(log.Lines, l => l.EndsWith("extra analyzers: none", StringComparison.Ordinal));
        Assert.Contains(log.Lines, l => l.Contains("was not built") && l.Contains("error CS1"));
        Assert.DoesNotContain(log.Lines, l => l.Contains(Token));
    }

    [Fact]
    public async Task Builds_run_one_after_the_other()
    {
        using var dir = new TempDir();
        var (now, most, lines) = (0, 0, new TestLog());
        var (app, address) = await StartAsync(r =>
        {
            most = Math.Max(most, Interlocked.Increment(ref now));
            Thread.Sleep(200);
            var work = Directory.CreateDirectory(dir.File("work-" + r.Name)).FullName;
            File.WriteAllText(Path.Combine(work, "p"), r.Name);
            Interlocked.Decrement(ref now);
            return (Path.Combine(work, "p"), work, null);
        }, lines);
        await using var _ = app;

        var names = new[] { "a", "b", "c" };
        Assert.All(await Task.WhenAll(names.Select(n => BuilderService.BuildAsync(address, ServiceKey, Request(n), dir.File("out/" + n)))), Assert.Null);
        Assert.Equal(1, most);
        Assert.All(names, n => Assert.Equal(n, File.ReadAllText(dir.File("out/" + n))));
    }

    [Fact]
    public async Task Without_a_builder_the_reason_is_given()
    {
        using var dir = new TempDir();
        var problem = await BuilderService.BuildAsync("http://127.0.0.1:1", ServiceKey, Request(), dir.File("x/rekey-scan"));
        Assert.Contains("docker compose logs builder", problem);
    }

    [Fact]
    public void The_builder_refuses_a_changed_config_and_names_that_are_paths()
    {
        var r = Request();
        Assert.ThrowsAny<CryptographicException>(() => GathererBuilder.CompileFor(r with { SignedConfig = r.SignedConfig.Replace("localhost", "elsewhere") }, "none"));
        Assert.Throws<ArgumentException>(() => GathererBuilder.CompileFor(Request(pack: "../x.dll"), "none"));
        Assert.Contains("signature", Assert.Throws<InvalidDataException>(() => GathererBuilder.CompileFor(r with { Packs = Request(pack: "Acme").Packs }, "none")).Message); // signed by someone else
        Assert.NotNull(GathererBuilder.CompileFor(r with { Runtime = "linux-x64 -p:x=y" }, "none").Problem);
    }
}
