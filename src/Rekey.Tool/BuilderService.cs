using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>What a gatherer is compiled from. The config is already signed, so the builder needs no key of the deployment.</summary>
/// <param name="AskedBy">For the log.</param>
/// <param name="Dlls">The added analyzer packs that are files, by name.</param>
internal sealed record BuildRequest(string Name, string AskedBy, string Runtime, string SignedConfig, string PublicKey, string? Packs, IReadOnlyDictionary<string, byte[]> Dlls);

/// <summary>
/// Compiles gatherers for the API in Docker, in a container of its own ('rekey builder'): the only one with the .NET SDK. It gets the signed config and sends
/// the finished program back, over a Docker network that has no way out. Of the deployment it has only what it needs to log to Seq.
/// Without Docker nothing uses this: there rekey compiles by itself.
/// </summary>
internal static class BuilderService
{
    public const int Port = 8447;

    /// <summary>The builder's address, in the containers that use it.</summary>
    public static string? Address => Environment.GetEnvironmentVariable("REKEY_BUILDER") is { Length: > 0 } a ? a : null;

    public static async Task<int> RunAsync(IntakeConfig cfg, string source, Func<string, string> readSecretFile, CancellationToken ct)
    {
        if (!GathererBuilder.InContainer) throw new InvalidOperationException("The builder is a Docker container. Without Docker, 'rekey build-gatherer' compiles by itself.");
        if (!GathererBuilder.IsSource(source)) throw new ArgumentException("REKEY_SOURCE must be the rekey source folder.");
        var secrets = new KnownSecrets();
        await using var log = SeqLogs.Create("rekey-builder", secrets, cfg.SeqUrl, () => cfg.SeqApiKeyFile is { } f ? readSecretFile(f) : null, level: cfg.LogLevel, consoleLevel: cfg.ConsoleLogLevel, part: Parts.Builder);
        var key = ServiceKeys.Read(ServiceKeys.Builder);
        secrets.Add(key);
        using var spans = Spans.Listen(log); // not every web request: Docker asks each minute whether it still runs
        await using var app = Create(r => GathererBuilder.CompileFor(r, source), key, log, secrets, k => k.Listen(IPAddress.Any, Port, l => l.OnlyPrivateNetworks(log)));
        await app.StartAsync(ct);
        log.Information("ready to build gatherers");
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    /// <param name="compile">Gives the finished program and the folder to delete after it was sent, or what went wrong.</param>
    internal static WebApplication Create(Func<BuildRequest, (string? File, string Folder, string? Problem)> compile, string key, Serilog.ILogger log, KnownSecrets secrets,
        Action<Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions> listen)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = 256 * 1024 * 1024; // analyzer packs can be large
            listen(k);
        });
        var app = builder.Build();
        var one = new SemaphoreSlim(1); // builds share folders; the next one waits
        app.RequireKey(key, log);
        app.MapPost("/", async ctx =>
        {
            BuildRequest? request = null;
            try { request = await JsonSerializer.DeserializeAsync<BuildRequest>(ctx.Request.Body, IntakeConfig.Json, ctx.RequestAborted); }
            catch (JsonException) { }
            if (request is not { Name: not null, AskedBy: not null, Runtime: not null, SignedConfig: not null, PublicKey: not null, Dlls: not null })
            {
                log.Warning("a request that can't be read was refused");
                await Refuse("the request can't be read");
                return;
            }
            // In Seq the build is part of what the viewer asked the API for.
            ActivityContext.TryParse(ctx.Request.Headers.TraceParent, null, out var caller);
            using var span = Spans.Start("compile gatherer", parent: caller).With("Gatherer", request.Name).With("Runtime", request.Runtime);
            var about = log.Audit("Build").ForContext("Gatherer", request.Name).ForContext("Runtime", request.Runtime).ForContext("AskedBy", request.AskedBy);
            var (folder, clock) = ("", Stopwatch.StartNew());
            if (one.CurrentCount == 0) about.Information("gatherer {Gatherer} for {Runtime} waits for the build before it", request.Name, request.Runtime);
            await one.WaitAsync(ctx.RequestAborted);
            try
            {
                about.Information("building gatherer {Gatherer} for {Runtime}, asked for by {AskedBy}; extra analyzers: {ExtraAnalyzers}", request.Name, request.Runtime, request.AskedBy, AnalyzerPacks.Read(request.Packs, request.PublicKey) switch { null => "a list with a wrong signature", { Count: 0 } => "none", var packs => AnalyzerPacks.Describe(packs) });
                clock.Restart();
                string? file, problem;
                try
                {
                    secrets.Add(GathererBuilder.TokenIn(request)); // in case a compiler message quotes it
                    (file, folder, problem) = await Task.Run(() => compile(request));
                }
                catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
                {
                    (file, problem) = (null, ex.Message);
                }
                if (problem is not null || file is null)
                {
                    problem ??= "the build left no program";
                    span.Fail("not built");
                    about.ForContext("Outcome", "Failed").Warning("gatherer {Gatherer} for {Runtime} was not built, after {Seconds:0.0} s: {Problem}", request.Name, request.Runtime, clock.Elapsed.TotalSeconds, problem);
                    await Refuse(problem);
                    return;
                }
                var size = new FileInfo(file).Length;
                about.ForContext("Outcome", "Built").Information("gatherer {Gatherer} for {Runtime} built in {Seconds:0.0} s, {Bytes} bytes", request.Name, request.Runtime, clock.Elapsed.TotalSeconds, size);
                ctx.Response.ContentType = "application/octet-stream";
                ctx.Response.ContentLength = size;
                await ctx.Response.SendFileAsync(file, ctx.RequestAborted);
            }
            finally
            {
                if (folder.Length > 0) foreach (var left in GathererBuilder.Remove(folder)) log.Warning("could not delete {File}; it may hold an upload token", left);
                one.Release();
            }

            Task Refuse(string why) { ctx.Response.StatusCode = 422; return ctx.Response.WriteAsync(why); }
        });
        return app;
    }

    /// <summary>Has a gatherer compiled and saves it as the file. Returns what went wrong, or null.</summary>
    public static async Task<string?> BuildAsync(string address, string key, BuildRequest request, string file)
    {
        using var http = new HttpClient(PrivateNetwork.CreateHandler()) { Timeout = TimeSpan.FromMinutes(20) }.With(key); // another build can be ahead of this one
        var partial = $"{file}.{Guid.NewGuid():N}";
        try
        {
            using var message = new HttpRequestMessage(HttpMethod.Post, address) { Content = new ByteArrayContent(JsonSerializer.SerializeToUtf8Bytes(request, IntakeConfig.Json)) };
            using var answer = await http.SendAsync(message, HttpCompletionOption.ResponseHeadersRead);
            if (answer.StatusCode == HttpStatusCode.UnprocessableEntity) return await answer.Content.ReadAsStringAsync();
            if (!answer.IsSuccessStatusCode) return $"the builder container answered {(int)answer.StatusCode}";
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute; // it holds the upload token
            await using (var to = new FileStream(partial, options)) await answer.Content.CopyToAsync(to);
            File.Move(partial, file, overwrite: true);
            return null;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            if (File.Exists(partial)) File.Delete(partial);
            return ex is TaskCanceledException ? "the builder took longer than 20 minutes" : $"the builder container can't be reached or stopped ({ex.Message}). 'docker compose logs builder' says more";
        }
    }

    /// <summary>The last step of setup in Docker ('rekey setup-gatherer'), once the builder runs: the default gatherer, when there is none yet.</summary>
    public static int BuildFirst(Deployment d)
    {
        const string name = SetupDefaults.GathererName;
        if (!File.Exists(Path.Combine(d.Gatherers, name + ".json"))) { Console.WriteLine("Setup was told to make no gatherer."); return 0; }
        if (GathererBuilder.ProgramIn(Path.Combine(d.Gatherers, name), GathererBuilder.DefaultRuntime) is not null) { Console.WriteLine($"The gatherer '{name}' is there already."); return 0; }
        if (GathererBuilder.Build(d, name, null, null, null) is not { } problem) return 0;
        Console.Error.WriteLine($"The default gatherer was not built: {problem.TrimEnd('.')}. The next 'docker compose up -d' tries again, and so does 'Get gatherer' in the viewers.");
        return 1;
    }
}
