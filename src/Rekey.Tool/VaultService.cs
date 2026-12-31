using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Rekey.Core.Vaults;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// Vaults are looked into by two containers only: 'azure' and 'aws' ('rekey vault-lookup'). Each has its cloud's own command line tool and sign-in, a list of its own in the firewall (docker/firewall), so it reaches
/// that cloud and nothing else, and nothing of the deployment but the key that the API must send (<see cref="ServiceKeys"/>). The API asks them over a Docker network without a way out, and never contacts a cloud itself.
/// </summary>
internal static class VaultService
{
    public const int Port = 8450;

    public static async Task<int> RunAsync(string cloud, CancellationToken ct)
    {
        if (!GathererBuilder.InContainer || cloud is not (VaultLookup.Azure or VaultLookup.Aws)) throw new InvalidOperationException("This is for the 'azure' and 'aws' containers.");
        var key = ServiceKeys.Read(cloud);
        await using var log = SeqLogs.Create("rekey-" + cloud, new KnownSecrets().Add(key), null, () => null, part: Parts.Vaults); // it gets no key for Seq; the container 'log-sender' passes on what it logs, and the API logs who asked for what
        await using var app = Create(new VaultLookup(cloud, VaultLookup.Runner(cloud), VaultLookup.SignInRegion), key, log, k => k.Listen(IPAddress.Any, Port, l => l.OnlyPrivateNetworks(log)));
        await app.StartAsync(ct);
        log.Information("ready to look up names, versions and dates; sign in with: {Command}", VaultLookup.SignIn(cloud));
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    /// <summary>For a person at the terminal of that container, who signed in there: the names, one on each line, with the day of the last change. The newest first.</summary>
    public static async Task<int> ListAsync(string cloud, string where, CancellationToken ct)
    {
        if (!GathererBuilder.InContainer || !VaultServices.Clouds.Contains(cloud)) throw new InvalidOperationException("This is for the 'azure' and 'aws' containers.");
        foreach (var line in await NamesAsync(new VaultLookup(cloud, VaultLookup.Runner(cloud)), cloud, where, ct)) Console.WriteLine(line);
        return 0;
    }

    /// <summary>With a tab before the day. A name that couldn't be told apart in a setting is left out: with a slash in front it means Parameter Store there, and without it Secrets Manager.</summary>
    internal static async Task<IReadOnlyList<string>> NamesAsync(IVaults vaults, string cloud, string where, CancellationToken ct = default)
    {
        List<VaultItem> all = [];
        foreach (var service in VaultServices.All.Where(s => VaultServices.CloudOf(s) == cloud))
            all.AddRange((await vaults.LookUpAsync(new(service, where), ct)).Where(i => new VaultPlace(service, where, i.Name).Problem() is null && (cloud == VaultLookup.Azure || i.Name.StartsWith('/') == (service == VaultServices.ParameterStore))));
        return [.. all.OrderByDescending(i => i.Changed).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase).Select(i => $"{i.Name}\t{i.Changed:yyyy-MM-dd}")];
    }

    internal static WebApplication Create(IVaults vaults, string key, Serilog.ILogger log, Action<Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions> listen)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => { k.AddServerHeader = false; k.Limits.MaxRequestBodySize = 16 * 1024; listen(k); });
        var app = builder.Build();
        var few = new SemaphoreSlim(2); // the tools take a lot of memory
        app.RequireKey(key, log);
        app.MapGet("/sign-in/{cloud}", async (string cloud, HttpContext ctx) =>
        {
            await few.WaitAsync(ctx.RequestAborted);
            try { return Results.Json(await vaults.SignInAsync(cloud, ct: ctx.RequestAborted), IntakeConfig.Json); }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { return Results.Json(new VaultSignIn(VaultSignIn.Unknown, null, ex.Message), IntakeConfig.Json); }
            finally { few.Release(); }
        });
        app.MapPost("/", async ctx =>
        {
            VaultPlace? place = null;
            try { place = await JsonSerializer.DeserializeAsync<VaultPlace>(ctx.Request.Body, IntakeConfig.Json, ctx.RequestAborted); }
            catch (JsonException) { }
            if (place is not { Service: not null, Where: not null }) { await Refuse("the request can't be read"); return; }
            await few.WaitAsync(ctx.RequestAborted);
            try
            {
                var clock = Stopwatch.StartNew();
                var items = await vaults.LookUpAsync(place, ctx.RequestAborted);
                log.Information("looked up {Place}: {Count} item(s) in {Seconds:0.0} s", Core.PlainText.OneLine(place.ToString()), items.Count, clock.Elapsed.TotalSeconds);
                await ctx.Response.WriteAsJsonAsync(items, IntakeConfig.Json, ctx.RequestAborted);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                log.Warning("could not look up {Place}: {Problem}", Core.PlainText.OneLine(place.ToString()), ex.Message);
                await Refuse(ex.Message);
            }
            finally { few.Release(); }

            Task Refuse(string why) { ctx.Response.StatusCode = 422; return ctx.Response.WriteAsync(why); }
        });
        return app;
    }
}

/// <summary>Asks the containers. This has only their two addresses on the Docker network, and their keys.</summary>
/// <param name="address">By cloud. Null without Docker.</param>
/// <param name="key">By cloud: what the container asks for.</param>
internal sealed class VaultClient(Func<string, string?> address, Func<string, string> key, Func<HttpMessageHandler>? handler = null) : IVaults
{
    public static VaultClient FromEnvironment() => new(cloud => Environment.GetEnvironmentVariable("REKEY_VAULTS_" + cloud.ToUpperInvariant()), cloud => ServiceKeys.Read(cloud));

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (VaultSignIn Said, DateTime Until)> _signIns = new();
    private readonly SemaphoreSlim _one = new(1, 1);

    /// <summary>Several viewers ask this again and again, and the tools are slow. So an answer counts for a while: a short one if nobody is signed in, because that is about to change.</summary>
    public async Task<VaultSignIn> SignInAsync(string cloud, bool again = false, CancellationToken ct = default)
    {
        if (!VaultServices.Clouds.Contains(cloud)) throw new ArgumentException("Unknown cloud.");
        await _one.WaitAsync(ct);
        try
        {
            if (!again && _signIns.TryGetValue(cloud, out var known) && known.Until > DateTime.UtcNow) return known.Said;
            var said = (await AskAsync()) with { Places = Environment.GetEnvironmentVariable(cloud == VaultLookup.Azure ? "REKEY_AZURE_VAULTS" : "REKEY_AWS_REGIONS")?.Trim() ?? "" };
            _signIns[cloud] = (said, DateTime.UtcNow.AddSeconds(said.State == VaultSignIn.SignedIn ? 300 : 10));
            return said;
        }
        finally { _one.Release(); }

        async Task<VaultSignIn> AskAsync()
        {
            if (address(cloud) is not { Length: > 0 } url) return new(VaultSignIn.NotRunning);
            using var http = new HttpClient(handler?.Invoke() ?? PrivateNetwork.CreateHandler()) { Timeout = TimeSpan.FromMinutes(3), MaxResponseContentBufferSize = 64 * 1024 }.With(key(cloud));
            try { return await http.GetFromJsonAsync<VaultSignIn>($"{url.TrimEnd('/')}/sign-in/{cloud}", IntakeConfig.Json, ct) ?? new(VaultSignIn.Unknown); }
            catch (HttpRequestException ex) when (ex.StatusCode is null) { return new(VaultSignIn.NotRunning); }
            catch (HttpRequestException ex) { return new(VaultSignIn.Unknown, null, $"The {cloud} container answered {(int)ex.StatusCode!}."); }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return new(VaultSignIn.Unknown, null, $"The {cloud} container didn't answer."); }
            catch (JsonException) { return new(VaultSignIn.Unknown, null, $"The {cloud} container gave an answer that can't be read."); }
        }
    }

    public async Task<IReadOnlyList<VaultItem>> LookUpAsync(VaultPlace place, CancellationToken ct = default)
    {
        if (place.Problem() is { } problem) throw new ArgumentException(problem);
        var cloud = VaultLookup.CloudOf(place.Service);
        var fine = false;
        try
        {
            var items = await AskAsync(place, cloud, ct);
            fine = true;
            return items;
        }
        finally { if (!fine) _signIns.TryRemove(cloud, out _); } // it may be over
    }

    private async Task<IReadOnlyList<VaultItem>> AskAsync(VaultPlace place, string cloud, CancellationToken ct)
    {
        var start = $"scripts/docker-up.sh --{cloud}";
        if (address(cloud) is not { Length: > 0 } url) throw new InvalidOperationException($"Only the '{cloud}' container looks into vaults, so this needs Rekey in Docker. Start it there with '{start}'.");
        using var http = new HttpClient(handler?.Invoke() ?? PrivateNetwork.CreateHandler()) { Timeout = TimeSpan.FromMinutes(5), MaxResponseContentBufferSize = 64 * 1024 * 1024 }.With(key(cloud));
        try
        {
            using var answer = await http.PostAsJsonAsync(url, place, IntakeConfig.Json, ct);
            if (answer.StatusCode == HttpStatusCode.UnprocessableEntity) throw new InvalidOperationException(await answer.Content.ReadAsStringAsync(ct));
            if (!answer.IsSuccessStatusCode) throw new InvalidOperationException($"The {cloud} container answered {(int)answer.StatusCode}.");
            return await answer.Content.ReadFromJsonAsync<List<VaultItem>>(IntakeConfig.Json, ct) ?? [];
        }
        catch (HttpRequestException) { throw new InvalidOperationException($"The {cloud} container isn't running. Start it with '{start}', and try again."); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new InvalidOperationException($"The {cloud} container didn't answer within 5 minutes."); }
        catch (JsonException) { throw new InvalidOperationException($"The {cloud} container gave an answer that can't be read."); }
    }
}
