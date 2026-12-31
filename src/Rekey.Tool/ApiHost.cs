using System.Net;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Rekey.Core.Logging;
using Rekey.Store;
using Microsoft.AspNetCore.Http.Features;
using Serilog;

namespace Rekey.Tool;

/// <summary>
/// The API: <see cref="IFindings"/> over HTTP (see <see cref="ApiContract"/>). The only way to the findings for the viewers, and only from this computer:
/// it listens on 127.0.0.1, or in a container whose port is published there. Every call needs the token of a viewer config.
/// </summary>
internal static class ApiHost
{
    /// <param name="Tokens">Read again for every call, so a revoked token stops working at once.</param>
    /// <param name="Open">A database connection for one viewer window.</param>
    public sealed record Options(IPAddress Bind, int Port, X509Certificate2 Certificate, Func<IReadOnlyList<UploadToken>> Tokens, Func<CredentialStore> Open, string? Inbox, IGatherers? Gatherers, Serilog.ILogger Log, Rekey.Core.Vaults.IVaults? Vaults = null);

    private const long MostJson = 16 * 1024 * 1024;

    public static async Task<WebApplication> StartAsync(Options o, CancellationToken ct, Action<IWebHostBuilder>? listener = null)
    {
        if (!IPAddress.IsLoopback(o.Bind) && !GathererBuilder.InContainer)
            throw new ArgumentException($"The API can't listen on {o.Bind}: it is for viewers on this computer only (127.0.0.1).");
        var log = o.Log.ForContext(LogContext.Part, Parts.Api);
        var refused = log.Audit("Refuse").ForContext("Outcome", "Refused");
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddSerilog(o.Log);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = MostJson;
            k.Listen(o.Bind, o.Port, l => { l.OnlyPrivateNetworks(refused); l.UseHttps(o.Certificate); });
        });
        listener?.Invoke(builder.WebHost); // tests: in memory instead of a port
        var app = builder.Build();
        var windows = new ApiWindows(o, log);
        app.Lifetime.ApplicationStopped.Register(windows.Dispose);

        app.Run(async ctx =>
        {
            using var part = LogContext.InPart(Parts.Api);
            var (request, remote) = (ctx.Request, ctx.Connection.RemoteIpAddress?.ToString() ?? "?");
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            Task Answer(int status, string kind, string message) { ctx.Response.StatusCode = status; return ctx.Response.WriteAsJsonAsync(new ApiProblem(kind, message), ApiContract.Json); }

            Task Plain(string text) { ctx.Response.ContentLength = text.Length; return ctx.Response.WriteAsync(text); }

            // A web page can make a browser call this port. No browser has a reason to: the web viewer's server calls.
            if (request.Host.Host is not ("127.0.0.1" or "localhost" or "[::1]" or IntakeConfig.DockerApiHost) || request.Headers.Origin.Count > 0 || request.Headers.ContainsKey("Sec-Fetch-Site"))
            {
                refused.Warning("API call refused from {Remote}: it came from a web page or for another host name", remote);
                await Answer(403, "api", "The API is for the rekey viewers only.");
                return;
            }
            if (request.Path == ApiConnection.ProofPath && request.Method == "POST") // says who it is, before the viewer sends its token
            {
                using var asked = new StreamReader(request.Body);
                var number = new char[65];
                var n = await asked.ReadBlockAsync(number);
                try { await Plain(ApiConnection.Prove(o.Certificate, new string(number, 0, n))); }
                catch (ArgumentException ex) { await Answer(400, "argument", ex.Message); }
                return;
            }
            var auth = request.Headers.Authorization.ToString();
            var client = auth.StartsWith("Bearer ", StringComparison.Ordinal) ? UploadToken.Match(o.Tokens(), auth[7..].Trim()) : null;
            if (client is null)
            {
                refused.Warning("API call refused from {Remote}: missing, unknown or revoked token", remote);
                await Answer(401, "api", "The API doesn't accept this viewer's token: it is unknown or revoked. Use the present viewer config of this deployment (viewers/desktop.json), or make one with 'rekey viewer-config'.");
                return;
            }
            if (client.IsExpired)
            {
                refused.Warning("API call of {Viewer} refused: its config expired on {Expired:u}", client.Name, client.ExpiresAtUtc);
                await Answer(401, "api", $"This viewer config expired on {client.ExpiresAtUtc:yyyy-MM-dd}. Make a new one with 'rekey viewer-config'.");
                return;
            }
            if (request.Headers[ApiContract.VersionHeader] != ApiContract.Version)
            {
                refused.Warning("API call of {Viewer} refused: the viewer is of another version", client.Name);
                await Answer(426, "api", "This viewer and the API are from different versions of rekey. Update the older one.");
                return;
            }
            System.Diagnostics.Activity.Current?.With("Viewer", client.Name).With("Remote", remote);
            var path = request.Path.Value ?? "";
            if (path == ViewerLog.Path && request.Method == "POST")
            {
                List<ViewerLogEntry>? entries;
                try { entries = await JsonSerializer.DeserializeAsync<List<ViewerLogEntry>>(request.Body, ApiContract.Json, ctx.RequestAborted); }
                catch (JsonException) { entries = null; }
                if (entries is not { Count: <= ViewerLog.MostEntries } || entries.Any(e => e is not { Text: not null, Facts: not null })) { await Answer(400, "argument", "These aren't log entries."); return; }
                foreach (var e in entries) o.Log.Write(ViewerLog.Read(e, request.Headers[ViewerLog.PartHeader], client.Name));
                ctx.Response.StatusCode = 204;
                return;
            }
            var here = ApiCall.At(AddressOf(request));
            var (call, values) = here.FirstOrDefault(c => c.Call.Verb == request.Method);
            if (call is null)
            {
                if (here.Count == 0) { await Answer(404, "api", "The API has no such call."); return; }
                var verbs = string.Join(", ", here.Select(c => c.Call.Verb));
                ctx.Response.Headers.Allow = verbs;
                await Answer(405, "api", $"This address takes {verbs}.");
                return;
            }
            if (client.ReadOnly && !FindingsViewer.IsReadOnly(call.Name))
            {
                refused.Warning("API call {Call} of {Viewer} refused: its config is read-only", call.Name, client.Name);
                await Answer(403, "refused", "This viewer can only look: it was opened with a read-only config.");
                return;
            }
            if (call.HasBody && !request.HasJsonContentType()) { await Answer(415, "argument", "Send the parameters as application/json."); return; }
            if (request.Headers[ApiContract.SessionHeader].ToString() is not { Length: > 0 and <= 64 } window)
            {
                await Answer(400, "argument", $"The header {ApiContract.SessionHeader} is missing.");
                return;
            }
            var known = request.Headers[ApiContract.ProjectHeader].ToString() is ['=', .. var project] ? project : null;

            ApiWindows.Window? w = null;
            try
            {
                System.Diagnostics.ActivityContext.TryParse(request.Headers[ApiContract.TraceHeader], null, out var asked);
                using var step = asked == default || FindingsViewer.IsRead(call.Name) ? null : Spans.Start("API: " + call.Name, System.Diagnostics.ActivityKind.Server, asked).With("Viewer", client.Name);
                w = windows.Enter(client, window, known);
                if (call.Method.Name == nameof(IFindings.WatchQueueAsync))
                {
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted, app.Lifetime.ApplicationStopping); // or stopping would wait for the viewers
                    State(ctx, w);
                    ctx.Response.ContentType = "application/x-ndjson";
                    try
                    {
                        await foreach (var q in w.Viewer.WatchQueueAsync(stop.Token))
                        {
                            if (!o.Tokens().Any(t => t.Sha256 == client.Sha256 && t.RevokedAtUtc is null && !t.IsExpired)) return;
                            await JsonSerializer.SerializeAsync(ctx.Response.Body, q, ApiContract.Json, stop.Token);
                            await ctx.Response.Body.WriteAsync("\n"u8.ToArray(), stop.Token);
                            await ctx.Response.Body.FlushAsync(stop.Token);
                        }
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or IOException) { } // the viewer closed, or the API stops
                    return;
                }
                var args = await ArgumentsAsync(call, values, ctx);
                var task = (Task)call.Method.Invoke(w.Viewer, BindingFlags.DoNotWrapExceptions, null, args, null)!;
                await task;
                var result = call.Method.ReturnType.GetProperty(nameof(Task<int>.Result))!.GetValue(task);
                State(ctx, w);
                if (result is Stream file)
                {
                    await using (file)
                    {
                        ctx.Response.ContentType = "application/octet-stream";
                        ctx.Response.ContentLength = file.Length;
                        await file.CopyToAsync(ctx.Response.Body, ctx.RequestAborted);
                    }
                }
                else await JsonSerializer.SerializeAsync(Json(ctx), result, call.Method.ReturnType.GetGenericArguments()[0], ApiContract.Json, ctx.RequestAborted);
            }
            catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested) { } // the viewer closed
            catch (Exception ex) when (!ctx.Response.HasStarted)
            {
                if (w is not null) State(ctx, w);
                var problem = ApiContract.Problem(ex);
                if (problem is null) log.Error(ex, "API call {Call} failed", call.Name);
                problem ??= new("api", "The API ran into a fault. Its log says what happened.");
                await Answer(problem.Kind switch { "notFound" => 404, "argument" => 400, "refused" or "data" => 409, "database" => 503, _ => 500 }, problem.Kind, problem.Message);
            }
            finally { if (w is not null) windows.Leave(w); }
        });
        await app.StartAsync(ct);
        return app;

        static Stream Json(HttpContext ctx) { ctx.Response.ContentType = "application/json; charset=utf-8"; return ctx.Response.Body; }
        // Text of people can be in it, so not as it is.
        static void State(HttpContext ctx, ApiWindows.Window w) => ctx.Response.Headers[ApiContract.StateHeader] = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(w.Viewer.State, ApiContract.Json));
    }

    /// <summary>The address as it was sent, without the query string: the usual path no longer tells a slash in a name from one between names.</summary>
    internal static string AddressOf(HttpRequest request)
    {
        var sent = (request.HttpContext.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "").Split('?')[0];
        return sent.StartsWith('/') ? sent : request.Path.ToUriComponent();
    }

    private static async Task<object?[]> ArgumentsAsync(ApiCall call, IReadOnlyDictionary<string, string> address, HttpContext ctx)
    {
        if (call.IsUpload && ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit) limit.MaxRequestBodySize = null; // a whole project
        using var body = call.HasBody ? await JsonDocument.ParseAsync(ctx.Request.Body, cancellationToken: ctx.RequestAborted) : null;
        if (body is not null && body.RootElement.ValueKind != JsonValueKind.Object) throw new ArgumentException("Send the parameters as a JSON object.");
        var nullable = new NullabilityInfoContext();
        return [.. call.Parameters.Select(p =>
        {
            if (p.ParameterType == typeof(Stream)) return ctx.Request.Body;
            var value = call.PlaceOf(p) switch
            {
                ArgumentPlace.Address => ApiCall.Read(p, address[p.Name!]),
                ArgumentPlace.Query => ApiCall.Read(p, ctx.Request.Query.TryGetValue(p.Name!, out var q) ? q.ToString() : null),
                _ => body!.RootElement.TryGetProperty(p.Name!, out var v) ? v.Deserialize(p.ParameterType, ApiContract.Json) : p.HasDefaultValue ? p.DefaultValue : null,
            };
            return value is not null || nullable.Create(p).WriteState == NullabilityState.Nullable ? value : throw new ArgumentException($"'{p.Name}' is missing.");
        })];
    }
}

/// <summary>What the API keeps for each open viewer window: its connection, the project it shows and its undo history.</summary>
internal sealed class ApiWindows(ApiHost.Options options, Serilog.ILogger log) : IDisposable
{
    public sealed class Window
    {
        public required CredentialStore Store { get; init; }
        public required FindingsViewer Viewer { get; init; }
        public required (string, string) Key { get; init; }
        public required string Name { get; init; }
        public int Busy { get; set; }
        public DateTime Used { get; set; }
    }

    private const int Most = 40; // each is a database connection
    // An open viewer asks every ten seconds. Without an undo history nothing is lost: the window says which project it shows, and gets a new one.
    private static TimeSpan KeptFor(Window w) => w.Viewer.NextUndo is null ? TimeSpan.FromMinutes(10) : TimeSpan.FromHours(8);

    private readonly Dictionary<(string, string), Window> _open = [];
    private bool _closed;

    public int Count { get { lock (_open) return _open.Count; } }

    /// <summary>The window's own; made when it is new, or the API started again since. A token can't use the window of another one.</summary>
    public Window Enter(UploadToken client, string id, string? project)
    {
        lock (_open)
        {
            ObjectDisposedException.ThrowIf(_closed, this);
            var now = DateTime.UtcNow;
            foreach (var old in _open.Values.Where(x => x.Busy == 0 && now - x.Used > KeptFor(x)).ToList()) Close(old);
            if (!_open.TryGetValue((client.Sha256, id), out var w))
            {
                if (_open.Count >= Most && _open.Values.Where(x => x.Busy == 0).OrderBy(x => x.Viewer.NextUndo is not null).ThenBy(x => x.Used).FirstOrDefault() is { } longest) Close(longest);
                var store = options.Open();
                try
                {
                    w = new Window { Key = (client.Sha256, id), Name = client.Name, Store = store, Viewer = new(store, log, options.Inbox, client.Name, project, options.Gatherers, options.Vaults) };
                }
                catch { store.Dispose(); throw; }
                _open.Add(w.Key, w);
                log.Audit("OpenViewer").Information("{Viewer} opened a viewer window", client.Name);
            }
            (w.Busy, w.Used) = (w.Busy + 1, now);
            return w;
        }
    }

    public void Leave(Window w)
    {
        lock (_open)
        {
            (w.Busy, w.Used) = (w.Busy - 1, DateTime.UtcNow);
            if (_closed && w.Busy == 0) Close(w);
        }
    }

    private void Close(Window w)
    {
        _open.Remove(w.Key);
        log.Debug("a viewer window of {Viewer} is closed", w.Name);
        w.Viewer.Dispose();
        w.Store.Dispose();
    }

    public void Dispose()
    {
        lock (_open)
        {
            _closed = true;
            foreach (var w in _open.Values.Where(x => x.Busy == 0).ToList()) Close(w);
        }
    }
}
