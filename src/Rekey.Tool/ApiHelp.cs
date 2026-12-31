using System.ComponentModel;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Schema;
using Rekey.Store;
using Scalar.AspNetCore;

namespace Rekey.Tool;

/// <summary>
/// A page to read about the API and try its calls (Scalar), for developers. Only 'api help' in the window of a running 'rekey serve', or of 'docker-up.sh --interactive', starts it: on this computer,
/// on a port of its own, behind a link like the web viewer's. The API itself refuses browsers, so the calls go through here. They still need the token of a viewer
/// config, which whoever tries them enters. Not part of the web viewer: Scalar's script must not run beside the findings.
/// </summary>
internal static class ApiHelp
{
    private const string Cookie = "rekey_api_help", Document = "/openapi.json", Page = "/api";

    /// <param name="config">Where the API is, and its certificate. Its token is not used.</param>
    public static async Task<(WebApplication App, string Url)> StartAsync(ViewerConfig config, CancellationToken ct, Action<IWebHostBuilder>? listener = null, HttpMessageHandler? handler = null, IPAddress? bind = null, int port = 0)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => { k.AddServerHeader = false; k.Listen(bind ?? IPAddress.Loopback, port); });
        listener?.Invoke(builder.WebHost); // tests: in memory instead of a port
        var app = builder.Build();
        var api = new ApiConnection(config with { Token = "none" }, handler);
        app.Lifetime.ApplicationStopped.Register(api.Dispose);
        var token = WebUiHost.NewToken();
        var document = Describe().ToJsonString();

        app.Use(async (ctx, next) =>
        {
            var (request, h) = (ctx.Request, ctx.Response.Headers);
            var nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
            ctx.Items[Cookie] = nonce;
            // Nothing is loaded from elsewhere, and what is entered here can't be sent elsewhere.
            h.ContentSecurityPolicy = $"default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
            h.XContentTypeOptions = "nosniff";
            h["Referrer-Policy"] = "no-referrer";
            h.CacheControl = "no-store";
            var origin = request.Headers.Origin.ToString();
            if (request.Host.Host is not ("127.0.0.1" or "localhost") || origin.Length > 0 && origin != $"{request.Scheme}://{request.Host}") { ctx.Response.StatusCode = 403; return; }
            if (request.Query.TryGetValue("token", out var presented) && Same(presented.ToString(), token))
            {
                ctx.Response.Cookies.Append(Cookie, token, new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/", IsEssential = true });
                ctx.Response.Redirect(Page); // drops the token from the address bar and history
                return;
            }
            if (!request.Cookies.TryGetValue(Cookie, out var cookie) || !Same(cookie, token))
            {
                ctx.Response.StatusCode = 401;
                await ctx.Response.WriteAsync("Type 'api help' in the window of 'rekey serve' (in Docker: scripts/docker-up.sh --interactive) and use the link it shows. It changes with every start.");
                return;
            }
            await next();
        });
        app.MapGet(Document, () => Results.Text(document, "application/json"));
        app.Map(ApiContract.Path + "{**address}", ctx => PassOnAsync(api, ctx));
        app.MapScalarApiReference(Page, (o, ctx) =>
        {
            (o.Title, o.OpenApiRoutePattern, o.Nonce) = ("rekey API", Document, (string)ctx.Items[Cookie]!);
            (o.DarkMode, o.ForceThemeMode, o.HideDarkModeToggle, o.Theme) = (true, ThemeMode.Dark, true, ScalarTheme.BluePlanet);
            // Nothing that advertises, shares or sends to Scalar or an AI, and the token entered isn't kept in the browser.
            (o.Telemetry, o.ShowDeveloperTools, o.HideOpenInAiLinks, o.HideClientButton, o.PersistentAuthentication) = (false, DeveloperToolsVisibility.Never, true, true, false);
            o.HttpClients = []; // samples would show this page's address, which only the browser can use
            o.Agent = new ScalarAgentOptions { Disabled = true };
            o.Mcp = new ScalarMcpOptions { Disabled = true };
        });
        await app.StartAsync(ct);
        return (app, $"{app.Urls.FirstOrDefault()?.Replace("[::1]", "127.0.0.1")}/?token={token}");
    }

    /// <summary>For 'docker-up.sh --interactive': the page in a container of its own. Prints the link, with the port inside the container.</summary>
    public static async Task<int> RunAsync(ViewerConfig config, IPAddress bind, int port, CancellationToken ct)
    {
        if (!IPAddress.IsLoopback(bind) && !GathererBuilder.InContainer) throw new ArgumentException("The API help can only listen on this computer (127.0.0.1).");
        var (app, url) = await StartAsync(config, ct, bind: bind, port: port);
        await using var _ = app;
        Console.WriteLine($"  {url}");
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    private static bool Same(string a, string b) => CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private static async Task PassOnAsync(ApiConnection api, HttpContext ctx)
    {
        var address = ApiHost.AddressOf(ctx.Request);
        if (ApiCall.At(address).Select(c => c.Call).FirstOrDefault(c => c.Verb == ctx.Request.Method) is not { } call) { ctx.Response.StatusCode = 404; return; }
        using var request = new HttpRequestMessage(new HttpMethod(call.Verb), address + ctx.Request.QueryString);
        if (call.HasBody || call.IsUpload)
        {
            request.Content = new StreamContent(ctx.Request.Body);
            if (ctx.Request.ContentType is { } type) request.Content.Headers.TryAddWithoutValidation("Content-Type", type);
        }
        // Without a token of its own the call goes out with one that is never valid.
        if (ctx.Request.Headers.Authorization is [{ Length: > 0 } auth]) request.Headers.TryAddWithoutValidation("Authorization", auth);
        request.Headers.TryAddWithoutValidation(ApiContract.SessionHeader, ctx.Request.Headers[ApiContract.SessionHeader] is [{ Length: > 0 } window] ? window : "api-help");
        if (ctx.Request.Headers[ApiContract.ProjectHeader] is [{ Length: > 0 } project]) request.Headers.TryAddWithoutValidation(ApiContract.ProjectHeader, project);
        try
        {
            using var answer = await api.Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ctx.RequestAborted);
            ctx.Response.StatusCode = (int)answer.StatusCode;
            ctx.Response.ContentType = answer.Content.Headers.ContentType?.ToString();
            if (answer.Headers.TryGetValues(ApiContract.StateHeader, out var state)) ctx.Response.Headers[ApiContract.StateHeader] = state.First();
            await answer.Content.CopyToAsync(ctx.Response.Body, ctx.RequestAborted);
        }
        catch (HttpRequestException ex) when (!ctx.Response.HasStarted)
        {
            ctx.Response.StatusCode = 502;
            await ctx.Response.WriteAsJsonAsync(new ApiProblem("api", (ex.InnerException as ApiException)?.Message ?? "The API isn't answering."), ApiContract.Json);
        }
    }

    // ---------------------------------------------------------------- the description

    /// <summary>The calls as an OpenAPI document. Made from <see cref="IFindings"/>, so it is never out of date.</summary>
    internal static JsonObject Describe()
    {
        var nullable = new NullabilityInfoContext();
        var paths = new JsonObject();
        foreach (var call in ApiContract.Calls.Values)
        {
            var (name, m) = (call.Name, call.Method);
            var (parameters, properties, required) = (new JsonArray(Header(ApiContract.SessionHeader, "Any name: calls with the same one share an undo history."),
                Header(ApiContract.ProjectHeader, "'=' and the project a change is meant for (\"project\" in the X-Rekey-State of an earlier answer, which is base64). With another project open, the call is refused.")), new JsonObject(), new JsonArray());
            foreach (var p in call.Parameters.Where(p => call.PlaceOf(p) != ArgumentPlace.None))
            {
                var needed = !p.HasDefaultValue && nullable.Create(p).WriteState != NullabilityState.Nullable;
                var place = call.PlaceOf(p);
                if (place != ArgumentPlace.Body) parameters.Add(new JsonObject { ["name"] = p.Name, ["in"] = place == ArgumentPlace.Address ? "path" : "query", ["required"] = needed || place == ArgumentPlace.Address, ["schema"] = Schema(p.ParameterType) });
                else
                {
                    properties[p.Name!] = Schema(p.ParameterType);
                    if (needed) required.Add(p.Name);
                }
            }
            var result = m.ReturnType.GetGenericArguments()[0];
            var body = new JsonObject { ["type"] = "object", ["properties"] = properties };
            if (required.Count > 0) body["required"] = required;
            var operation = new JsonObject
            {
                ["operationId"] = name,
                ["summary"] = name,
                ["description"] = m.GetCustomAttribute<DescriptionAttribute>()?.Description,
                ["tags"] = new JsonArray(m.GetCustomAttribute<CategoryAttribute>()?.Category),
                ["parameters"] = parameters,
                ["responses"] = new JsonObject
                {
                    ["200"] = new JsonObject { ["description"] = "Done", ["content"] = result == typeof(Stream) ? File() : Json(Schema(result)) },
                    ["default"] = new JsonObject { ["description"] = "What went wrong: 400 a wrong parameter, 401 no valid token, 404 not found, 409 not possible now, 503 no database", ["content"] = Json(Schema(typeof(ApiProblem))) },
                },
            };
            if (call.HasBody || call.IsUpload) operation["requestBody"] = new JsonObject { ["required"] = true, ["content"] = call.IsUpload ? File() : Json(body) };
            var address = ApiContract.Path + call.Address;
            if (paths[address] is not JsonObject verbs) paths[address] = verbs = [];
            verbs[call.Verb.ToLowerInvariant()] = operation;
        }
        return new JsonObject
        {
            ["openapi"] = "3.2.0", // the first with QUERY
            ["info"] = new JsonObject
            {
                ["title"] = "rekey API", ["version"] = ApiContract.Version,
                ["description"] = "What the web and desktop viewers use. **Calls here work on the real findings, and changes are real.** GET and QUERY only read. QUERY is GET with a JSON body (RFC 10008).\n\n"
                    + "Every call needs the token of a viewer config. Make one for yourself with `rekey viewer-config --name <you>`, put its `token` under Authentication, and take it back afterwards with `rekey api-token revoke <you>`.\n\n"
                    + "Programs call the API itself, at the config's `apiUrl`, and also send `" + ApiContract.SessionHeader + "` and `" + ApiContract.VersionHeader + ": " + ApiContract.Version + "`; that number changes when the calls do. They must check the certificate against `certificateSha256`. Browsers are refused there; this page passes calls on.",
            },
            ["servers"] = new JsonArray(new JsonObject { ["url"] = "/" }),
            ["security"] = new JsonArray(new JsonObject { ["token"] = new JsonArray() }),
            ["components"] = new JsonObject { ["securitySchemes"] = new JsonObject { ["token"] = new JsonObject { ["type"] = "http", ["scheme"] = "bearer", ["description"] = "\"token\" in a viewer config" } } },
            ["paths"] = paths,
        };

        static JsonObject Header(string name, string text) => new() { ["name"] = name, ["in"] = "header", ["required"] = false, ["description"] = text, ["schema"] = new JsonObject { ["type"] = "string" } };
        static JsonObject Json(JsonNode schema) => new() { ["application/json"] = new JsonObject { ["schema"] = schema } };
        static JsonObject File() => new() { ["application/octet-stream"] = new JsonObject { ["schema"] = new JsonObject { ["type"] = "string", ["format"] = "binary" } } };
    }

    private static readonly JsonSerializerOptions SchemaOptions = Ready();

    private static JsonSerializerOptions Ready()
    {
        var o = new JsonSerializerOptions(ApiContract.Json) { NumberHandling = System.Text.Json.Serialization.JsonNumberHandling.Strict }; // or every number would be "a number or text"
        o.MakeReadOnly(populateMissingResolver: true);
        return o;
    }

    private static JsonNode Schema(Type t)
    {
        var schema = SchemaOptions.GetJsonSchemaAsNode(t, new JsonSchemaExporterOptions { TreatNullObliviousAsNonNullable = true });
        // A type that comes twice is a pointer to the first one, from the top of this schema. Inside a bigger document that points nowhere, so it is written out.
        for (var i = 0; Pointer(schema) is { } at; i++)
        {
            if (i == 1000) throw new InvalidOperationException($"{t} contains itself, so it can't be written out.");
            var to = schema;
            foreach (var part in ((string)at["$ref"]!).Split('/').Skip(1).Select(p => Uri.UnescapeDataString(p).Replace("~1", "/").Replace("~0", "~"))) to = to is JsonArray a ? a[int.Parse(part, System.Globalization.CultureInfo.InvariantCulture)]! : to[part]!;
            at.ReplaceWith(to.DeepClone());
        }
        return schema;
    }

    private static JsonObject? Pointer(JsonNode? n) => n switch
    {
        JsonObject o when o["$ref"] is JsonValue => o,
        JsonObject o => o.Select(p => Pointer(p.Value)).FirstOrDefault(x => x is not null),
        JsonArray a => a.Select(Pointer).FirstOrDefault(x => x is not null),
        _ => null,
    };
}
