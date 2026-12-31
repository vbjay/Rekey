using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using Rekey.Core.Bundles;
using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Rekey.Store;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;

namespace Rekey.Tool;

/// <summary>
/// 'rekey serve': an HTTPS endpoint that accepts encrypted bundles from gatherers and puts them in the inbox (the receiver), plus the
/// watcher that loads them in order. The receiver never touches the database or the private key. In Docker it is a container of its own ('rekey receive'), which has neither.
/// </summary>
internal static class IntakeServer
{
    /// <summary>For uploads without a timestamp. rekey-scan uploads as soon as it has gathered, so the time of arrival confirms the bundle's date.</summary>
    private static readonly TimeSpan MaxUploadAge = TimeSpan.FromMinutes(15);

    /// <summary>Why an upload's date can't be right, or null. With a trusted timestamp it doesn't matter when the bundle arrives.</summary>
    internal static string? DateProblem(BundleSerializer.Envelope env, IReadOnlyCollection<string> timestampCertificates)
    {
        var now = DateTimeOffset.UtcNow;
        if (timestampCertificates.Count > 0 && BundleTimestamp.Check(env, timestampCertificates).Stamp is not null) return null;
        return env.GatheredAtUtc <= now + Intake.ClockAllowance && env.GatheredAtUtc >= now - MaxUploadAge ? null
            : $"The bundle is dated {env.GatheredAtUtc:u}, but the intake's clock says {now:u}, and it has no trusted timestamp. Check both clocks, or gather again.";
    }

    /// <summary>Text from an uploader, safe for one line of a log or terminal.</summary>
    internal static string Printable(string? s) =>
        string.Concat((s ?? "").Take(64).Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '?'));

    private static void CheckGuiPort(IntakeConfig cfg)
    {
        if (cfg.GuiPort == cfg.Port)
            throw new ArgumentException($"The web viewer and the intake can't both use port {cfg.Port}. Give the viewer another one: --gui-port {IntakeConfig.GuiPortBeside(cfg.Port)}, or guiPort in intake.json.");
    }

    /// <summary>The API for the viewers of <paramref name="cfg"/>, in this process.</summary>
    /// <param name="own">Tokens besides those in the file.</param>
    internal static Task<WebApplication> StartApiAsync(IntakeConfig cfg, IPAddress bind, string dbTarget, string dbKey, Deployment? deployment, string? intakeCertificateSha256,
        X509Certificate2 certificate, IReadOnlyList<UploadToken> own, Serilog.ILogger log, CancellationToken ct) =>
        ApiHost.StartAsync(new(bind, cfg.ApiPortInUse, certificate, () => [.. own, .. UploadToken.Load(cfg.ApiTokensFile)],
            () =>
            {
                var store = CredentialStore.Open(cfg.Provider, dbTarget, dbKey, createIfMissing: false);
                if (deployment is not null) store.ProjectsFolder = IntakeConfigHost.ProjectsFolder(deployment.IntakeConfig);
                return store;
            }, cfg.Inbox, new GathererMaker(deployment, cfg, intakeCertificateSha256), log, VaultClient.FromEnvironment()), ct);

    internal static X509Certificate2 ApiCertificateOf(IntakeConfig cfg, Func<string, string> readSecretFile, KnownSecrets secrets)
    {
        var (file, password) = cfg.ApiCertificate is { } f ? (f, readSecretFile(cfg.ApiCertificatePasswordFile!)) : (null, "temporary"); // no deployment around it: only this process uses it
        if (file is not null) secrets.Add(password);
        return file is not null ? X509CertificateLoader.LoadPkcs12FromFile(file, password)
            : X509CertificateLoader.LoadPkcs12(Setup.MakeCertificate(["localhost"], password, "rekey API", IntakeConfig.DockerApiHost).Pfx, password);
    }

    /// <summary>'rekey api': only the API, as in Docker, where each part has its own container and gets only the keys it needs.</summary>
    public static async Task<int> RunApiAsync(IntakeConfig cfg, IPAddress bind, Deployment deployment, Func<string, string> readSecretFile, CancellationToken ct)
    {
        var (dbKey, dbTarget) = (readSecretFile(cfg.DatabaseKeyFile), DatabaseTarget.Read(cfg.ApiDatabase ?? cfg.Database));
        var secrets = new KnownSecrets().Add(dbKey);
        if (cfg.Provider != StoreProvider.Sqlite) secrets.AddConnectionString(dbTarget);
        using var certificate = ApiCertificateOf(cfg, readSecretFile, secrets);
        await using var log = SeqLogs.Create("rekey-api", secrets, cfg.SeqUrl, () => cfg.SeqApiKeyFile is { } f ? readSecretFile(f) : null, level: cfg.LogLevel, consoleLevel: cfg.ConsoleLogLevel, part: Parts.Api);
        using var spans = WebSpans.Listen(log);
        await using var app = await StartApiAsync(cfg, bind, dbTarget, dbKey, deployment, File.ReadAllText(deployment.CertificateHash).Trim(), certificate, [], log, ct);
        Console.WriteLine($"rekey API for the viewers: port {cfg.ApiPortInUse} (HTTPS){(cfg.ApiLocalPort is { } p ? $" inside the container, https://127.0.0.1:{p} on this computer" : "")}. Viewers need a config from {deployment.Viewers} or 'rekey viewer-config'.");
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    /// <summary>'rekey web': only the web viewer. All it has is its viewer config; everything else it asks the API for.</summary>
    public static async Task<int> RunWebAsync(ViewerConfig config, IPAddress bind, int port, bool on, bool openBrowser, CancellationToken ct)
    {
        var inContainer = GathererBuilder.InContainer;
        if (!IPAddress.IsLoopback(bind) && !inContainer) throw new ArgumentException("The web viewer can only listen on this computer (127.0.0.1) without 'rekey serve', which has a certificate for it.");
        ViewerLink.Forget(ViewerLink.DefaultFile);
        if (!on)
        {
            Console.WriteLine("The web viewer is off.");
            ViewerLink.Save(ViewerLink.DefaultFile, null);
            try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
            return 0;
        }
        var secrets = new KnownSecrets().Add(config.Token);
        var links = new OneTimeLinks(secrets: secrets);
        using var api = new ApiConnection(config);
        await using var log = ViewerLog.Create("rekey-web", Parts.WebViewer, secrets, api);
        using var spans = WebSpans.Listen(log);
        var (app, address) = await WebUiHost.StartAsync(() => FindingsClient.Create(api), bind, port, null, links, ct, log, relaunch: Relaunch.Current(true));
        await using var _ = app;
        address = Published(address, port);
        if (!inContainer) ShowLink(links.New(address), openBrowser);
        else Console.WriteLine($"Findings viewer: {address}\n  {WebUiHost.NewLink}");
        if (inContainer) await links.KeepAsync(ViewerLink.DefaultFile, address, ct);
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        ViewerLink.Forget(ViewerLink.DefaultFile);
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    /// <summary>The link as this computer's browser needs it, when compose gives the port another number.</summary>
    private static string Published(string url, int port) => GathererBuilder.InContainer && !GathererBuilder.Alone
        ? url.Replace($":{port}/", $":{Environment.GetEnvironmentVariable("REKEY_GUI_PUBLISHED_PORT") ?? "<published port>"}/") : url;

    private static string LinkText(string url) => $"Findings viewer (this link works once, for 15 minutes):\n  {url}";

    private static void ShowLink(string url, bool open)
    {
        Console.WriteLine(LinkText(url));
        if (open) WebUiHost.TryOpenBrowser(url);
    }

    /// <summary>'rekey receive': only takes uploads. All it can do is check them and put them in the inbox: it can't open one, and has no database.</summary>
    public static async Task<int> RunReceiverAsync(IntakeConfig cfg, Func<string, string> readSecretFile, CancellationToken ct)
    {
        var tlsPassword = readSecretFile(cfg.TlsCertificatePasswordFile);
        var receiptKey = readSecretFile(cfg.ReceiptKeyFile ?? throw new InvalidDataException("This deployment has no key for receipts (receiptKeyFile in intake.json). Run 'rekey setup' on it again."));
        using var cert = X509CertificateLoader.LoadPkcs12FromFile(cfg.TlsCertificate, tlsPassword);
        await using var log = SeqLogs.Create("rekey-receiver", new KnownSecrets().Add(tlsPassword, receiptKey), cfg.SeqUrl, () => cfg.SeqApiKeyFile is { } f ? readSecretFile(f) : null, level: cfg.LogLevel, consoleLevel: cfg.ConsoleLogLevel, part: Parts.Receiver);
        using var spans = WebSpans.Listen(log);
        await using var app = Receiver(cfg, cert, Receipt.KeyOf(receiptKey), log);
        await app.StartAsync(ct);
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    /// <summary>The listener for gatherers. Not started yet.</summary>
    private static WebApplication Receiver(IntakeConfig cfg, X509Certificate2 cert, byte[] receiptKey, Serilog.ILogger log)
    {
        var expectedKeyId = BundleKeys.KeyId(BundleKeys.LoadPublic(File.ReadAllText(cfg.PublicKey)));
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddSerilog(log);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = cfg.MaxBundleMegabytes * 1024L * 1024L;
            k.Listen(IPAddress.Any, cfg.Port, l =>
            {
                l.Protocols = HttpProtocols.Http1AndHttp2;
                l.OnlyPrivateNetworks(log.Audit("Refuse").ForContext("Outcome", "Refused"));
                l.UseHttps(cert);
            });
        });
        AddLimits(builder.Services);
        var app = builder.Build();
        MapEndpoints(app, cfg, Directory.CreateDirectory(cfg.Inbox).FullName, expectedKeyId, receiptKey, Arrival.LookUp, log);
        PrintConnectionInfo(cfg, cert, expectedKeyId);
        return app;
    }

    /// <param name="withUploads">False in Docker, where the receiver has its own container: this only loads what it puts in the inbox.</param>
    /// <param name="withApi">False in Docker, where the API has its own container. There is no viewer without it.</param>
    /// <param name="openDesktop">Opens the desktop viewer and says so, for the 'gui desktop' command.</param>
    public static async Task<int> RunAsync(IntakeConfig cfg, Func<string, string> readSecretFile, CancellationToken ct, Action? onDatabaseReady = null,
        bool webGui = false, bool openBrowser = true, Deployment? deployment = null, Func<string>? openDesktop = null, bool withApi = true, bool withUploads = true)
    {
        if (webGui) CheckGuiPort(cfg);
        if (withApi && !withUploads) throw new ArgumentException("--no-uploads is for Docker, together with --no-api.");
        if (webGui && !withApi) throw new ArgumentException("The web viewer needs the API. Leave out --no-api, or run 'rekey web'.");
        if (withApi && (cfg.ApiPortInUse == cfg.Port || webGui && cfg.ApiPortInUse == cfg.GuiPort)) throw new ArgumentException($"The API can't use port {cfg.ApiPortInUse}: the {(cfg.ApiPortInUse == cfg.Port ? "intake" : "web viewer")} has it. Give it another one: --api-port, or apiPort in intake.json.");
        var dbKey = readSecretFile(cfg.DatabaseKeyFile);
        var keyPassword = readSecretFile(cfg.PrivateKeyPasswordFile);
        var tlsPassword = withUploads ? readSecretFile(cfg.TlsCertificatePasswordFile) : null;
        var cert = tlsPassword is null ? null : X509CertificateLoader.LoadPkcs12FromFile(cfg.TlsCertificate, tlsPassword);
        if (!withUploads && cfg.ReceiptKeyFile is null) throw new InvalidDataException("This deployment has no key for receipts (receiptKeyFile in intake.json). Run 'rekey setup' on it again.");
        var receiptKey = cfg.ReceiptKeyFile is { } receipts ? Receipt.KeyOf(readSecretFile(receipts)) : Receipt.NewKey();
        var inbox = Directory.CreateDirectory(cfg.Inbox).FullName;

        var dbTarget = DatabaseTarget.Read(cfg.Database);

        // Fail at start-up, not on the first upload, if anything is wrong with the keys or database.
        using var store = CredentialStore.Open(cfg.Provider, dbTarget, dbKey, createIfMissing: true);
        var pem = File.ReadAllText(cfg.PrivateKey);
        BundleKeys.LoadPrivate(pem, keyPassword).Dispose();
        var intake = new Intake(store, () => BundleKeys.LoadPrivate(pem, keyPassword), () => UploadToken.Load(cfg.UploadTokensFile), cfg.TimestampCertificates, withUploads ? Arrival.LookUp : null, receiptKey);

        var secrets = new KnownSecrets().Add(dbKey, keyPassword, tlsPassword);
        if (cfg.Provider != StoreProvider.Sqlite) secrets.AddConnectionString(dbTarget);
        await using var log = SeqLogs.Create("rekey", secrets, cfg.SeqUrl, () => cfg.SeqApiKeyFile is { } f ? readSecretFile(f) : null, level: cfg.LogLevel, consoleLevel: cfg.ConsoleLogLevel);
        using var spans = WebSpans.Listen(log);
        if (DatabaseLogin.IsOwn(cfg.Provider, dbTarget)) DatabaseLogin.Grant(dbTarget);
        var app = cert is null ? null : Receiver(cfg, cert, receiptKey, log);
        if (withApi) Console.WriteLine($"  API for the viewers: https://127.0.0.1:{cfg.ApiLocalPort ?? cfg.ApiPortInUse}, on this computer only, for viewers with a config");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        WebApplication? viewerApp = null;
        // The web viewer uses the API like any other viewer, with a token that only this process knows.
        var ownToken = ViewerConfig.NewToken();
        secrets.Add(ownToken);
        if (withApi && deployment is not null) Viewers.Ensure(deployment, Viewers.Desktop, Viewers.UrlOf(cfg)); // --api-port can have moved it
        using var apiCertificate = withApi ? ApiCertificateOf(cfg, readSecretFile, secrets) : null;
        await using var api = apiCertificate is null ? null : await StartApiAsync(cfg, GathererBuilder.InContainer ? IPAddress.Any : IPAddress.Loopback, dbTarget, dbKey, deployment,
            cert!.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256).ToLowerInvariant(), apiCertificate, [new UploadToken { Name = Viewers.Web, Sha256 = UploadToken.Hash(ownToken) }], log, ct);
        using var connection = apiCertificate is null ? null : new ApiConnection(new ViewerConfig
        {
            Name = Viewers.Web, ApiUrl = $"https://127.0.0.1:{cfg.ApiPortInUse}", Token = ownToken, CertificateSha256 = apiCertificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256).ToLowerInvariant(),
        });
        var links = new OneTimeLinks(secrets: secrets);
        string? viewerAddress = null;
        var inContainer = GathererBuilder.InContainer;
        async Task<string> StartViewerAsync()
        {
            if (viewerAddress is not null) return viewerAddress;
            if (connection is null) throw new InvalidOperationException("the API is off here (--no-api)");
            CheckGuiPort(cfg);
            var bind = IPAddress.Parse(cfg.GuiBind);
            // Plain HTTP only on loopback (or in a container whose port is published to 127.0.0.1); HTTPS otherwise.
            var tlsForViewer = IPAddress.IsLoopback(bind) || inContainer ? null : cert;
            (viewerApp, var address) = await WebUiHost.StartAsync(() => FindingsClient.Create(connection), bind, cfg.GuiPort, tlsForViewer, links, cts.Token, log, relaunch: Relaunch.Current(cfg.Gui == "web"));
            return viewerAddress = Published(address, cfg.GuiPort);
        }

        WebApplication? helpApp = null;
        string? helpUrl = null;
        async Task<string> OpenApiHelpAsync()
        {
            if (connection is null) return "The API is off here (--no-api).";
            if (helpUrl is null) (helpApp, helpUrl) = await ApiHelp.StartAsync(connection.Config, cts.Token);
            if (openBrowser) WebUiHost.TryOpenBrowser(helpUrl);
            return $"API help, on this computer only (the link changes on every start). Trying a call needs the token of a viewer config:\n  {helpUrl}";
        }

        if (webGui)
        {
            var address = await StartViewerAsync();
            if (!inContainer) ShowLink(links.New(address), openBrowser);
            else
            {
                Console.WriteLine($"Findings viewer: {address}\n  {WebUiHost.NewLink}");
                _ = links.KeepAsync(ViewerLink.DefaultFile, address, cts.Token);
            }
        }
        else if (inContainer && withApi) ViewerLink.Save(ViewerLink.DefaultFile, null);
        onDatabaseReady?.Invoke();
        if (!inContainer && !Console.IsInputRedirected)
        {
            Console.WriteLine("Type ? for commands, such as 'gui' to open the viewer.");
            var commands = new ServeCommands(async () => { var url = links.New(await StartViewerAsync()); if (openBrowser) WebUiHost.TryOpenBrowser(url); return LinkText(url); },
                openDesktop ?? (() => "The desktop viewer can't be opened from here."), OpenApiHelpAsync,
                () => ViewerLink.OpenLogs(cfg, deployment?.Secrets, openBrowser ? WebUiHost.TryOpenBrowser : null));
            _ = commands.RunAsync(Console.In, Console.Out, cts.Token); // not awaited: it may be waiting for a line that never comes
        }
        var web = app?.RunAsync(cts.Token) ?? Task.Delay(Timeout.Infinite, cts.Token);
        var watcher = intake.WatchAsync(inbox, TimeSpan.FromSeconds(Math.Max(1, cfg.WatchIntervalSeconds)), once: false, autoLink: cfg.AutoLink, log, cts.Token);
        await Task.WhenAny(web, watcher);
        await cts.CancelAsync();
        try { await Task.WhenAll(web, watcher); } catch (OperationCanceledException) { }
        if (viewerApp is not null) { await viewerApp.StopAsync(); await viewerApp.DisposeAsync(); }
        if (helpApp is not null) { await helpApp.StopAsync(); await helpApp.DisposeAsync(); }
        if (api is not null) await api.StopAsync();
        intake.Dispose();
        return 0;
    }

    internal static void AddLimits(IServiceCollection services)
    {
        services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.AddPolicy("upload", ctx => RateLimitPartition.GetFixedWindowLimiter(
                ctx.Connection.RemoteIpAddress?.ToString() ?? "?",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) }));
            o.AddPolicy("status", ctx => RateLimitPartition.GetFixedWindowLimiter(
                ctx.Connection.RemoteIpAddress?.ToString() ?? "?",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 240, Window = TimeSpan.FromMinutes(1) }));
        });
    }

    /// <summary>What gatherers talk to. Kept apart from the listener, so tests can call it without opening a port.</summary>
    /// <param name="receiptKey">For the receipt beside each bundle accepted here.</param>
    /// <param name="lookup">Asks DNS for the sender's name. Null: nothing is looked up.</param>
    internal static void MapEndpoints(WebApplication app, IntakeConfig cfg, string inbox, string expectedKeyId, byte[] receiptKey, Func<string, IReadOnlyList<IPAddress>>? lookup, Serilog.ILogger log)
    {
        if (lookup is not null) lookup = Arrival.Remembering(lookup);
        var refused = log.Audit("Refuse").ForContext("Outcome", "Refused");
        var oneAtATime = new SemaphoreSlim(1); // so the same bundle sent twice at once is still seen as the same
        app.Use(async (http, next) =>
        {
            using var part = LogContext.InPart(Parts.Receiver);
            await next();
            if (http.Response.StatusCode == StatusCodes.Status429TooManyRequests) refused.Warning("{Remote} asks too often, so it has to wait", http.Connection.RemoteIpAddress?.ToString() ?? "?");
        });
        app.UseRateLimiter();

        app.MapGet("/api/v1/health", () => Results.Text("ok"));

        UploadToken? Sender(HttpContext http)
        {
            var auth = http.Request.Headers.Authorization.ToString();
            var token = auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..].Trim() : "";
            return token.Length == 0 ? null : UploadToken.Match(UploadToken.Load(cfg.UploadTokensFile), token);
        }

        // The gatherer asks this after uploading, to tell whoever ran it when the bundle was held.
        app.MapGet("/api/v1/bundles/{id:guid}", (Guid id, HttpContext http) =>
            Sender(http) is not { } sender ? Results.Json(new { message = "Unknown or revoked upload token." }, statusCode: 401)
            : HeldUploads.StateOf(inbox, id, sender) is not { } s ? Results.Json(new { message = "No such bundle from this token." }, statusCode: 404)
            : Results.Json(new { state = s.State, reason = s.Reason, ahead = s.Ahead })).RequireRateLimiting("status");

        app.MapPost("/api/v1/bundles", async (HttpContext http) =>
        {
            var remote = http.Connection.RemoteIpAddress?.ToString() ?? "?";
            var sender = Sender(http);
            if (sender is null)
            {
                refused.Warning("upload refused from {Remote}: missing, unknown or revoked token", remote);
                return Results.Json(new { message = "Unknown or revoked upload token." }, statusCode: 401);
            }

            IResult Refuse(int status, string message, string why)
            {
                refused.Warning("upload refused from {Remote} with token '{TokenName}': {Why}", remote, sender.Name, why);
                return Results.Json(new { message }, statusCode: status);
            }

            // The first line says what this is and for whom. When that is wrong, the rest isn't even received.
            var (start, header) = await FirstLineAsync(http.Request.Body, http.RequestAborted);
            BundleSerializer.Envelope env;
            try { env = BundleSerializer.Header(new MemoryStream(header)).Envelope; }
            catch (InvalidDataException ex) { return Refuse(400, ex.Message, "malformed bundle"); }
            if (!string.Equals(env.KeyId, expectedKeyId, StringComparison.OrdinalIgnoreCase)) return Refuse(422, $"Bundle is not encrypted to this intake's key ({expectedKeyId}).", "not encrypted to this intake's key");
            if (env.TokenId is null) return Refuse(422, "The bundle is not signed. Gather again with the current rekey-scan and this config.", "bundle not signed");
            if (env.TokenId != BundleSignature.TokenId(sender.Sha256)) return Refuse(422, "The bundle's signature doesn't match this config's token. Gather again with this config.", "bundle signed with another token");

            // Straight to disk, under a name the watcher doesn't look at.
            var tmp = Path.Combine(inbox, $"{Guid.NewGuid()}{BundleQueue.Pending}");
            var turn = false;
            try
            {
                await using (var to = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write))
                {
                    await to.WriteAsync(start, http.RequestAborted);
                    await http.Request.Body.CopyToAsync(to, http.RequestAborted);
                }
                var bytes = new FileInfo(tmp).Length;
                string hash, malformed = "";
                try { hash = (env = BundleSerializer.ReadEnvelope(tmp)).FileHash; }
                catch (InvalidDataException ex)
                {
                    malformed = ex.Message;
                    await using var whole = File.OpenRead(tmp);
                    hash = Core.Sha256Hex.Of(whole);
                }
                var claimed = http.Request.Headers["X-Bundle-Sha256"].ToString();
                if (claimed.Length > 0 && !string.Equals(claimed, hash, StringComparison.OrdinalIgnoreCase)) return Refuse(400, "Body does not match X-Bundle-Sha256; it changed in transit.", "it changed on the way");
                log.Debug("upload from {Remote} with token '{TokenName}': {Bytes} bytes, sha256 {Sha256}", remote, sender.Name, bytes, hash);
                if (malformed.Length > 0) return Refuse(400, malformed, "malformed bundle");
                if (!BundleSignature.Verify(env, sender.Sha256)) return Refuse(422, "The bundle's signature doesn't match this config's token. Gather again with this config.", "wrong signature");

                // Asked here, because the part that decrypts the bundle has no way to DNS in Docker. Only the names in the signed header.
                (string Name, IReadOnlyList<IPAddress> Dns, string? Error)? found = lookup is null || env.CheckIn == true ? null : await Task.Run(() => Arrival.Find(env.Fqdn, env.Host, lookup));

                await oneAtATime.WaitAsync(http.RequestAborted);
                turn = true;
                // Whether it really is that machine is checked when the bundle is decrypted (Intake.IngestFile).
                var machine = Printable(env.Host);
                var name = $"{env.BundleId}.credbundle";
                var held = Path.Combine(inbox, "failed", name);
                var again = IsSame(held, hash); // 'rekey-scan --resend': it was in time when it came first
                if (!again && env.CheckIn != true && DateProblem(env, cfg.TimestampCertificates) is { } wrongDate)
                {
                    refused.Warning("upload refused from {Remote}: bundle for '{Host}' is dated {GatheredAt:u}", remote, machine, env.GatheredAtUtc);
                    return Results.Json(new { message = wrongDate }, statusCode: 422);
                }

                System.Diagnostics.Activity.Current?.With("BundleId", env.BundleId).With("Host", machine).With("TokenName", sender.Name).With("Bytes", bytes);
                if (new[] { "", BundleQueue.Processing, "processed" }.Any(folder => File.Exists(Path.Combine(inbox, folder, name))))
                {
                    log.Audit("Upload").ForContext("Outcome", "AlreadyReceived").Information("bundle {BundleId} from {Remote} (host {Host}, token '{TokenName}') was already here", env.BundleId, remote, machine, sender.Name);
                    return Results.Json(new { message = "Already received.", bundleId = env.BundleId, sha256 = hash }, statusCode: 200);
                }

                using var saving = Spans.Start("save upload").With("Bytes", bytes);
                await File.WriteAllTextAsync(Path.Combine(inbox, name + ".sha256"), $"{hash}  {name}\n", http.RequestAborted);
                new Receipt(hash, Arrival.Seen(http.Connection.RemoteIpAddress)?.ToString(), found?.Name, found?.Dns.Select(a => a.ToString()).ToList(), found?.Error, System.Diagnostics.Activity.Current?.Id).Write(Path.Combine(inbox, name), receiptKey);
                if (again) foreach (var old in BundleQueue.Beside.Select(b => held + b).Append(held + ".error.txt").Append(held)) File.Delete(old); // this one takes its place
                BundleQueue.Add(tmp, Path.Combine(inbox, name));
                log.Audit("Upload").ForContext("Outcome", "Received").Information("received bundle {BundleId} from {Remote} (host {Host}, token '{TokenName}', {Bytes} bytes, sha256 {Sha256Start}…)",
                    env.BundleId, remote, machine, sender.Name, bytes, hash[..16]);
                return Results.Json(new { message = "Received.", bundleId = env.BundleId, sha256 = hash }, statusCode: 202);
            }
            finally
            {
                if (turn) oneAtATime.Release();
                File.Delete(tmp); // still there when it was refused or cut off
            }
        }).RequireRateLimiting("upload");
    }

    private static bool IsSame(string file, string hash)
    {
        try { return File.Exists(file) && BundleSerializer.ReadEnvelope(file).FileHash == hash; }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>What was read from the start of an upload, and the first line of it.</summary>
    private static async Task<(ReadOnlyMemory<byte> Start, byte[] Line)> FirstLineAsync(Stream body, CancellationToken ct)
    {
        var buffer = new byte[BundleSerializer.MostHeader + 1];
        for (var n = 0; ;)
        {
            var read = n == buffer.Length ? 0 : await body.ReadAsync(buffer.AsMemory(n), ct);
            var end = Array.IndexOf(buffer, (byte)'\n', n, read);
            n += read;
            if (end >= 0 || read == 0) return (buffer.AsMemory(0, n), buffer[..(end < 0 ? n : end + 1)]);
        }
    }

    /// <summary>Shown at start-up: everything needed to point gatherers at this intake.</summary>
    private static void PrintConnectionInfo(IntakeConfig cfg, X509Certificate2 cert, string keyId)
    {
        var certHash = cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256).ToLowerInvariant();
        var certNames = cert.Extensions.OfType<X509SubjectAlternativeNameExtension>()
            .SelectMany(e => e.EnumerateDnsNames().Concat(e.EnumerateIPAddresses().Select(i => i.ToString()))).ToList();
        var inContainer = Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";
        var addresses = new List<string>();
        if (!inContainer)
        {
            addresses.Add(Dns.GetHostName());
            try { addresses.Add(Dns.GetHostEntry(Dns.GetHostName()).HostName); } catch (System.Net.Sockets.SocketException) { }
            addresses.AddRange(System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Where(a => !IPAddress.IsLoopback(a.Address) && PrivateNetwork.IsPrivate(a.Address) && a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                .Select(a => a.Address.ToString()));
        }
        var urls = addresses.Concat(certNames.Where(n => n is not ("localhost" or "intake" or "127.0.0.1")))
            .Distinct(StringComparer.OrdinalIgnoreCase).Select(h => $"https://{h}:{cfg.Port}").ToList();

        var lines = new List<string>
        {
            "rekey intake is running, for private networks only (connections from internet addresses are dropped). Gatherers connect with:",
            $"  Port:                {cfg.Port} (HTTPS){(inContainer ? " inside the container; use the published host port" : "")}",
        };
        lines.AddRange(urls.Select((u, i) => (i == 0 ? "  Address:             " : "                       ") + u));
        lines.Add($"  Certificate names:   {string.Join(", ", certNames)} (an address not listed here still works: gatherers pin the fingerprint, not the name)");
        lines.Add($"  Certificate SHA-256: {certHash}");
        lines.Add($"  Bundle key id:       {keyId}");
        var live = UploadToken.Load(cfg.UploadTokensFile).Where(t => t.RevokedAtUtc is null).ToList();
        lines.Add($"  Live upload tokens:  {live.Count}");
        lines.Add("Make a gatherer config (in the deployment folder; adds an upload token):");
        lines.Add($"  rekey gatherer-config --dir <deployment> --name <batch> --url {urls.FirstOrDefault() ?? $"https://<this host>:{cfg.Port}"}");
        lines.Add("Then on each target:");
        lines.Add("  rekey-scan --config <batch>.json [--root <path>]");
        lines.Add($"Bundles can also be copied into {cfg.Inbox} by hand. Press Ctrl+C to stop.");
        foreach (var l in lines) Console.WriteLine(l);
    }
}

internal static class PrivateListener
{
    /// <summary>Drops connections from internet addresses before TLS, so nothing on the internet can talk to this port.</summary>
    public static void OnlyPrivateNetworks(this Microsoft.AspNetCore.Connections.IConnectionBuilder listen, Serilog.ILogger? log = null) =>
        listen.Use(next => async c =>
        {
            var from = (c.RemoteEndPoint as IPEndPoint)?.Address;
            if (PrivateNetwork.IsPrivate(from)) { await next(c); return; }
            log?.Warning("connection dropped: {Remote} is not on a private network", from?.ToString() ?? "unknown address");
            c.Abort();
        });
}
