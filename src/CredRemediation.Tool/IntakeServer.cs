using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Serilog;

namespace CredRemediation.Tool;

/// <summary>
/// 'credrem serve': an HTTPS endpoint that accepts encrypted bundles from gatherers and drops them in the inbox, plus the
/// inbox watcher that ingests them. The HTTP side never touches the database or the private key.
/// </summary>
internal static class IntakeServer
{
    /// <summary>For uploads without a timestamp. credgather uploads as soon as it has gathered, so the time of arrival confirms the bundle's date.</summary>
    private static readonly TimeSpan MaxUploadAge = TimeSpan.FromMinutes(15);

    /// <summary>Why an upload's date can't be right, or null. With a trusted timestamp it doesn't matter when the bundle arrives.</summary>
    internal static string? DateProblem(BundleSerializer.Envelope env, IReadOnlyCollection<string> timestampCertificates)
    {
        var now = DateTimeOffset.UtcNow;
        if (timestampCertificates.Count > 0 && BundleTimestamp.Check(env, timestampCertificates).Stamp is not null) return null;
        return env.GatheredAtUtc <= now + Intake.ClockAllowance && env.GatheredAtUtc >= now - MaxUploadAge ? null
            : $"The bundle is dated {env.GatheredAtUtc:u}, but the intake's clock says {now:u}, and it has no trusted timestamp. Check both clocks, or gather again.";
    }

    internal static string OneLine(string s) => string.Concat(s.Select(c => char.IsControl(c) ? ' ' : c));

    /// <summary>Text from an uploader, safe for one line of a log or terminal.</summary>
    internal static string Printable(string? s) =>
        string.Concat((s ?? "").Take(64).Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '?'));

    private static void CheckGuiPort(IntakeConfig cfg)
    {
        if (cfg.GuiPort == cfg.Port)
            throw new ArgumentException($"The web viewer and the intake can't both use port {cfg.Port}. Give the viewer another one: --gui-port {IntakeConfig.GuiPortBeside(cfg.Port)}, or guiPort in intake.json.");
    }

    /// <param name="openDesktop">Opens the desktop viewer and says so, for the 'gui desktop' command.</param>
    public static async Task<int> RunAsync(IntakeConfig cfg, Func<string, string> readSecretFile, CancellationToken ct, Action? onDatabaseReady = null,
        bool webGui = false, bool openBrowser = true, Deployment? deployment = null, Func<string>? openDesktop = null)
    {
        if (webGui) CheckGuiPort(cfg);
        var dbKey = readSecretFile(cfg.DatabaseKeyFile);
        var keyPassword = readSecretFile(cfg.PrivateKeyPasswordFile);
        var tlsPassword = readSecretFile(cfg.TlsCertificatePasswordFile);
        var expectedKeyId = BundleKeys.KeyId(BundleKeys.LoadPublic(File.ReadAllText(cfg.PublicKey)));
        var cert = X509CertificateLoader.LoadPkcs12FromFile(cfg.TlsCertificate, tlsPassword);
        var inbox = Directory.CreateDirectory(cfg.Inbox).FullName;
        var maxBytes = cfg.MaxBundleMegabytes * 1024L * 1024L;

        var dbTarget = cfg.Database.StartsWith("file:", StringComparison.Ordinal) ? File.ReadAllText(cfg.Database[5..]).Trim()
            : cfg.Database.StartsWith("env:", StringComparison.Ordinal) ? Environment.GetEnvironmentVariable(cfg.Database[4..]) ?? ""
            : cfg.Database;

        // Fail at start-up, not on the first upload, if anything is wrong with the keys or database.
        using var store = CredentialStore.Open(cfg.Provider, dbTarget, dbKey, createIfMissing: true);
        var pem = File.ReadAllText(cfg.PrivateKey);
        BundleKeys.LoadPrivate(pem, keyPassword).Dispose();
        var intake = new Intake(store, () => BundleKeys.LoadPrivate(pem, keyPassword), cfg.StoreSecretValues, () => UploadToken.Load(cfg.UploadTokensFile), cfg.TimestampCertificates);

        var secrets = new KnownSecrets().Add(dbKey, keyPassword, tlsPassword);
        if (cfg.Provider != StoreProvider.Sqlite) secrets.AddConnectionString(dbTarget);
        await using var log = SeqLogs.Create("credrem", secrets, cfg.SeqUrl, () => cfg.SeqApiKeyFile is { } f ? readSecretFile(f) : null, level: cfg.LogLevel, consoleLevel: cfg.ConsoleLogLevel);
        using var spans = WebSpans.Listen(log);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.Logging.AddSerilog(log);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = maxBytes;
            k.Listen(IPAddress.Any, cfg.Port, l =>
            {
                l.Protocols = HttpProtocols.Http1AndHttp2;
                l.OnlyPrivateNetworks(log.ForContext("Outcome", "Refused"));
                l.UseHttps(cert);
            });
        });
        AddLimits(builder.Services);

        var app = builder.Build();
        MapEndpoints(app, cfg, inbox, expectedKeyId, intake.Uploaded, log);

        PrintConnectionInfo(cfg, cert, expectedKeyId);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        WebApplication? viewerApp = null;
        FindingsViewer? viewer = null;
        CredentialStore? viewerStore = null;
        var viewerToken = WebUiHost.NewToken();
        secrets.Add(viewerToken);
        string? viewerUrl = null;
        var inContainer = GathererBuilder.InContainer;
        async Task<string> StartViewerAsync()
        {
            if (viewerUrl is not null) return viewerUrl;
            CheckGuiPort(cfg);
            // The viewer gets its own connection so it never waits on an ingest in progress.
            var ownStore = CredentialStore.Open(cfg.Provider, dbTarget, dbKey, createIfMissing: false);
            var ownViewer = new FindingsViewer(ownStore, log.ForContext(Logs.Area, "viewer"), cfg.Inbox);
            try
            {
                var bind = IPAddress.Parse(cfg.GuiBind);
                // Plain HTTP only on loopback (or in a container whose port compose publishes to 127.0.0.1); HTTPS otherwise.
                var tlsForViewer = IPAddress.IsLoopback(bind) || inContainer ? null : cert;
                (viewerApp, var url) = await WebUiHost.StartAsync(ownViewer, bind, cfg.GuiPort, tlsForViewer, viewerToken, cts.Token,
                    new GathererMaker(deployment, cfg, cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256).ToLowerInvariant()), log);
                if (inContainer) url = url.Replace($":{cfg.GuiPort}/", $":{Environment.GetEnvironmentVariable("CREDREM_GUI_PUBLISHED_PORT") ?? "<published port>"}/");
                (viewer, viewerStore) = (ownViewer, ownStore);
                return viewerUrl = url;
            }
            catch { ownViewer.Dispose(); ownStore.Dispose(); throw; }
        }
        static string LinkText(string url) => $"Findings viewer (this link holds a one-time access token; it changes on every start):\n  {url}";

        if (webGui)
        {
            var url = await StartViewerAsync();
            Console.WriteLine(LinkText(url));
            if (inContainer) ViewerLink.Save(ViewerLink.DefaultFile, url);
            if (openBrowser && !inContainer) WebUiHost.TryOpenBrowser(url);
        }
        else if (inContainer) ViewerLink.Save(ViewerLink.DefaultFile, null);
        onDatabaseReady?.Invoke();
        if (!inContainer && !Console.IsInputRedirected)
        {
            Console.WriteLine("Type ? for commands, such as 'gui' to open the viewer.");
            var commands = new ServeCommands(async () => { var url = await StartViewerAsync(); if (openBrowser) WebUiHost.TryOpenBrowser(url); return LinkText(url); },
                openDesktop ?? (() => "The desktop viewer can't be opened from here."));
            _ = commands.RunAsync(Console.In, Console.Out, cts.Token); // not awaited: it may be waiting for a line that never comes
        }
        var web = app.RunAsync(cts.Token);
        var watcher = intake.WatchAsync(inbox, TimeSpan.FromSeconds(Math.Max(1, cfg.WatchIntervalSeconds)), once: false, autoLink: cfg.AutoLink, log, cts.Token);
        await Task.WhenAny(web, watcher);
        await cts.CancelAsync();
        try { await Task.WhenAll(web, watcher); } catch (OperationCanceledException) { }
        if (viewerApp is not null) { await viewerApp.StopAsync(); await viewerApp.DisposeAsync(); }
        viewer?.Dispose();
        viewerStore?.Dispose();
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
    /// <param name="uploaded">Told the hash of each file accepted here, before the watcher can see the file.</param>
    internal static void MapEndpoints(WebApplication app, IntakeConfig cfg, string inbox, string expectedKeyId, Action<string> uploaded, Serilog.ILogger log)
    {
        var refused = log.ForContext("Outcome", "Refused");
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
            : Results.Json(new { state = s.State, reason = s.Reason })).RequireRateLimiting("status");

        app.MapPost("/api/v1/bundles", async (HttpContext http) =>
        {
            var remote = http.Connection.RemoteIpAddress?.ToString() ?? "?";
            var sender = Sender(http);
            if (sender is null)
            {
                refused.Warning("upload refused from {Remote}: missing, unknown or revoked token", remote);
                return Results.Json(new { message = "Unknown or revoked upload token." }, statusCode: 401);
            }

            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms, http.RequestAborted);
            var bytes = ms.ToArray();
            var hash = BundleSerializer.FileHash(bytes);
            var claimed = http.Request.Headers["X-Bundle-Sha256"].ToString();
            if (claimed.Length > 0 && !string.Equals(claimed, hash, StringComparison.OrdinalIgnoreCase))
                return Results.Json(new { message = "Body does not match X-Bundle-Sha256; it changed in transit." }, statusCode: 400);

            log.Debug("upload from {Remote} with token '{TokenName}': {Bytes} bytes, sha256 {Sha256}", remote, sender.Name, bytes.Length, hash);
            BundleSerializer.Envelope env;
            try { env = BundleSerializer.ReadEnvelope(bytes); }
            catch (InvalidDataException ex) { refused.Warning("upload refused from {Remote}: malformed bundle", remote); return Results.Json(new { message = ex.Message }, statusCode: 400); }
            if (env.Encryption != BundleSerializer.EncryptionRsaAesGcm || !string.Equals(env.KeyId, expectedKeyId, StringComparison.OrdinalIgnoreCase))
                return Results.Json(new { message = $"Bundle is not encrypted to this intake's key ({expectedKeyId})." }, statusCode: 422);

            if (!BundleSignature.Verify(env, sender.Sha256))
            {
                refused.Warning("upload refused from {Remote}: bundle not signed with token '{TokenName}'", remote, sender.Name);
                return Results.Json(new { message = env.Signature is null ? "The bundle is not signed. Gather again with the current credgather and this config."
                    : "The bundle's signature doesn't match this config's token. Gather again with this config." }, statusCode: 422);
            }

            // Whether it really is that machine is checked when the bundle is decrypted (Intake.IngestFile).
            var machine = Printable(env.Host);
            if (DateProblem(env, cfg.TimestampCertificates) is { } wrongDate)
            {
                refused.Warning("upload refused from {Remote}: bundle for '{Host}' is dated {GatheredAt:u}", remote, machine, env.GatheredAtUtc);
                return Results.Json(new { message = wrongDate }, statusCode: 422);
            }

            System.Diagnostics.Activity.Current?.With("BundleId", env.BundleId).With("Host", machine).With("TokenName", sender.Name).With("Bytes", bytes.Length);
            var name = $"{env.BundleId}.credbundle";
            var dest = Path.Combine(inbox, name);
            if (File.Exists(dest) || File.Exists(Path.Combine(inbox, "processed", name)))
                return Results.Json(new { message = "Already received.", bundleId = env.BundleId, sha256 = hash }, statusCode: 200);

            // Write under a temporary name, then rename, so the watcher never sees a partial file.
            var tmp = Path.Combine(inbox, $".{name}.{Guid.NewGuid():N}.partial");
            await File.WriteAllBytesAsync(tmp, bytes, http.RequestAborted);
            await File.WriteAllTextAsync(dest + ".sha256", $"{hash}  {name}\n", http.RequestAborted);
            uploaded(hash);
            File.Move(tmp, dest);
            File.SetLastWriteTimeUtc(dest, DateTime.UtcNow.AddMinutes(-1)); // complete: let the watcher take it at once
            log.ForContext("Outcome", "Received").Information("received bundle {BundleId} from {Remote} (host {Host}, token '{TokenName}', {Bytes} bytes, sha256 {Sha256Start}…)",
                env.BundleId, remote, machine, sender.Name, bytes.Length, hash[..16]);
            return Results.Json(new { message = "Received.", bundleId = env.BundleId, sha256 = hash }, statusCode: 202);
        }).RequireRateLimiting("upload");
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
            "credrem intake is running, for private networks only (connections from internet addresses are dropped). Gatherers connect with:",
            $"  Port:                {cfg.Port} (HTTPS){(inContainer ? " inside the container; use the published host port" : "")}",
        };
        lines.AddRange(urls.Select((u, i) => (i == 0 ? "  Address:             " : "                       ") + u));
        lines.Add($"  Certificate names:   {string.Join(", ", certNames)} (an address not listed here still works: gatherers pin the fingerprint, not the name)");
        lines.Add($"  Certificate SHA-256: {certHash}");
        lines.Add($"  Bundle key id:       {keyId}");
        var live = UploadToken.Load(cfg.UploadTokensFile).Where(t => t.RevokedAtUtc is null).ToList();
        lines.Add($"  Live upload tokens:  {live.Count}");
        lines.Add("Make a gatherer config (in the deployment folder; adds an upload token):");
        lines.Add($"  credrem gatherer-config --dir <deployment> --name <batch> --url {urls.FirstOrDefault() ?? $"https://<this host>:{cfg.Port}"}");
        lines.Add("Then on each target:");
        lines.Add("  credgather --config <batch>.json [--root <path>]");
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
