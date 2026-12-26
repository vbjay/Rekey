using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading.RateLimiting;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Logging;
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
    public static async Task<int> RunAsync(IntakeConfig cfg, Func<string, string> readSecretFile, CancellationToken ct, Action? onDatabaseReady = null,
        bool webGui = false, bool openBrowser = true)
    {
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
        var intake = new Intake(store, () => BundleKeys.LoadPrivate(pem, keyPassword), cfg.StoreSecretValues);

        var secrets = new KnownSecrets().Add(dbKey, keyPassword, tlsPassword);
        if (cfg.Provider != StoreProvider.Sqlite) secrets.AddConnectionString(dbTarget);
        await using var log = SeqLogs.Create("credrem", secrets, cfg.SeqUrl, () => cfg.SeqApiKeyFile is { } f ? readSecretFile(f) : null);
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
                l.UseHttps(cert);
            });
        });
        builder.Services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            o.AddPolicy("upload", ctx => RateLimitPartition.GetFixedWindowLimiter(
                ctx.Connection.RemoteIpAddress?.ToString() ?? "?",
                _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) }));
        });

        var app = builder.Build();
        app.UseRateLimiter();

        app.MapGet("/api/v1/health", () => Results.Text("ok"));

        app.MapPost("/api/v1/bundles", async (HttpContext http) =>
        {
            var remote = http.Connection.RemoteIpAddress?.ToString() ?? "?";
            var auth = http.Request.Headers.Authorization.ToString();
            var token = auth.StartsWith("Bearer ", StringComparison.Ordinal) ? auth[7..].Trim() : "";
            var tokenName = token.Length == 0 ? null : UploadToken.Match(UploadToken.Load(cfg.UploadTokensFile), token);
            if (tokenName is null)
            {
                log.Warning("upload refused from {Remote}: missing, unknown or revoked token", remote);
                return Results.Json(new { message = "Unknown or revoked upload token." }, statusCode: 401);
            }

            using var ms = new MemoryStream();
            await http.Request.Body.CopyToAsync(ms, http.RequestAborted);
            var bytes = ms.ToArray();
            var hash = BundleSerializer.FileHash(bytes);
            var claimed = http.Request.Headers["X-Bundle-Sha256"].ToString();
            if (claimed.Length > 0 && !string.Equals(claimed, hash, StringComparison.OrdinalIgnoreCase))
                return Results.Json(new { message = "Body does not match X-Bundle-Sha256; it changed in transit." }, statusCode: 400);

            BundleSerializer.Envelope env;
            try { env = BundleSerializer.ReadEnvelope(bytes); }
            catch (InvalidDataException ex) { return Results.Json(new { message = ex.Message }, statusCode: 400); }
            if (env.Encryption != BundleSerializer.EncryptionRsaAesGcm || !string.Equals(env.KeyId, expectedKeyId, StringComparison.OrdinalIgnoreCase))
                return Results.Json(new { message = $"Bundle is not encrypted to this intake's key ({expectedKeyId})." }, statusCode: 422);

            var name = $"{env.BundleId}.credbundle";
            var dest = Path.Combine(inbox, name);
            if (File.Exists(dest) || File.Exists(Path.Combine(inbox, "processed", name)))
                return Results.Json(new { message = "Already received.", bundleId = env.BundleId, sha256 = hash }, statusCode: 200);

            // Write under a temporary name, then rename, so the watcher never sees a partial file.
            var tmp = Path.Combine(inbox, $".{name}.{Guid.NewGuid():N}.partial");
            await File.WriteAllBytesAsync(tmp, bytes, http.RequestAborted);
            await File.WriteAllTextAsync(dest + ".sha256", $"{hash}  {name}\n", http.RequestAborted);
            File.Move(tmp, dest);
            File.SetLastWriteTimeUtc(dest, DateTime.UtcNow.AddMinutes(-1)); // complete: let the watcher take it at once
            log.Information("received bundle {BundleId} from {Remote} (host {Host}, token '{TokenName}', {Bytes} bytes, sha256 {Sha256Start}…)",
                env.BundleId, remote, env.Host, tokenName, bytes.Length, hash[..16]);
            return Results.Json(new { message = "Accepted.", bundleId = env.BundleId, sha256 = hash }, statusCode: 202);
        }).RequireRateLimiting("upload");

        PrintConnectionInfo(cfg, cert, expectedKeyId);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        WebApplication? viewerApp = null;
        FindingsViewer? viewer = null;
        CredentialStore? viewerStore = null;
        if (webGui)
        {
            // The viewer gets its own connection so it never waits on an ingest in progress.
            viewerStore = CredentialStore.Open(cfg.Provider, dbTarget, dbKey, createIfMissing: false);
            viewer = new FindingsViewer(viewerStore, log.ForContext(Logs.Area, "viewer"));
            var bind = IPAddress.Parse(cfg.GuiBind);
            var inContainer = Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";
            // Plain HTTP only on loopback (or in a container whose port compose publishes to 127.0.0.1); HTTPS otherwise.
            var tlsForViewer = IPAddress.IsLoopback(bind) || inContainer ? null : cert;
            (viewerApp, var url) = await WebUiHost.StartAsync(viewer, bind, cfg.GuiPort, tlsForViewer, WebUiHost.NewToken(), cts.Token);
            if (inContainer) url = url.Replace($":{cfg.GuiPort}/", $":{Environment.GetEnvironmentVariable("CREDREM_GUI_PUBLISHED_PORT") ?? "<published port>"}/");
            Console.WriteLine("Findings viewer (this link holds a one-time access token; it changes on every start):");
            Console.WriteLine("  " + url);
            if (openBrowser && !inContainer) WebUiHost.TryOpenBrowser(url);
        }
        onDatabaseReady?.Invoke();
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
                .Where(a => !IPAddress.IsLoopback(a.Address) && a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                .Select(a => a.Address.ToString()));
        }
        var urls = addresses.Concat(certNames.Where(n => n is not ("localhost" or "intake" or "127.0.0.1")))
            .Distinct(StringComparer.OrdinalIgnoreCase).Select(h => $"https://{h}:{cfg.Port}").ToList();

        var lines = new List<string>
        {
            "credrem intake is running. Gatherers connect with:",
            $"  Port:                {cfg.Port} (HTTPS){(inContainer ? " inside the container; use the published host port" : "")}",
        };
        lines.AddRange(urls.Select((u, i) => (i == 0 ? "  Address:             " : "                       ") + u));
        lines.Add($"  Certificate names:   {string.Join(", ", certNames)} (an address not listed here still works: gatherers pin the fingerprint, not the name)");
        lines.Add($"  Certificate SHA-256: {certHash}");
        lines.Add($"  Bundle key id:       {keyId}");
        lines.Add($"  Live upload tokens:  {UploadToken.Load(cfg.UploadTokensFile).Count(t => t.RevokedAtUtc is null)}");
        lines.Add("Make a gatherer config (in the deployment folder; adds an upload token):");
        lines.Add($"  credrem gatherer-config --dir <deployment> --name <batch> --url {urls.FirstOrDefault() ?? $"https://<this host>:{cfg.Port}"}");
        lines.Add("Then on each target:");
        lines.Add("  credgather --config <batch>.json [--root <path>]");
        lines.Add($"Bundles can also be copied into {cfg.Inbox} by hand. Press Ctrl+C to stop.");
        foreach (var l in lines) Console.WriteLine(l);
    }
}
