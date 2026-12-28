using System.Net;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Logging;

namespace CredRemediation.Core.Transport;

/// <summary>What the intake says became of an uploaded bundle.</summary>
public static class BundleState
{
    public const string Pending = "pending", Loaded = "loaded", Held = "held";
}

/// <summary>
/// Sends a bundle to the intake over HTTPS. The intake's certificate is pinned by SHA-256, so the upload goes only to
/// the intake the config was made for, even with a self-signed certificate and even if DNS or a proxy is tampered with.
/// </summary>
public static class BundleUploader
{
    public const string UploadPath = "api/v1/bundles";
    private const int MostWaits = 20; // five minutes

    public sealed record UploadResult(bool Ok, int StatusCode, string Message);

    /// <summary>The intake signs its own certificate. One from another issuer means something in between opens the traffic, often antivirus on this computer.</summary>
    internal static string WrongCertificate(string? subject, string? issuer) =>
        "the certificate does not match the intake's fingerprint in the config, so nothing was sent." + (issuer is null || issuer == subject ? ""
            : $" It was issued by \"{PlainText.OneLine(issuer.Length > 200 ? issuer[..200] : issuer)}\", not by the intake: something on the way, such as antivirus that scans HTTPS, is opening the connection. Exclude the intake's address there.");

    public static HttpClient CreateClient(string pinnedSha256, TimeSpan timeout)
    {
        var pin = pinnedSha256.Replace(":", "").Trim();
        var handler = PrivateNetwork.CreateHandler();
        handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, _, _) =>
            cert is not null && CryptographicOperations.FixedTimeEquals(Convert.FromHexString(pin), cert.GetCertHash(HashAlgorithmName.SHA256))
                ? true : throw new AuthenticationException(WrongCertificate(cert?.Subject, cert?.Issuer));
        return new HttpClient(handler) { Timeout = timeout };
    }

    /// <summary>Sends the file straight from disk.</summary>
    public static Task<UploadResult> UploadAsync(GathererConfig config, string file, Serilog.ILogger? log, CancellationToken ct = default) =>
        UploadAsync(config, () => File.OpenRead(file), Path.GetFileName(file), log, 3, ct, null, null);

    internal static Task<UploadResult> UploadAsync(GathererConfig config, byte[] bundle, string fileName, Serilog.ILogger? log,
        int attempts = 3, CancellationToken ct = default, HttpClient? http = null, TimeSpan? retryAfter = null) =>
        UploadAsync(config, () => new MemoryStream(bundle, writable: false), fileName, log, attempts, ct, http, retryAfter);

    private static async Task<UploadResult> UploadAsync(GathererConfig config, Func<Stream> open, string fileName, Serilog.ILogger? log,
        int attempts, CancellationToken ct, HttpClient? http, TimeSpan? retryAfter)
    {
        using var span = Logging.Spans.Start("send bundle", System.Diagnostics.ActivityKind.Client);
        var result = await SendAsync(config, open, fileName, log, attempts, ct, http, retryAfter);
        span.With("StatusCode", result.StatusCode);
        if (!result.Ok) span.Fail("not accepted");
        return result;
    }

    private static async Task<UploadResult> SendAsync(GathererConfig config, Func<Stream> open, string fileName, Serilog.ILogger? log,
        int attempts, CancellationToken ct, HttpClient? http, TimeSpan? retryAfter)
    {
        if (config.IntakeUrl is null) throw new InvalidOperationException("The config has no intake URL.");
        using var own = http is null ? CreateClient(config.ServerCertificateSha256!, TimeSpan.FromMinutes(5)) : null;
        var client = http ?? own!; // tests pass one that answers without a network
        var url = new Uri(new Uri(config.IntakeUrl.TrimEnd('/') + "/"), UploadPath);
        string hash;
        long bytes;
        await using (var file = open()) (hash, bytes) = (Convert.ToHexStringLower(await SHA256.HashDataAsync(file, ct)), file.Length);
        System.Diagnostics.Activity.Current?.With("Bytes", bytes);

        UploadResult last = new(false, 0, "not attempted");
        var waits = 0;
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            log?.Debug("Sending {Bytes} bytes to {Url}, attempt {Attempt} of {MaxAttempts}", bytes, url, attempt, attempts);
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new StreamContent(open()) };
                req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.UploadToken);
                req.Headers.Add("X-Bundle-Sha256", hash);
                req.Headers.Add("X-Bundle-Name", fileName);
                using var resp = await client.SendAsync(req, ct);
                var body = await resp.Content.ReadAsStringAsync(ct);
                last = new UploadResult(resp.IsSuccessStatusCode, (int)resp.StatusCode, Summarize(body));
                log?.Debug("The intake answered {StatusCode}: {Answer}", last.StatusCode, last.Message);
                // Many computers behind one address, or a script with many runs: the intake takes only so many a minute.
                if (resp.StatusCode == HttpStatusCode.TooManyRequests && waits++ < MostWaits)
                {
                    log?.Warning("The intake is getting many uploads from this address; waiting for a turn.");
                    await Task.Delay((retryAfter ?? TimeSpan.FromSeconds(15)) + TimeSpan.FromMilliseconds(Random.Shared.Next(1000)), ct);
                    attempt--;
                    continue;
                }
                // Any other 4xx means the intake refused it (bad token, wrong key...): retrying will not help.
                if (resp.IsSuccessStatusCode || (int)resp.StatusCode is >= 400 and < 500) return last;
            }
            catch (HttpRequestException ex) when (ex.InnerException is InternetAddressException refused)
            {
                return new UploadResult(false, 0, refused.Message);
            }
            catch (HttpRequestException ex)
            {
                last = new UploadResult(false, 0, ex.InnerException is AuthenticationException tls
                    ? "TLS failed: " + (tls.InnerException as AuthenticationException ?? tls).Message : ex.Message);
                if (ex.InnerException is AuthenticationException) return last;
            }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested)
            {
                last = new UploadResult(false, 0, "timed out");
            }
            if (attempt < attempts)
            {
                log?.Warning("Upload attempt {Attempt} failed ({Error}); retrying.", attempt, last.Message);
                await Task.Delay((retryAfter ?? TimeSpan.FromSeconds(5)) * attempt, ct);
            }
        }
        return last;
    }

    /// <summary>Asks the intake until it has checked the bundle. State is null when it can't say (an older intake, or no connection), and still pending when the time is up. Waits longer while bundles ahead of it in the queue are being loaded.</summary>
    public static async Task<(string? State, string? Reason)> WaitForResultAsync(GathererConfig config, Guid bundleId, TimeSpan wait, CancellationToken ct = default)
    {
        using var client = CreateClient(config.ServerCertificateSha256!, TimeSpan.FromSeconds(10));
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", config.UploadToken);
        var url = new Uri(new Uri(config.IntakeUrl!.TrimEnd('/') + "/"), $"{UploadPath}/{bundleId}");
        string? state = null;
        int? ahead = null;
        var last = DateTime.UtcNow + wait * 20;
        for (var until = DateTime.UtcNow + wait; ; await Task.Delay(TimeSpan.FromSeconds(2), ct))
        {
            try
            {
                using var resp = await client.GetAsync(url, ct);
                if (resp.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
                    state = doc.RootElement.GetProperty("state").GetString();
                    if (state != BundleState.Pending) return (state, doc.RootElement.TryGetProperty("reason", out var r) ? r.GetString() : null);
                    if (doc.RootElement.TryGetProperty("ahead", out var a) && a.TryGetInt32(out var n) && n != ahead)
                    {
                        if (ahead is not null) until = DateTime.UtcNow + wait < last ? DateTime.UtcNow + wait : last; // the queue moves
                        ahead = n;
                    }
                }
                else if (resp.StatusCode != HttpStatusCode.TooManyRequests && (int)resp.StatusCode < 500) return (null, null);
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or KeyNotFoundException or InvalidOperationException || ex is TaskCanceledException && !ct.IsCancellationRequested) { }
            if (DateTime.UtcNow >= until) return (state, ahead > 0 ? $"{ahead} other bundle(s) are ahead of it in the queue." : null);
        }
    }

    private static string Summarize(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("message", out var m)) return m.GetString() ?? body;
        }
        catch (JsonException) { }
        return body.Length > 300 ? body[..300] : body;
    }
}
