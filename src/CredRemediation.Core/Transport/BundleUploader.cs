using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using CredRemediation.Core.Bundles;

namespace CredRemediation.Core.Transport;

/// <summary>
/// Sends a bundle to the intake over HTTPS. The intake's certificate is pinned by SHA-256, so the upload goes only to
/// the intake the config was made for, even with a self-signed certificate and even if DNS or a proxy is tampered with.
/// </summary>
public static class BundleUploader
{
    public const string UploadPath = "api/v1/bundles";

    public sealed record UploadResult(bool Ok, int StatusCode, string Message);

    public static HttpClient CreateClient(string pinnedSha256, TimeSpan timeout)
    {
        var pin = pinnedSha256.Replace(":", "").Trim();
        var handler = new SocketsHttpHandler
        {
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                    cert is not null && CryptographicOperations.FixedTimeEquals(
                        Convert.FromHexString(pin), cert.GetCertHash(HashAlgorithmName.SHA256)),
            },
            AllowAutoRedirect = false,
        };
        return new HttpClient(handler) { Timeout = timeout };
    }

    public static async Task<UploadResult> UploadAsync(GathererConfig config, byte[] bundleBytes, string fileName, Serilog.ILogger? log,
        int attempts = 3, CancellationToken ct = default)
    {
        if (config.IntakeUrl is null) throw new InvalidOperationException("The config has no intake URL.");
        using var client = CreateClient(config.ServerCertificateSha256!, TimeSpan.FromMinutes(5));
        var url = new Uri(new Uri(config.IntakeUrl.TrimEnd('/') + "/"), UploadPath);
        var hash = BundleSerializer.FileHash(bundleBytes);

        UploadResult last = new(false, 0, "not attempted");
        for (var attempt = 1; attempt <= attempts; attempt++)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(bundleBytes) };
                req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", config.UploadToken);
                req.Headers.Add("X-Bundle-Sha256", hash);
                req.Headers.Add("X-Bundle-Name", fileName);
                using var resp = await client.SendAsync(req, ct);
                var body = await resp.Content.ReadAsStringAsync(ct);
                last = new UploadResult(resp.IsSuccessStatusCode, (int)resp.StatusCode, Summarize(body));
                // 4xx means the intake refused it (bad token, wrong key...): retrying will not help.
                if (resp.IsSuccessStatusCode || (int)resp.StatusCode is >= 400 and < 500) return last;
            }
            catch (HttpRequestException ex)
            {
                last = new UploadResult(false, 0, ex.InnerException is System.Security.Authentication.AuthenticationException
                    ? "TLS failed: the intake's certificate does not match the pinned fingerprint in the config."
                    : ex.Message);
                if (ex.InnerException is System.Security.Authentication.AuthenticationException) return last;
            }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested)
            {
                last = new UploadResult(false, 0, "timed out");
            }
            if (attempt < attempts)
            {
                log?.Warning("Upload attempt {Attempt} failed ({Error}); retrying.", attempt, last.Message);
                await Task.Delay(TimeSpan.FromSeconds(5 * attempt), ct);
            }
        }
        return last;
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
