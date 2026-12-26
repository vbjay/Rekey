using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Transport;

namespace CredRemediation.Core.Bundles;

/// <summary>
/// RFC 3161 timestamps: a time server signs a hash of the finished bundle together with its own clock, so the date holds even when the bundle
/// is carried by hand. It shows that the bundle existed at that time, so it can't be backdated or dated ahead. It doesn't show when the files
/// inside were read, so a second one is taken for the bundle's id before reading starts and kept inside the bundle. The bundle was then made
/// between the two times. A changed gatherer could still put in files it read earlier.
/// The server sees only hashes, and like everything else it must be on a private network.
/// </summary>
public static class BundleTimestamp
{
    public sealed record Stamp(DateTimeOffset Time, string CertificateSha256, string CertificateName, DateTimeOffset CertificateExpires);

    /// <summary>Returns the bundle with a timestamp added. Sign first: the timestamp covers the signature too.</summary>
    public static async Task<(byte[] Bundle, Stamp Stamp)> AddAsync(byte[] bundle, string url, CancellationToken ct = default)
    {
        var env = BundleSerializer.ReadEnvelope(bundle);
        var hash = HashOf(env);
        var token = await RequestAsync(url, hash, ct);
        return (BundleSerializer.Serialize(env with { Timestamp = Convert.ToBase64String(token) }), Read(token, hash));
    }

    /// <summary>Taken before the first file is read. Belongs to one bundle id, so it can't be used for another bundle.</summary>
    public static async Task<(string Timestamp, Stamp Stamp)> StartAsync(Guid bundleId, string url, CancellationToken ct = default)
    {
        var hash = StartHash(bundleId);
        var token = await RequestAsync(url, hash, ct);
        return (Convert.ToBase64String(token), Read(token, hash));
    }

    /// <summary>When reading started according to a trusted time server, or why that isn't known.</summary>
    public static (Stamp? Stamp, string? Problem) CheckStart(Models.GatherBundle bundle, DateTimeOffset finished, IReadOnlyCollection<string> trustedCertificates)
    {
        var (stamp, problem) = Check(bundle.StartTimestamp, StartHash(bundle.BundleId), trustedCertificates);
        if (problem is not null) return (null, problem + " for when reading started");
        return stamp!.Time > finished.AddMinutes(1) ? (null, "its timestamps say reading started after it finished") : (stamp, null); // servers may round to whole seconds
    }

    private static byte[] StartHash(Guid bundleId) => SHA256.HashData(System.Text.Encoding.UTF8.GetBytes($"credrem-start-1|{bundleId}"));

    /// <summary>Asks for a timestamp on random data, to see which certificate the server signs with.</summary>
    public static async Task<Stamp> ProbeAsync(string url, CancellationToken ct = default)
    {
        var hash = RandomNumberGenerator.GetBytes(32);
        return Read(await RequestAsync(url, hash, ct), hash);
    }

    /// <summary>When a trusted time server saw the bundle, or why that isn't known. This time replaces the bundle's own date, which could be wrong or invented.</summary>
    public static (Stamp? Stamp, string? Problem) Check(BundleSerializer.Envelope env, IReadOnlyCollection<string> trustedCertificates) =>
        Check(env.Timestamp, HashOf(env), trustedCertificates);

    private static (Stamp? Stamp, string? Problem) Check(string? timestamp, byte[] hash, IReadOnlyCollection<string> trustedCertificates)
    {
        if (string.IsNullOrEmpty(timestamp)) return (null, "it has no timestamp");
        Stamp s;
        try { s = Read(Convert.FromBase64String(timestamp), hash); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { return (null, "its timestamp is not valid for this bundle"); }
        return trustedCertificates.Contains(s.CertificateSha256, StringComparer.OrdinalIgnoreCase) ? (s, null)
            : (null, "its timestamp comes from a time server this intake doesn't trust");
    }

    private static byte[] HashOf(BundleSerializer.Envelope env) => SHA256.HashData(BundleSignature.Contents(env, "credrem-timestamp-1", env.Signature));

    /// <summary>Checks the timestamp's own signature, that it is for this hash, and that its certificate is meant for timestamps and was valid then.</summary>
    private static Stamp Read(byte[] token, byte[] hash)
    {
        if (!Rfc3161TimestampToken.TryDecode(token, out var t, out var used) || used != token.Length) throw new CryptographicException("Not a timestamp.");
        if (!t.VerifySignatureForHash(hash, HashAlgorithmName.SHA256, out var cert) || cert is null) throw new CryptographicException("The timestamp does not match.");
        return new Stamp(t.TokenInfo.Timestamp, cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(), cert.Subject, cert.NotAfter.ToUniversalTime());
    }

    private static async Task<byte[]> RequestAsync(string url, byte[] hash, CancellationToken ct)
    {
        using var span = Spans.Start("ask time server", System.Diagnostics.ActivityKind.Client);
        var request = Rfc3161TimestampRequest.CreateFromHash(hash, HashAlgorithmName.SHA256, nonce: RandomNumberGenerator.GetBytes(16), requestSignerCertificates: true);
        // Plain http is normal here: the answer is signed, and the intake checks by whom.
        using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, ConnectCallback = (c, x) => PrivateNetwork.ConnectAsync(c.DnsEndPoint, x) })
        {
            Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = 1 << 20,
        };
        using var content = new ByteArrayContent(request.Encode());
        content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");
        try
        {
            using var response = await client.PostAsync(url, content, ct);
            response.EnsureSuccessStatusCode();
            return request.ProcessResponse(await response.Content.ReadAsByteArrayAsync(ct), out _).AsSignedCms().Encode();
        }
        catch (HttpRequestException ex) when (ex.InnerException is InternetAddressException refused) { throw refused; }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new IOException("The time server did not answer in time."); }
    }

    public static string CheckUrl(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && (u.Scheme is "http" or "https") ? url : throw new ArgumentException("The time server address must start with http:// or https://.");
}
