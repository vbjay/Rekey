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
/// The server sees only hashes, and like everything else it must be on a private network, except <see cref="PublicTimeServers"/> when they were chosen.
/// </summary>
public static class BundleTimestamp
{
    public sealed record Stamp(DateTimeOffset Time, string CertificateSha256, string CertificateName, DateTimeOffset CertificateExpires)
    {
        /// <summary>An authority this computer trusts vouches for the certificate: enough for one of the <see cref="PublicTimeServers"/>.</summary>
        public bool PubliclyTrusted { get; init; }
    }

    /// <summary>Adds a timestamp to a finished bundle. It covers the signature too. Without an answer the bundle stays as it is.</summary>
    public static async Task<Stamp> AddAsync(Stream bundle, string url, CancellationToken ct = default)
    {
        bundle.Position = 0;
        var env = BundleSerializer.ReadEnvelope(bundle);
        var hash = HashOf(env);
        var token = await RequestAsync(url, hash, ct);
        var stamp = Read(token, hash);
        bundle.SetLength(env.ContentLength);
        bundle.Position = env.ContentLength;
        BundleSerializer.WriteSeal(bundle, env with { Timestamp = Convert.ToBase64String(token) });
        await bundle.FlushAsync(ct);
        return stamp;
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
        return trustedCertificates.Contains(s.CertificateSha256, StringComparer.OrdinalIgnoreCase)
            || s.PubliclyTrusted && trustedCertificates.Contains(PublicTimeServers.Setting) ? (s, null)
            : (null, "its timestamp comes from a time server this intake doesn't trust");
    }

    private static byte[] HashOf(BundleSerializer.Envelope env) => SHA256.HashData(BundleSignature.Contents(env, "credrem-timestamp-2", env.Signature));

    /// <summary>Checks the timestamp's own signature, that it is for this hash, and that its certificate is meant for timestamps and was valid then.</summary>
    private static Stamp Read(byte[] token, byte[] hash)
    {
        if (!Rfc3161TimestampToken.TryDecode(token, out var t, out var used) || used != token.Length) throw new CryptographicException("Not a timestamp.");
        if (!t.VerifySignatureForHash(hash, HashAlgorithmName.SHA256, out var cert) || cert is null) throw new CryptographicException("The timestamp does not match.");
        return new Stamp(t.TokenInfo.Timestamp, cert.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant(), cert.Subject, cert.NotAfter.ToUniversalTime())
        {
            PubliclyTrusted = PublicTimeServers.Trusts(cert, t.AsSignedCms().Certificates, t.TokenInfo.Timestamp),
        };
    }

    /// <summary>Which of the public servers answer, and whether this computer trusts them.</summary>
    public static async Task<List<(string Name, Stamp? Stamp, string? Problem)>> ProbePublicAsync(CancellationToken ct = default)
    {
        var result = new List<(string, Stamp?, string?)>();
        foreach (var (name, url) in PublicTimeServers.Servers)
        {
            var hash = RandomNumberGenerator.GetBytes(32);
            try { result.Add((name, Read(await AskAsync(url, hash, isPublic: true, ct), hash), null)); }
            catch (Exception ex) when (ex is IOException or HttpRequestException or CryptographicException) { result.Add((name, null, ex.GetBaseException().Message)); }
        }
        return result;
    }

    private static async Task<byte[]> RequestAsync(string url, byte[] hash, CancellationToken ct) =>
        url == PublicTimeServers.Setting ? await FirstAsync(PublicTimeServers.Servers, u => AskAsync(u, hash, isPublic: true, ct)) : await AskAsync(url, hash, isPublic: false, ct);

    /// <summary>The first answer, or why none of them gave one.</summary>
    internal static async Task<byte[]> FirstAsync(IReadOnlyList<(string Name, string Url)> servers, Func<string, Task<byte[]>> ask)
    {
        var problems = new List<string>();
        foreach (var (name, url) in servers)
        {
            try { return await ask(url); }
            catch (Exception ex) when (ex is IOException or HttpRequestException or CryptographicException) { problems.Add($"{name}: {ex.GetBaseException().Message}"); }
        }
        throw new IOException(string.Join(" ", problems));
    }

    private static async Task<byte[]> AskAsync(string url, byte[] hash, bool isPublic, CancellationToken ct)
    {
        using var span = Spans.Start("ask time server", System.Diagnostics.ActivityKind.Client);
        var request = Rfc3161TimestampRequest.CreateFromHash(hash, HashAlgorithmName.SHA256, nonce: RandomNumberGenerator.GetBytes(16), requestSignerCertificates: true);
        // Plain http is normal here: the answer is signed, and the intake checks by whom.
        var handler = PrivateNetwork.CreateHandler();
        if (isPublic)
        {
            handler.ConnectTimeout = TimeSpan.FromSeconds(3); // a scanned computer without internet access shouldn't wait long
            handler.ConnectCallback = null; // still without redirects or a proxy
            handler.ActivityHeadersPropagator = null; // an outsider gets no trace ids
        }
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(isPublic ? 8 : 20), // there are others to try
            MaxResponseContentBufferSize = 1 << 20,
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
