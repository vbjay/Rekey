using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CredRemediation.Core.Transport;

namespace CredRemediation.Store;

/// <summary>
/// HTTPS to the API of a viewer config, to the certificate named there and no other. Antivirus programs open HTTPS connections and put their own certificate in
/// between. That is accepted only on this computer, for a certificate an administrator of it installed, and only after the API has signed a random number with the
/// key of the right certificate. Until then nothing is sent, so the token never reaches anything else that listens on the port.
/// </summary>
public sealed class ApiConnection : IDisposable
{
    public const string ProofPath = "/api/prove";
    private const int ProofNumber = 32, MostProof = 8192;

    private readonly ViewerConfig _config;
    private readonly Func<X509Certificate2, SslPolicyErrors, bool> _knownHere;
    private readonly string _address;

    public HttpClient Http { get; }

    /// <summary>Who opens this connection and reads along, such as an antivirus program. Null: nobody.</summary>
    public string? Wrapper { get; private set; }

    /// <param name="knownHere">Tests: whether this computer's administrator installed what a certificate was made with.</param>
    public ApiConnection(ViewerConfig config, HttpMessageHandler? handler = null, Func<X509Certificate2, SslPolicyErrors, bool>? knownHere = null)
    {
        (_config, _knownHere) = (config, knownHere ?? KnownHere);
        if (!Uri.TryCreate(config.ApiUrl, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || u.UserInfo.Length > 0)
            throw new InvalidDataException("The API address of a viewer config must look like https://127.0.0.1:8445.");
        _address = u.GetLeftPart(UriPartial.Authority);
        // No proxy and no redirects: the token goes nowhere else. ConnectAsync does the encryption, so the handler must not do it again.
        handler ??= new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, ActivityHeadersPropagator = null, ConnectTimeout = TimeSpan.FromSeconds(15), PooledConnectionIdleTimeout = TimeSpan.FromMinutes(1), ConnectCallback = ConnectAsync };
        Http = new HttpClient(handler) { BaseAddress = new UriBuilder(u) { Scheme = Uri.UriSchemeHttp, Port = u.Port }.Uri, Timeout = TimeSpan.FromMinutes(15) }; // building a gatherer, or sending a large project
        Http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", config.Token);
        Http.DefaultRequestHeaders.Add(ApiContract.VersionHeader, ApiContract.Version);
    }

    public string Address => _address;
    public ViewerConfig Config => _config;

    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext c, CancellationToken ct)
    {
        var to = c.DnsEndPoint;
        var plain = (NetworkStream)await PrivateNetwork.ConnectAsync(to, ct);
        SslStream? tls = null;
        try
        {
            var own = plain.Socket.RemoteEndPoint is IPEndPoint { Address: var at } && IPAddress.IsLoopback(at.IsIPv4MappedToIPv6 ? at.MapToIPv4() : at);
            string? wrapper = null, problem = null;
            tls = new SslStream(plain, false, (_, presented, _, errors) =>
            {
                if (presented is null) return false;
                using var cert = X509CertificateLoader.LoadCertificate(presented.GetRawCertData());
                if (Hash(cert) == _config.CertificateSha256.ToLowerInvariant()) return true;
                wrapper = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: true);
                if (own && _knownHere(cert, errors)) return true;
                problem = $"What answers at {_address} has another certificate than this viewer config names (made by \"{Core.PlainText.OneLine(wrapper)}\"), so nothing was sent. Is it the config of this deployment?";
                return false;
            });
            try { await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = to.Host }, ct); }
            catch (System.Security.Authentication.AuthenticationException ex) { throw new ApiException(problem ?? $"No secure connection to {_address}: {ex.Message}", ex); }
            if (wrapper is not null) await CheckProofAsync(tls, to, ct);
            Wrapper = wrapper;
            return tls;
        }
        catch
        {
            if (tls is not null) await tls.DisposeAsync(); else await plain.DisposeAsync();
            throw;
        }
    }

    // ---------------------------------------------------------------- the proof

    private static byte[] ToSign(byte[] number) => [.. "credrem API proof 1\0"u8, .. number];

    /// <summary>The API's answer: its certificate, and the number signed with the certificate's key.</summary>
    public static string Prove(X509Certificate2 cert, string number)
    {
        var bytes = new byte[ProofNumber];
        if (!Convert.TryFromBase64String(number, bytes, out var n) || n != ProofNumber) throw new ArgumentException("Send 32 random bytes as base64.");
        using var key = cert.GetECDsaPrivateKey() ?? throw new InvalidOperationException("The API's certificate has no ECDSA key.");
        return $"{Convert.ToBase64String(cert.RawData)}\n{Convert.ToBase64String(key.SignData(ToSign(bytes), HashAlgorithmName.SHA256))}";
    }

    /// <summary>Asks on this very connection, by hand: an HTTP client could use another one.</summary>
    private async Task CheckProofAsync(Stream tls, DnsEndPoint to, CancellationToken ct)
    {
        var number = RandomNumberGenerator.GetBytes(ProofNumber);
        var text = Convert.ToBase64String(number);
        await tls.WriteAsync(Encoding.ASCII.GetBytes($"POST {ProofPath} HTTP/1.1\r\nHost: {to.Host}:{to.Port}\r\nContent-Length: {text.Length}\r\n\r\n{text}"), ct);
        var buffer = new byte[MostProof];
        var (got, start, length) = (0, -1, 0);
        while (start < 0 || got < start + length)
        {
            var n = got == buffer.Length ? 0 : await tls.ReadAsync(buffer.AsMemory(got), ct);
            if (n == 0) throw Unproven();
            got += n;
            if (start < 0 && buffer.AsSpan(0, got).IndexOf("\r\n\r\n"u8) is >= 0 and var end)
            {
                var head = Encoding.ASCII.GetString(buffer, 0, end).Split("\r\n");
                start = end + 4;
                if (!head[0].StartsWith("HTTP/1.1 200", StringComparison.Ordinal) || head.FirstOrDefault(h => h.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) is not { } l
                    || !int.TryParse(l["Content-Length:".Length..], NumberStyles.AllowLeadingWhite, CultureInfo.InvariantCulture, out length) || start + length > buffer.Length) throw Unproven();
            }
        }
        if (got != start + length || !IsProof(Encoding.ASCII.GetString(buffer, start, length), number)) throw Unproven();
    }

    private bool IsProof(string answer, byte[] number)
    {
        try
        {
            var parts = answer.Split('\n');
            if (parts.Length != 2) return false;
            using var cert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(parts[0]));
            using var key = cert.GetECDsaPublicKey();
            return Hash(cert) == _config.CertificateSha256.ToLowerInvariant() && key is not null && key.VerifyData(ToSign(number), Convert.FromBase64String(parts[1]), HashAlgorithmName.SHA256);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException) { return false; }
    }

    private ApiException Unproven() => new($"What answers at {_address} could not prove that it is the API of this viewer config, so nothing was sent.");

    private static string Hash(X509Certificate2 c) => c.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

    // ---------------------------------------------------------------- what this computer knows

    /// <summary>
    /// Whether Windows, or the Linux system, trusts it; or whether it was made with a root in a certificate store of the whole computer, which takes an administrator
    /// to put there. Avast keeps the root for self-signed certificates in a store of its own, because it isn't to be trusted for websites.
    /// </summary>
    private static bool KnownHere(X509Certificate2 cert, SslPolicyErrors errors)
    {
        if (errors == SslPolicyErrors.None) return true;
        if (!OperatingSystem.IsWindows() || errors != SslPolicyErrors.RemoteCertificateChainErrors) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        foreach (var root in MachineRoots(cert.Issuer)) chain.ChainPolicy.CustomTrustStore.Add(root);
        return chain.ChainPolicy.CustomTrustStore.Count > 0 && chain.Build(cert);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static IEnumerable<X509Certificate2> MachineRoots(string subject)
    {
        using var stores = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\SystemCertificates");
        foreach (var name in stores?.GetSubKeyNames() ?? [])
        {
            if (name.Equals("Disallowed", StringComparison.OrdinalIgnoreCase)) continue;
            using var store = new X509Store(name, StoreLocation.LocalMachine);
            try { store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly); }
            catch (CryptographicException) { continue; }
            foreach (var c in store.Certificates)
                if (c.Subject == subject && c.Issuer == subject && c.Extensions.OfType<X509BasicConstraintsExtension>().Any(e => e.CertificateAuthority)) yield return c;
                else c.Dispose();
        }
    }

    public void Dispose() => Http.Dispose();
}
