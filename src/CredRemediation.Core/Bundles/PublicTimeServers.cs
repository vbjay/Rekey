using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CredRemediation.Core.Bundles;

/// <summary>
/// Well-known free time servers, for networks without one of their own, used by new deployments unless setup gets --no-timestamp or 'credrem timestamp' sets another or none.
/// They are the only internet addresses credrem can use, and they get hashes and nothing else. Uploads, logs and viewers stay on the private network.
/// </summary>
public static class PublicTimeServers
{
    /// <summary>Stands in the configs for these servers, in place of an address and in place of a certificate.</summary>
    public const string Setting = "public";

    /// <summary>
    /// Asked in this order until one answers. Plain http is usual here, as the answer is signed. Windows, Ubuntu and the intake image trust the
    /// authorities behind all of them; Microsoft's server is not here because Linux doesn't.
    /// </summary>
    public static readonly IReadOnlyList<(string Name, string Url)> Servers =
    [
        ("DigiCert", "http://timestamp.digicert.com"),
        ("GlobalSign", "http://timestamp.globalsign.com/tsa/r6advanced1"),
        ("Sectigo", "http://timestamp.sectigo.com"),
    ];

    /// <summary>
    /// Whether an authority this computer trusts issued the certificate for signing timestamps. The certificates themselves change every year
    /// and differ between the machines behind one address, so keeping one of them would stop working. Asks nobody.
    /// </summary>
    internal static bool Trusts(X509Certificate2 certificate, X509Certificate2Collection others, DateTimeOffset at)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.ExtraStore.AddRange(others);
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.8")); // timestamps
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = at.UtcDateTime;
        try { return chain.Build(certificate); }
        finally { foreach (var e in chain.ChainElements) e.Certificate.Dispose(); }
    }
}
