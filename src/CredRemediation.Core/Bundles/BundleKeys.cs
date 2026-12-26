using System.Security.Cryptography;

namespace CredRemediation.Core.Bundles;

/// <summary>RSA key pair used to encrypt gatherer bundles. The gatherer only ever gets the public key.</summary>
public static class BundleKeys
{
    public const int KeySizeBits = 4096;

    public sealed record KeyPairPem(string PublicKeyPem, string PrivateKeyPem, string KeyId);

    /// <summary>Creates a new key pair. When <paramref name="privateKeyPassword"/> is given the private key PEM is encrypted with it (PKCS#8, AES-256, PBKDF2-SHA256).</summary>
    public static KeyPairPem Generate(string? privateKeyPassword)
    {
        using var rsa = RSA.Create(KeySizeBits);
        var pub = rsa.ExportSubjectPublicKeyInfoPem();
        var priv = string.IsNullOrEmpty(privateKeyPassword)
            ? rsa.ExportPkcs8PrivateKeyPem()
            : rsa.ExportEncryptedPkcs8PrivateKeyPem(privateKeyPassword.AsSpan(),
                new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000));
        return new KeyPairPem(pub, priv, KeyId(rsa));
    }

    public static RSA LoadPublic(string pem)
    {
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return rsa;
    }

    public static RSA LoadPrivate(string pem, string? password)
    {
        var rsa = RSA.Create();
        if (pem.Contains("ENCRYPTED PRIVATE KEY", StringComparison.Ordinal))
        {
            if (string.IsNullOrEmpty(password))
                throw new CryptographicException("The private key is password protected; supply its password.");
            rsa.ImportFromEncryptedPem(pem, password);
        }
        else
        {
            rsa.ImportFromPem(pem);
        }
        return rsa;
    }

    /// <summary>Short id of a key (first 16 bytes of SHA-256 over the public key), written into bundles so the right private key can be picked.</summary>
    public static string KeyId(RSA rsa) => Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()).AsSpan(0, 16)).ToLowerInvariant();
}
