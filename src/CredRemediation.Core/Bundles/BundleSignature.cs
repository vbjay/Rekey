using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CredRemediation.Core.Bundles;

/// <summary>
/// Shows that a bundle was made with a gatherer config this intake issued, however the file got here. The key is the SHA-256 of the upload
/// token: the gatherer computes it, and it is all the intake stores. The signature covers the whole encrypted file, and so the machine
/// fingerprint inside. The fingerprint itself doesn't use the token: a computer must stay the same computer when it gets a new one.
/// </summary>
public static class BundleSignature
{
    /// <summary>What the intake stores for a token, in upload-tokens.json. Anyone who can read it can sign, so that file is locked like the keys.</summary>
    public static string TokenHash(string token) => Hex(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    /// <summary>Names the token in the bundle header without giving away the token or its hash.</summary>
    public static string TokenId(string tokenHash) => Hex(SHA256.HashData(Encoding.UTF8.GetBytes("credrem-token-id|" + tokenHash.ToLowerInvariant())))[..32];

    public static BundleSerializer.Envelope Sign(BundleSerializer.Envelope env, string token)
    {
        var hash = TokenHash(token);
        return env with { TokenId = TokenId(hash), Signature = Convert.ToBase64String(Compute(env, hash)) };
    }

    public static bool Verify(BundleSerializer.Envelope env, string tokenHash)
    {
        if (env.TokenId != TokenId(tokenHash) || env.Signature is null || env.ContentHash is null) return false;
        var given = new byte[32];
        return Convert.TryFromBase64String(env.Signature, given, out var n) && n == 32 && CryptographicOperations.FixedTimeEquals(given, Compute(env, tokenHash));
    }

    private static byte[] Compute(BundleSerializer.Envelope e, string tokenHash) =>
        HMACSHA256.HashData(Convert.FromHexString(tokenHash), Contents(e, "credrem-signature-2", null));

    /// <summary>Stands for the whole file: the hash covers its header, with the token's id, and all of its contents.</summary>
    internal static byte[] Contents(BundleSerializer.Envelope e, string purpose, string? signature) =>
        JsonSerializer.SerializeToUtf8Bytes(new[] { purpose, e.ContentHash ?? throw new InvalidOperationException("Only the header of this bundle was read."), signature });

    private static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();
}
