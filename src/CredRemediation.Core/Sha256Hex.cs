using System.Security.Cryptography;

namespace CredRemediation.Core;

/// <summary>SHA-256 as credrem writes it everywhere: lower-case hex.</summary>
public static class Sha256Hex
{
    public static string Of(byte[] content) => Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
    public static string Of(Stream content) => Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

    /// <summary>Short id of a key: the first 16 bytes of the SHA-256 of its public half.</summary>
    public static string KeyId(AsymmetricAlgorithm key) => Of(key.ExportSubjectPublicKeyInfo())[..32];
}
