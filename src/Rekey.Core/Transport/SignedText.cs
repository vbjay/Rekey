using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Rekey.Core.Transport;

/// <summary>Text with the signature of the deployment's config signing key. Each kind of text has its own name in the signature, so one can't be passed off as another.</summary>
public static class SignedText
{
    private sealed record File(string Content, string Signature);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static string Sign(string kind, string content, ECDsa key) =>
        JsonSerializer.Serialize(new File(content, Convert.ToBase64String(key.SignData(Signed(kind, content), HashAlgorithmName.SHA256))), Json);

    /// <summary>The text and the short id of the key, or null when the signature isn't of this text, this kind and this key.</summary>
    public static (string Content, string KeyId)? Read(string kind, string signed, string publicKeyPem)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(publicKeyPem);
            var f = JsonSerializer.Deserialize<File>(signed, Json);
            return f is { Content: not null, Signature: not null } && key.VerifyData(Signed(kind, f.Content), Convert.FromBase64String(f.Signature), HashAlgorithmName.SHA256)
                ? (f.Content, Sha256Hex.KeyId(key)) : null;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException or CryptographicException) { return null; }
    }

    private static byte[] Signed(string kind, string content) => Encoding.UTF8.GetBytes(kind + "|" + content);
}
