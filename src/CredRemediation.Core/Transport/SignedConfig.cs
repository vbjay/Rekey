using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CredRemediation.Core.Transport;

/// <summary>
/// A gatherer config signed by the deployment, for a credgather.exe with its config built in. credgather checks it against the public key built in
/// beside it and refuses to run if anything in the config was changed. The key's id comes from 'credrem setup' and stays the same when credgather
/// is rebuilt, so it can be compared on every server. It doesn't prove the program is unmodified: a rebuilt fake could print any id.
/// </summary>
public static class SignedConfig
{
    public const string ConfigResource = "credgather.config", KeyResource = "credgather.config-key";
    private sealed record File(string Config, string Signature);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    public static string Sign(string configJson, ECDsa key) =>
        JsonSerializer.Serialize(new File(configJson, Convert.ToBase64String(key.SignData(Signed(configJson), HashAlgorithmName.SHA256))), Json);

    /// <summary>The config, and the short id of the key that signed it. Throws <see cref="CryptographicException"/> when it was changed.</summary>
    public static (GathererConfig Config, string KeyId) Read(string signedJson, string publicKeyPem)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(publicKeyPem);
            var f = JsonSerializer.Deserialize<File>(signedJson, Json);
            if (f is { Config: not null, Signature: not null } && key.VerifyData(Signed(f.Config), Convert.FromBase64String(f.Signature), HashAlgorithmName.SHA256))
                return (GathererConfig.Parse(f.Config, "The built-in config"), KeyId(key));
        }
        catch (Exception ex) when (ex is JsonException or FormatException or ArgumentException or CryptographicException) { }
        throw new CryptographicException("The built-in config was changed: its signature is not valid.");
    }

    public static string KeyId(ECDsa key) => Convert.ToHexString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()).AsSpan(0, 16)).ToLowerInvariant();

    private static byte[] Signed(string configJson) => Encoding.UTF8.GetBytes("credgather-config-1|" + configJson);
}
