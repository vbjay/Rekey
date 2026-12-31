using System.Security.Cryptography;

namespace Rekey.Core.Transport;

/// <summary>
/// A gatherer config signed by the deployment, for a rekey-scan.exe with its config built in. rekey-scan checks it against the public key built in
/// beside it and refuses to run if anything in the config was changed. The key's id comes from 'rekey setup' and stays the same when rekey-scan
/// is rebuilt, so it can be compared on every server. It doesn't prove the program is unmodified: a rebuilt fake could print any id.
/// </summary>
public static class SignedConfig
{
    public const string ConfigResource = "rekey-scan.config", KeyResource = "rekey-scan.config-key";
    private const string Kind = "rekey-scan-config-1";

    public static string Sign(string configJson, ECDsa key) => SignedText.Sign(Kind, configJson, key);

    /// <summary>The config, and the short id of the key that signed it. Throws <see cref="CryptographicException"/> when it was changed.</summary>
    public static (GathererConfig Config, string KeyId) Read(string signedJson, string publicKeyPem)
    {
        try { if (SignedText.Read(Kind, signedJson, publicKeyPem) is { } f) return (GathererConfig.Parse(f.Content, "The built-in config"), f.KeyId); }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or FormatException or ArgumentException) { }
        throw new CryptographicException("The built-in config was changed: its signature is not valid.");
    }

    public static string KeyId(ECDsa key) => Sha256Hex.KeyId(key);
}
