using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// What the part that takes uploads tells the part that loads them, in a file beside the bundle: that it checked the sender's token, when the bundle's date was still sure,
/// and what it saw on the network. In Docker those are two containers, which share the inbox and a key. So a bundle that someone copied into the inbox can't claim to be an upload.
/// </summary>
/// <param name="Sha256">Of the whole bundle: a receipt is worth nothing beside another file.</param>
/// <param name="From">The sender's address. Null when something in between hides it.</param>
/// <param name="Name">What was looked up in DNS. Null: nothing was.</param>
/// <param name="Trace">Loading the bundle shows up under its upload in Seq.</param>
internal sealed record Receipt(string Sha256, string? From = null, string? Name = null, IReadOnlyList<string>? Dns = null, string? DnsError = null, string? Trace = null)
{
    private sealed record Signed(string Receipt, string Mac);

    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);

    /// <summary>The key of the deployment.</summary>
    public static byte[] KeyOf(string secret) => SHA256.HashData(Encoding.UTF8.GetBytes(secret));

    public static string FileOf(string bundle) => bundle + BundleQueue.Receipt;

    public void Write(string bundle, byte[] key)
    {
        var text = JsonSerializer.Serialize(this, IntakeConfig.Json);
        File.WriteAllText(FileOf(bundle), JsonSerializer.Serialize(new Signed(text, Convert.ToBase64String(MacOf(text, key))), IntakeConfig.Json));
    }

    /// <summary>The receipt of this very bundle, or null.</summary>
    public static Receipt? Read(string bundle, string sha256, byte[]? key) =>
        Read(bundle, key) is { } r && r.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase) ? r : null;

    /// <summary>The receipt that is beside a bundle. Whether it is of this bundle wasn't checked, so this is only for the log.</summary>
    public static Receipt? Read(string bundle, byte[]? key)
    {
        if (key is null || !File.Exists(FileOf(bundle))) return null;
        try
        {
            if (JsonSerializer.Deserialize<Signed>(File.ReadAllText(FileOf(bundle)), IntakeConfig.Json) is not { Receipt: not null, Mac: not null } s) return null;
            if (!CryptographicOperations.FixedTimeEquals(MacOf(s.Receipt, key), Convert.FromBase64String(s.Mac))) return null;
            return JsonSerializer.Deserialize<Receipt>(s.Receipt, IntakeConfig.Json);
        }
        catch (Exception ex) when (ex is JsonException or FormatException or IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Answers with what was found when the bundle arrived.</summary>
    public IReadOnlyList<IPAddress> Answer(string name) =>
        !name.Equals(Name, StringComparison.OrdinalIgnoreCase) ? throw new ArgumentException("another name was looked up when it arrived")
        : Dns is { Count: > 0 } found ? [.. found.Select(IPAddress.Parse)] : throw new ArgumentException(DnsError ?? "DNS has no address for it");

    private static byte[] MacOf(string text, byte[] key) => HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("rekey-upload-receipt-1|" + text));
}
