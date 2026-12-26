namespace CredRemediation.Core.Detection;

/// <summary>
/// Decides when two settings are the same thing by name. Two secrets with equal values are not the same credential just for that:
/// something around them (login, server or setting name) has to match as well.
/// </summary>
public static class SettingIdentity
{
    // Names so common that unrelated applications use them. On their own they say nothing about which secret it is.
    private static readonly HashSet<string> Generic =
    [
        "password", "passwd", "pwd", "passphrase", "secret", "secretkey", "secretvalue", "clientsecret", "appsecret", "key", "apikey", "accesskey", "accesskeyid",
        "accountkey", "storagekey", "sharedaccesskey", "sastoken", "subscriptionkey", "licensekey", "signingkey", "encryptionkey", "hmackey", "jwtkey", "privatekey",
        "token", "accesstoken", "authtoken", "bearertoken", "refreshtoken", "value", "credential", "credentials", "connectionstring", "default", "defaultconnection",
        "url", "uri", "webhook", "validationkey", "decryptionkey",
    ];

    /// <summary>
    /// The setting's full name in parts: "Stripe:SecretKey" (JSON), "Stripe--SecretKey" (Key Vault) and "Stripe__SecretKey" (environment)
    /// are all [stripe, secretkey]. XML locations are paths through the file, so there the setting's own name is used.
    /// </summary>
    public static string[] Parts(string name, string location)
    {
        var full = location.Contains('/') || location.Contains('@') || location.Length == 0 ? name : location;
        var hash = full.IndexOf('#');
        if (hash > 0) full = full[..hash]; // the part of a connection string, not of the name
        var parts = full.Replace("--", ":").Replace("__", ":").Split(':', '.')
            .Select(SecretHeuristics.NormalizeName).Where(p => p.Length > 0 && !p.All(char.IsAsciiDigit)).ToList();
        if (parts.Count > 1 && parts[0] is "connectionstrings" or "appsettings") parts.RemoveAt(0);
        return parts.Count > 0 ? [.. parts] : [name.Trim().ToLowerInvariant()];
    }

    public static bool IsGeneric(string[] parts) => Generic.Contains(string.Concat(parts));

    /// <summary>Identity of a secret that has no login or server: its setting name, plus the file when the name is too common to mean anything.</summary>
    public static string Key(string name, string location, string filePath)
    {
        var parts = Parts(name, location);
        return $"setting|{string.Concat(parts)}{(IsGeneric(parts) ? "|" + filePath.ToLowerInvariant() : "")}";
    }

    /// <summary>True when the names are equal, or one is the other with a longer prefix (Payments:Stripe:Key and Stripe:Key). Generic names never match.</summary>
    public static bool SameName(string[] a, string[] b)
    {
        var (longer, shorter) = a.Length >= b.Length ? (a, b) : (b, a);
        if (IsGeneric(shorter) || IsGeneric(longer)) return false;
        var target = string.Concat(shorter);
        return Enumerable.Range(0, longer.Length).Any(i => string.Concat(longer[i..]) == target);
    }
}
