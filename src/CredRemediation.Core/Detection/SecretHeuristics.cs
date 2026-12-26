using System.Text.RegularExpressions;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Detection;

/// <summary>Shared rules for deciding whether a setting name or value looks like a secret. Analyzers should reuse these.</summary>
public static partial class SecretHeuristics
{
    // Matched against the normalized key name (lower-case, separators removed).
    private static readonly (string Token, CredentialKind Kind)[] NameRules =
    [
        ("connectionstring", CredentialKind.ConnectionStringPassword),
        ("clientsecret", CredentialKind.ClientSecret),
        ("appsecret", CredentialKind.ClientSecret),
        ("privatekey", CredentialKind.PrivateKey),
        ("accountkey", CredentialKind.StorageAccountKey),
        ("storagekey", CredentialKind.StorageAccountKey),
        ("sharedaccesskey", CredentialKind.SharedAccessKey),
        ("sastoken", CredentialKind.SharedAccessKey),
        ("accesskey", CredentialKind.ApiKey),
        ("secretkey", CredentialKind.ApiKey),
        ("apikey", CredentialKind.ApiKey),
        ("subscriptionkey", CredentialKind.ApiKey),
        ("licensekey", CredentialKind.ApiKey),
        ("signingkey", CredentialKind.GenericSecret),
        ("encryptionkey", CredentialKind.GenericSecret),
        ("hmackey", CredentialKind.GenericSecret),
        ("jwtkey", CredentialKind.GenericSecret),
        ("token", CredentialKind.Token),
        ("bearer", CredentialKind.Token),
        ("webhook", CredentialKind.Token),
        ("password", CredentialKind.Password),
        ("passwd", CredentialKind.Password),
        ("passphrase", CredentialKind.Password),
        ("pwd", CredentialKind.Password),
        ("credential", CredentialKind.GenericSecret),
        ("secret", CredentialKind.GenericSecret),
    ];

    // Names that contain a token above but are not secrets themselves.
    private static readonly string[] NameExclusions =
    [
        "tokenendpoint", "tokenurl", "tokenuri", "tokenlifetime", "tokenexpir", "tokentype", "tokenvalidation",
        "passwordpolicy", "passwordlength", "passwordexpir", "passwordformat", "requirepassword", "passwordrequired",
        "passwordreset", "passwordattempt", "minrequired", "secretname", "secretid", "keyvaulturi", "keyvaultname",
        "secretsfile", "usersecretsid", "passwordstrength", "enablepassword", "passwordcomplexity",
    ];

    public static string NormalizeName(string name) =>
        new string(name.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant).ToArray());

    /// <summary>Returns the credential kind a setting name suggests, or null if the name does not look secret.</summary>
    public static CredentialKind? ClassifyName(string name)
    {
        var n = NormalizeName(name);
        if (n.Length == 0) return null;
        foreach (var ex in NameExclusions)
            if (n.Contains(ex, StringComparison.Ordinal)) return null;
        foreach (var (token, kind) in NameRules)
            if (n.Contains(token, StringComparison.Ordinal)) return kind;
        // "key" alone is too broad, but "...Key" at the end of a name (e.g. "StripeKey") is a useful signal.
        if (n.EndsWith("key", StringComparison.Ordinal) && n.Length > 3 && !n.EndsWith("publickey", StringComparison.Ordinal)
            && !n.EndsWith("cachekey", StringComparison.Ordinal) && !n.EndsWith("partitionkey", StringComparison.Ordinal)
            && !n.EndsWith("sortkey", StringComparison.Ordinal) && !n.EndsWith("primarykey", StringComparison.Ordinal)
            && !n.EndsWith("foreignkey", StringComparison.Ordinal) && !n.EndsWith("hotkey", StringComparison.Ordinal)
            && !n.EndsWith("registrykey", StringComparison.Ordinal) && !n.EndsWith("instrumentationkey", StringComparison.Ordinal))
            return CredentialKind.ApiKey;
        return null;
    }

    /// <summary>True for values that are clearly not real secrets: empty, tokens to be replaced at deploy time, or obvious samples.</summary>
    public static bool IsPlaceholder(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return true;
        var v = value.Trim();
        if (PlaceholderRegex().IsMatch(v)) return true;
        var lower = v.ToLowerInvariant();
        return lower is "null" or "none" or "n/a" or "todo" or "tbd" or "xxx" or "xxxx" or "*****" or "********"
            or "your-api-key" or "your_api_key" or "yourapikey" or "<secret>" or "replace-me" or "replaceme"
            or "true" or "false"
            || lower.StartsWith("your-", StringComparison.Ordinal) && lower.EndsWith("-here", StringComparison.Ordinal);
    }

    /// <summary>
    /// Detects well-known secret formats regardless of the setting name. Returns null when the value matches none.
    /// </summary>
    public static (CredentialKind Kind, string Label)? ClassifyValue(string value)
    {
        foreach (var (regex, kind, label) in ValuePatterns)
            if (regex.IsMatch(value)) return (kind, label);
        return null;
    }

    private static readonly (Regex Regex, CredentialKind Kind, string Label)[] ValuePatterns =
    [
        (new Regex(@"-----BEGIN [A-Z ]*PRIVATE KEY-----", RegexOptions.Compiled), CredentialKind.PrivateKey, "PEM private key"),
        (new Regex(@"^(AKIA|ASIA)[0-9A-Z]{16}$", RegexOptions.Compiled), CredentialKind.ApiKey, "AWS access key id"),
        (new Regex(@"^gh[pousr]_[A-Za-z0-9]{36,}$", RegexOptions.Compiled), CredentialKind.Token, "GitHub token"),
        (new Regex(@"^github_pat_[A-Za-z0-9_]{40,}$", RegexOptions.Compiled), CredentialKind.Token, "GitHub fine-grained token"),
        (new Regex(@"^(sk|rk)_(live|test)_[A-Za-z0-9]{16,}$", RegexOptions.Compiled), CredentialKind.ApiKey, "Stripe key"),
        (new Regex(@"^xox[abpors]-[A-Za-z0-9-]{10,}$", RegexOptions.Compiled), CredentialKind.Token, "Slack token"),
        (new Regex(@"^https://hooks\.slack\.com/services/", RegexOptions.Compiled), CredentialKind.Token, "Slack webhook"),
        (new Regex(@"^SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}$", RegexOptions.Compiled), CredentialKind.ApiKey, "SendGrid key"),
        (new Regex(@"^AIza[0-9A-Za-z_-]{35}$", RegexOptions.Compiled), CredentialKind.ApiKey, "Google API key"),
        (new Regex(@"^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$", RegexOptions.Compiled), CredentialKind.Token, "JWT"),
        (new Regex(@"^sk-(proj-|ant-)?[A-Za-z0-9_-]{20,}$", RegexOptions.Compiled), CredentialKind.ApiKey, "AI provider API key"),
        (new Regex(@"^npm_[A-Za-z0-9]{36}$", RegexOptions.Compiled), CredentialKind.Token, "npm token"),
    ];

    /// <summary>Masks a secret for display: keeps a short prefix and the length, never the whole value.</summary>
    public static string Mask(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var keep = value.Length switch { <= 6 => 0, <= 12 => 2, _ => 4 };
        return value[..keep] + new string('*', Math.Min(8, value.Length - keep)) + $" ({value.Length} chars)";
    }

    [GeneratedRegex(@"^(\$\{[^}]+\}|\$\([^)]+\)|#\{[^}]+\}#?|__[A-Za-z0-9_]+__|%[A-Za-z0-9_]+%|\{\{[^}]+\}\}|<[^>]+>|\[[A-Za-z_ ]+\])$")]
    private static partial Regex PlaceholderRegex();
}
