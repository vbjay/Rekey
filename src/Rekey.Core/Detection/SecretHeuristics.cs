using System.Buffers;
using System.Text.RegularExpressions;
using Rekey.Core.Models;

namespace Rekey.Core.Detection;

/// <summary>Shared rules for deciding whether a setting name or value looks like a secret. Analyzers should reuse these.</summary>
public static partial class SecretHeuristics
{
    // Matched against the normalized key name (lower-case, separators removed).
    private static readonly (string Token, CredentialKind Kind)[] NameRules =
    [
        ("connectionstring", CredentialKind.ConnectionStringPassword),
        ("connectstring", CredentialKind.ConnectionStringPassword),
        ("connstr", CredentialKind.ConnectionStringPassword),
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
        "secretsfile", "secretfile", "credentialsfile", "credentialfile", "passwordfile", "tokenfile", "secretarn", "publickeytoken", "cancellationtoken", "maxtoken", "tokenlimit", "tokencount", "tokensper", "tokencache",
        "tokenreplay", "tokenissuer", "tokenaudience", "tokenname", "passwordhint", "passwordlabel", "passwordfield", "passwordprompt", "passwordchar", "usersecretsid", "passwordstrength", "enablepassword", "passwordcomplexity",
    ];

    /// <summary>Every name that <see cref="ClassifyName"/> or <see cref="HintsAtSecret"/> takes has one of these, also when it is written with separators, such as access_key.</summary>
    internal static readonly SearchValues<string> WordsInNames = SearchValues.Create(
        ["pass", "pwd", "pw", "secret", "token", "credential", "key", "bearer", "hook", "conn", "auth", "salt", "seed", "signature", "hmac", "jwt", "crypt", "cipher", "api", "sas"], StringComparison.OrdinalIgnoreCase);

    /// <summary>For tests: what names are judged by.</summary>
    internal static IEnumerable<string> NameTokens => NameRules.Select(r => r.Token).Concat(Hints);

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
        if (n.EndsWith("pass", StringComparison.Ordinal) && !n.EndsWith("bypass", StringComparison.Ordinal) && !n.EndsWith("compass", StringComparison.Ordinal)) return CredentialKind.Password; // DB_PASS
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
    /// Detects well-known secret formats regardless of the setting name; with the name, also formats that are only known beside a keyword.
    /// Returns null when the value matches none.
    /// </summary>
    public static (CredentialKind Kind, string Label)? ClassifyValue(string value, string name = "") => SecretPatterns.Classify(value, name);

    /// <summary>True when a name hints at a secret without saying so. Such a setting only counts when its value looks random.</summary>
    public static bool HintsAtSecret(string name)
    {
        var n = NormalizeName(name);
        return Hints.Any(h => n.Contains(h, StringComparison.Ordinal)) && !NameExclusions.Any(x => n.Contains(x, StringComparison.Ordinal));
    }

    private static readonly string[] Hints = ["auth", "salt", "seed", "signature", "hmac", "jwt", "crypt", "cipher", "apiid", "sas"];

    /// <summary>True for a script's variable or a piece of code instead of a value: $pw, %PW%, {password}, $(...). Not for settings files, where a password may start with "$".</summary>
    public static bool IsVariable(string value)
    {
        var v = value.Trim();
        return v.Length == 0 || v[0] == '$' && v.Length > 1 && (char.IsAsciiLetter(v[1]) || v[1] is '_' or '{' or '(') || v.StartsWith("@(", StringComparison.Ordinal) || v[0] is '%' or '!' && v.Length > 2 && v[^1] == v[0]
               || v[0] == '{' && v[^1] == '}' || v.Contains("$(", StringComparison.Ordinal) || v.Contains("${", StringComparison.Ordinal) || IsPlaceholder(v);
    }

    /// <summary>False for what stands after a word such as "password" in code, translations and manuals, but can't be one. Only for texts where the name alone proves little.</summary>
    /// <param name="quoted">Without quotes it can also be a variable, a type or the next word of a sentence.</param>
    public static bool CanBeSecret(string value, bool quoted)
    {
        var v = value.Trim();
        if (v.Length < 4 || ProseOrCode().IsMatch(v) || Version().IsMatch(v)) return false;
        if (!v.All(c => char.IsLetter(c) || c is '_' or '-' or '.' or '/' or '|')) return quoted || !(Member().IsMatch(v) || Number().IsMatch(v) || PathOrOption().IsMatch(v)); // it has a digit or a sign
        // Only letters: "changeme" can be a password. "Passwort", "newPassword" and "user.password" are labels and names.
        return quoted && v.All(char.IsAsciiLetterLower) && ClassifyName(v) is null && v is not ("string" or "text" or "hidden" or "input" or "required" or "optional" or "field" or "basic" or "object" or "number"
            or "undefined" or "value" or "enter" or "invalid" or "empty" or "user" or "username" or "login" or "email" or "bearer" or "current" or "confirm" or "show" or "hide" or "reset" or "forgot" or "default" or "boolean" or "integer");
    }

    /// <summary>True for a value with the mix of characters that a password rule or a generator gives. "_", "-" and "." are in names too, so they prove nothing.</summary>
    public static bool LooksGenerated(string v) => SecretPatterns.LooksRandom(v)
        || v.Length >= 8 && (v.Any(char.IsAsciiLetterLower) ? 1 : 0) + (v.Any(char.IsAsciiLetterUpper) ? 1 : 0) + (v.Any(char.IsAsciiDigit) ? 1 : 0) + (v.Any(c => !char.IsLetterOrDigit(c) && c is not ('_' or '-' or '.')) ? 1 : 0) >= 3 && v.Any(char.IsAsciiDigit);

    /// <summary>Things like &lt;b&gt;, a path, a translation key, a format string, a CSS selector.</summary>
    [GeneratedRegex(@"[<>]|^[/\\.#&*]|^[A-Za-z]:[\\/]|^\w+://|\{\w*\}|%[sd]\b|\\[nrtu]|^[*x.•-]+$|\.\.\.|…|\(\)|=>|==", RegexOptions.CultureInvariant)]
    private static partial Regex ProseOrCode();
    /// <summary>request.password, this->pw1, Config::KEY1, _password1</summary>
    [GeneratedRegex(@"^[A-Za-z_]\w*(?:(?:\.|->|::)[A-Za-z_]\w*)+$|^_\w+$", RegexOptions.CultureInvariant)]
    private static partial Regex Member();
    /// <summary>2.0.1, ^1.4.0, 7.9.1-rc.57119, and short numbers such as 0x2700072C</summary>
    [GeneratedRegex(@"^0x[0-9A-Fa-f]{1,8}$|^[v^~=]?\d+(?:\.\d+)+(?:[-.+]?(?:alpha|beta|rc|preview|pre|dev|canary|nightly|final|release|post)[\w.+-]*)?$", RegexOptions.CultureInvariant)]
    private static partial Regex Version();
    /// <summary>A date, an address or a version.</summary>
    [GeneratedRegex(@"^v?\d+(?:[.:/,_-]\d+)+[a-z]?$", RegexOptions.CultureInvariant)]
    private static partial Regex Number();
    [GeneratedRegex(@"^(?:--?|\+)|/.*/|\\\w+\\", RegexOptions.CultureInvariant)]
    private static partial Regex PathOrOption();

    /// <summary>What is shown for a secret: how long it is, and nothing of it. Its first characters would help to guess the rest.</summary>
    public static string Mask(int? length) => length is not > 0 ? "" : $"******** ({length} chars)";

    [GeneratedRegex(@"^(\$\{[^}]+\}|\$\{\{[^}]+\}\}|@Microsoft\.KeyVault\(.*\)|op://.+|\$\([^)]+\)|#\{[^}]+\}#?|__[A-Za-z0-9_]+__|%[A-Za-z0-9_]+%|\{\{[^}]+\}\}|<[^>]+>|\[[A-Za-z_ ]+\])$")]
    private static partial Regex PlaceholderRegex();
}
