using System.Collections.Frozen;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Core.Vaults;

/// <summary>
/// Which credentials get a server into a cloud itself: an access key, the secret of an app registration, or a sign-in that a command line tool left behind. Whoever has one can
/// read what is in the vaults, also after it was changed, so these have to be replaced before the secrets there.
/// </summary>
public static class CloudAccess
{
    /// <summary>What <see cref="SecretPatterns"/> calls their formats.</summary>
    public const string AwsKeyId = "AWS access key id", AwsSecretKey = "AWS secret access key", EntraSecret = "Entra ID client secret";

    // Passwords of databases and the like don't get into a cloud, whatever their setting is called.
    private static readonly FrozenSet<string> Kinds = new[] { CredentialKind.ApiKey, CredentialKind.Token, CredentialKind.Password, CredentialKind.ClientSecret, CredentialKind.PrivateKey, CredentialKind.GenericSecret }
        .Select(k => k.ToString()).ToFrozenSet(StringComparer.Ordinal);

    /// <summary>The cloud (one of <see cref="VaultServices.Clouds"/>) that a finding gets into, or null.</summary>
    /// <param name="detector">The format it was recognized by, if any.</param>
    public static string? CloudOf(string kind, string name, string location, string filePath, string? detector)
    {
        if (!Kinds.Contains(kind)) return null;
        // What their command line tools keep in the home folder is all about signing in.
        var path = filePath.Replace('\\', '/');
        if (path.Contains("/.aws/", StringComparison.OrdinalIgnoreCase)) return VaultServices.Aws;
        if (path.Contains("/.azure/", StringComparison.OrdinalIgnoreCase)) return VaultServices.Azure;
        // The same files in a folder of someone's choice.
        if (path[(path.LastIndexOf('/') + 1)..].ToLowerInvariant() is "msal_token_cache.json" or "service_principal_entries.json" or "accesstokens.json" or "azurermcontext.json") return VaultServices.Azure;
        if (detector is AwsKeyId or AwsSecretKey) return VaultServices.Aws;
        if (detector is EntraSecret) return VaultServices.Azure;
        var full = SecretHeuristics.NormalizeName(location) + "|" + SecretHeuristics.NormalizeName(name);
        bool Has(params ReadOnlySpan<string> words) { foreach (var w in words) if (full.Contains(w, StringComparison.Ordinal)) return true; return false; }
        if (Has("awssecretaccesskey", "awssecretkey", "awsaccesskey", "awssessiontoken", "awsconfigure")) return VaultServices.Aws;
        return Has("clientsecret", "appsecret", "clientcertificatepassword") && Has("azure", "entraid", "keyvault") || Has("azurepassword", "azlogin") ? VaultServices.Azure : null;
    }

    /// <summary>True for the half of an AWS key that isn't secret. It counts only where the other half wasn't found.</summary>
    public static bool IsOnlyAnId(string name, string? detector) => detector == AwsKeyId || SecretHeuristics.NormalizeName(name) is var n && (n.EndsWith("accesskeyid", StringComparison.Ordinal) || n.EndsWith("awsaccesskey", StringComparison.Ordinal)); // .NET: "AWS": { "AccessKey", "SecretKey" }
}
