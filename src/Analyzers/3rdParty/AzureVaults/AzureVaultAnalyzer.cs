using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;
using Rekey.Core.Vaults;

namespace AzureVaults;

/// <summary>
/// Notes which Azure Key Vaults, and which secrets in them, a file names. It never contacts Azure: it only reads the names. Someone can then have the 'azure' container look
/// up when such a secret was last changed.
/// </summary>
public sealed partial class AzureVaultAnalyzer : IFileAnalyzer
{
    public string Name => "azure-vaults";

    /// <summary>Any file can name a vault, and others look for passwords in the same files.</summary>
    public bool RunsAlongside => true;
    public bool CanAnalyze(string filePath) => true;
    public bool ReadsPieces => true;

    /// <summary>Where the Azure CLI keeps its sign-ins: with those someone gets at the secrets themselves. The analyzers that every gatherer has find what is in them. On Windows these are encrypted for the user.</summary>
    public IEnumerable<string> Folders => ["~/.azure/msal_token_cache.json", "~/.azure/service_principal_entries.json", "~/.azure/accessTokens.json",
        "~/.azure/azureProfile.json", "~/.azure/AzureRmContext.json", "~/.Azure/AzureRmContext.json", "/var/opt/azcmagent/agentconfig.json", @"C:\ProgramData\AzureConnectedMachineAgent\Config\agentconfig.json"];

    public IEnumerable<Finding> Analyze(FileAnalysisContext context)
    {
        foreach (var app in AppAccess.Find(VaultServices.Azure, Name, context)) yield return app;
        var text = context.Content;
        // Most files have none of these words, and this is much quicker than the patterns.
        if (!text.Contains("vault", StringComparison.OrdinalIgnoreCase)) yield break;
        var seen = new HashSet<VaultPlace>();
        foreach (var m in Address().Matches(text).Concat(AppService().Matches(text)).Concat(Named().Matches(text)))
        {
            var vault = m.Groups["vault"].Value.ToLowerInvariant();
            if (Example().IsMatch(vault)) continue;
            var place = new VaultPlace(VaultServices.AzureKeyVault, vault, m.Groups["item"] is { Success: true } item ? item.Value : null);
            if (place.Problem() is null && seen.Add(place)) yield return place.ToFinding(Name, context, m.Index);
        }
    }

    private const string Vault = "(?<vault>[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9])";

    /// <summary>https://myvault.vault.azure.net, with or without /secrets/name. JSON may write the slashes as \/.</summary>
    [GeneratedRegex(@"https:(?:\\?/){2}" + Vault + @"\.vault\.azure\.net(?::443)?(?:\\?/secrets\\?/(?<item>[A-Za-z0-9-]{1,127}))?(?![A-Za-z0-9.-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Address();

    /// <summary>What App Service and Functions replace with the secret: @Microsoft.KeyVault(VaultName=myvault;SecretName=name).</summary>
    [GeneratedRegex(@"@Microsoft\.KeyVault\(\s*VaultName\s*=\s*" + Vault + @"\s*;\s*SecretName\s*=\s*(?<item>[A-Za-z0-9-]{1,127})\s*[;)]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AppService();

    /// <summary>KeyVaultName and KEY_VAULT_NAME, in JSON, YAML, .env and the appSettings of a web.config.</summary>
    [GeneratedRegex(@"key_?vault_?name[""']?(?:\s*[:=]\s*|\s+value\s*=\s*)[""']?" + Vault + @"(?![A-Za-z0-9.-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Named();

    /// <summary>The names in documentation and templates.</summary>
    [GeneratedRegex("^(?:my-?(?:key-?)?vault|(?:your|example|contoso).*|(?:key-?)?vault-?name)$")]
    private static partial Regex Example();
}
