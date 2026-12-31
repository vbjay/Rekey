using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;

namespace Rekey.Core.Vaults;

/// <summary>
/// Settings and code that keep the logins of AWS or Azure somewhere else than in ~/.aws and ~/.azure, such as AWS_SHARED_CREDENTIALS_FILE=/opt/shop/creds. The gatherer then
/// reads that place too, wherever it is on the computer.
/// </summary>
public static partial class LoginPlaces
{
    /// <summary>The variables that say so. Their values are paths, and no secrets.</summary>
    internal static readonly string[] Variables = ["AWS_SHARED_CREDENTIALS_FILE", "AWS_CONFIG_FILE", "AZURE_CONFIG_DIR", "AZURE_CLIENT_CERTIFICATE_PATH"];

    private static readonly string[] InFolder = ["credentials", "config", "msal_token_cache.json", "service_principal_entries.json", "accessTokens.json", "azureProfile.json", "AzureRmContext.json"];

    /// <summary>The files named in this one that exist here.</summary>
    internal static IEnumerable<string> In(string cloud, FileAnalysisContext file)
    {
        var text = file.Content;
        var matches = cloud == VaultServices.Aws ? Aws().Matches(text).Concat(text.Contains("aws_signing_helper", StringComparison.OrdinalIgnoreCase) ? SigningKey().Matches(text) : []) : Azure().Matches(text);
        // In the registry a value is the rest of the line, with spaces and without quotes.
        if (SetVariables.InRegistry(file.FilePath)) matches = Line().Matches(text).Where(m => m.Value.StartsWith("AWS", StringComparison.OrdinalIgnoreCase) == (cloud == VaultServices.Aws));
        return matches.SelectMany(m => Files(m.Groups["path"].Value, file.FilePath)).Distinct();
    }

    /// <summary>A path as someone wrote it: with ~ or a variable for the home folder, or relative to the file it is in. Never one on the network: the gatherer stays on its computer.</summary>
    internal static IEnumerable<string> Files(string written, string inFile)
    {
        var path = written.Trim().Replace(@"\\", @"\");
        if (path.Length == 0 || path.Any(char.IsControl) || OnNetwork(written.Trim()) || path.Contains("://", StringComparison.Ordinal)) return [];
        var candidates = new List<string>();
        if (Home().Match(path) is { Success: true } home)
        {
            var below = path[home.Length..].TrimStart('/', '\\');
            var homes = UserSecretsLocator.Homes().ToList();
            var own = homes.Where(h => inFile.StartsWith(h.TrimEnd('/', '\\') + Path.DirectorySeparatorChar, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)).ToList();
            candidates.AddRange((own.Count > 0 ? own : homes).Select(h => Path.Combine(h, below)));
            // In a web.config it is the folder of the site.
            if (path[0] == '~' && Path.GetExtension(inFile).Equals(".config", StringComparison.OrdinalIgnoreCase) && Path.GetDirectoryName(inFile) is { Length: > 0 } site) candidates.Insert(0, Path.Combine(site, below));
        }
        else if (path.Contains('$') || path.Contains('%')) candidates.Add(Environment.ExpandEnvironmentVariables(path));
        else if (Path.IsPathFullyQualified(path)) candidates.Add(path);
        else if (Path.GetDirectoryName(inFile) is { Length: > 0 } folder && Path.IsPathFullyQualified(folder) && !Path.IsPathRooted(path)) candidates.Add(Path.Combine(folder, path));

        return candidates.SelectMany(c =>
        {
            try
            {
                var full = Path.GetFullPath(c);
                if (OnNetwork(full)) return [];
                return Directory.Exists(full) ? InFolder.Select(n => Path.Combine(full, n)).Where(File.Exists) : File.Exists(full) ? [full] : Array.Empty<string>();
            }
            catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException) { return []; }
        });
    }

    private static bool OnNetwork(string path) => path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal);

    // A name; what can stand between that and its value in JSON, XML, YAML, .env, a script and code; and a path with or without quotes.
    private const string Value = """["'\])]*(?:\s*[:=]\s*|\s*,\s*|\s+value\s*=\s*|\s+)@?(?:"(?<path>[^"\r\n]{1,400})"|'(?<path>[^'\r\n]{1,400})'|(?<path>[^\s"'<>;,)]{1,400}))""";

    /// <summary>AWS's variables, the .NET SDK's ProfilesLocation, and what sets the place in code: .NET, JavaScript and PowerShell.</summary>
    [GeneratedRegex(@"\b(?:AWS_SHARED_CREDENTIALS_FILE|AWS_CONFIG_FILE|AWS_?Profiles_?Location|ProfilesLocation)\b" + Value
        + """|(?:\b(?:SharedCredentialsFile|CredentialProfileStoreChain)\(\s*|\bfromIni\(\s*\{[^}]{0,200}?\b(?:config)?filepath\s*:\s*)@?["'](?<path>[^"'\r\n]{1,400})["']|-AWSCredential\b[^\r\n]{0,200}?\s-ProfileLocation"""
        + Value, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5_000)]
    internal static partial Regex Aws();

    [GeneratedRegex(@"\b(?:AZURE_CONFIG_DIR|AZURE_CLIENT_CERTIFICATE_PATH)\b" + Value, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5_000)]
    internal static partial Regex Azure();

    /// <summary>What Roles Anywhere signs in with.</summary>
    [GeneratedRegex(@"\s--private-key" + Value, RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex SigningKey();

    [GeneratedRegex(@"^(?:AWS_SHARED_CREDENTIALS_FILE|AWS_CONFIG_FILE|AZURE_CONFIG_DIR|AZURE_CLIENT_CERTIFICATE_PATH)=""?(?<path>[^""\r\n]+)", RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant)]
    private static partial Regex Line();

    [GeneratedRegex(@"\A(?:~|\$HOME|\$\{HOME\}|\$env:(?:USERPROFILE|HOME)|%USERPROFILE%|%HOME%)(?=[/\\])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Home();
}
