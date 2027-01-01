using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Rekey.Core.Vaults;

/// <summary>
/// Applications and scripts that read their settings straight from a vault. Those have no secret and often not even a name in a config file: a .NET app says
/// AddSystemsManager("/shop") in its code. Which packages it was built with is in a file beside it, though (Shop.deps.json), and says that this server has access.
/// Also finds the ways in that aren't a key in a file: see <see cref="SignInWays"/>.
/// </summary>
public static partial class AppAccess
{
    // Matched as a whole package id. A package for all of a cloud, such as boto3, doesn't say that a vault is used.
    private static readonly (string Service, string[] Packages)[] Packages =
    [
        (VaultServices.ParameterStore, ["Amazon.Extensions.Configuration.SystemsManager", "AWSSDK.SimpleSystemsManagement", "@aws-sdk/client-ssm", "software.amazon.awssdk:ssm", "aws-java-sdk-ssm", "spring-cloud-aws-starter-parameter-store",
            "aws-sdk-go-v2/service/ssm", "aws-sdk-ssm"]),
        (VaultServices.SecretsManager, ["Kralizek.Extensions.Configuration.AWSSecretsManager", "AWSSDK.SecretsManager", "AWSSDK.SecretsManager.Caching", "@aws-sdk/client-secrets-manager", "software.amazon.awssdk:secretsmanager",
            "aws-java-sdk-secretsmanager", "spring-cloud-aws-starter-secrets-manager", "aws-sdk-go-v2/service/secretsmanager", "aws-sdk-secretsmanager", "aws-secretsmanager-caching"]),
        (VaultServices.AzureKeyVault, ["Azure.Extensions.AspNetCore.Configuration.Secrets", "Azure.Security.KeyVault.Secrets", "Microsoft.Extensions.Configuration.AzureKeyVault", "Microsoft.Azure.KeyVault", "@azure/keyvault-secrets",
            "azure-keyvault-secrets", "azure-security-keyvault-secrets", "spring-cloud-azure-starter-keyvault-secrets", "spring-cloud-azure-starter-keyvault", "sdk/security/keyvault/azsecrets", "azure_key_vault"]),
    ];

    /// <summary>What is used of a cloud here, each once.</summary>
    public static IEnumerable<Finding> Find(string cloud, string analyzer, FileAnalysisContext file)
    {
        foreach (var (way, at) in SignInWays.In(cloud, file)) yield return Finding(way, analyzer, file, at);
        if (file.FollowsLinks)
            foreach (var named in LoginPlaces.In(cloud, file)) file.ScanToo(named);

        var name = Path.GetFileName(file.FilePath.Replace('\\', '/')).ToLowerInvariant();
        var lists = name.EndsWith(".deps.json", StringComparison.Ordinal) || Path.GetExtension(name) is ".csproj" or ".vbproj" or ".fsproj" || name is "packages.config" or "package.json" or "requirements.txt" or "pyproject.toml" or "pipfile"
            or "pom.xml" or "build.gradle" or "build.gradle.kts" or "go.mod" or "composer.json" or "gemfile" or "gemfile.lock";
        var code = Path.GetExtension(name) is ".cs" or ".vb" or ".fs" or ".cshtml" or ".py" or ".js" or ".mjs" or ".cjs" or ".ts" or ".java" or ".kt" or ".scala" or ".go" or ".php" or ".rb" or ".pl"
            or ".sh" or ".bash" or ".ps1" or ".psm1" or ".cmd" or ".bat" or ".yml" or ".yaml" or ".service" or ".xml" or "" || name is "dockerfile";
        var places = lists ? Packages.Select(p => (p.Service, Index: p.Packages.Select(id => IndexOf(file.Content, id)).Where(i => i >= 0).DefaultIfEmpty(-1).Min())).Concat(name == "pom.xml" ? InMaven(file.Content) : []).Where(p => p.Index >= 0)
            : code ? Calls().Matches(file.Content).Select(m => (Service: m.Groups["ssm"].Success ? VaultServices.ParameterStore : m.Groups["sm"].Success ? VaultServices.SecretsManager : VaultServices.AzureKeyVault, m.Index)) : [];
        foreach (var p in places.Where(p => VaultServices.CloudOf(p.Service) == cloud).GroupBy(p => p.Service).Select(g => g.MinBy(p => p.Index)))
            yield return Finding(p.Service, analyzer, file, p.Index);
    }

    /// <summary>A pom.xml has the two halves of a package's name in elements of their own.</summary>
    private static IEnumerable<(string Service, int Index)> InMaven(string text) =>
        text.Contains("<groupId>software.amazon.awssdk</groupId>", StringComparison.Ordinal)
            ? [(VaultServices.ParameterStore, text.IndexOf("<artifactId>ssm</artifactId>", StringComparison.Ordinal)), (VaultServices.SecretsManager, text.IndexOf("<artifactId>secretsmanager</artifactId>", StringComparison.Ordinal))] : [];

    /// <summary>
    /// The access of this computer, as something to replace when the computer was entered. Each computer has its own. There is no secret in it: where one was found, that
    /// is a finding of its own.
    /// </summary>
    private static Finding Finding(string service, string analyzer, FileAnalysisContext file, int position) =>
        new VaultPlace(service, "").ToFinding(analyzer, file, position) with
        {
            Name = "access to " + VaultServices.Text(service) + Of(file), Location = "application", Scope = $"access|{service}|{file.MachineName}".ToLowerInvariant(), Confidence = Confidence.High,
        };

    private static Finding Finding(SignInWay way, string analyzer, FileAnalysisContext file, int position)
    {
        var f = new VaultPlace(way.Cloud == VaultServices.Aws ? VaultServices.AwsSignIn : VaultServices.AzureSignIn, "").ToFinding(analyzer, file, position);
        return f with
        {
            Name = way.Name + Of(file), Location = way.Id, Scope = $"access|{way.Id}|{file.MachineName}".ToLowerInvariant(), Confidence = Confidence.High,
            Metadata = new Dictionary<string, string>(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.SignInWay] = way.Id },
        };
    }

    private static string Of(FileAnalysisContext file) => file.MachineName is null ? "" : $" of {file.MachineName}";

    private static int IndexOf(string text, string package)
    {
        for (var at = text.IndexOf(package, StringComparison.OrdinalIgnoreCase); at >= 0; at = text.IndexOf(package, at + 1, StringComparison.OrdinalIgnoreCase))
            if ((at == 0 || !Part(text[at - 1])) && (at + package.Length == text.Length || !Part(text[at + package.Length]))) return at;
        return -1;
        static bool Part(char c) => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or '@';
    }

    /// <summary>What code calls to read a vault: .NET, Python, JavaScript, Java, Go, PHP, Ruby, and the command line tools in a script.</summary>
    [GeneratedRegex("""
        (?<ssm>\.\s*AddSystemsManager\s*\(|\bAmazonSimpleSystemsManagementClient\b|(?:client|resource)\(\s*(?:service_name\s*=\s*)?["']ssm["']|\bSSMClient\b|\bSsmClient\b|service/ssm"|Aws::SSM::Client|\baws\s(?:[^\r\n|;&]{0,80}\s)?ssm\s+get-parameter|\bGet-SSMParameter)
        |(?<sm>\.\s*AddSecretsManager\s*\(|\bAmazonSecretsManagerClient\b|client\(\s*(?:service_name\s*=\s*)?["']secretsmanager["']|\bSecretsManagerClient\b|service/secretsmanager"|Aws::SecretsManager::Client|\baws\s(?:[^\r\n|;&]{0,80}\s)?secretsmanager\s+(?:get|batch-get)-secret-value|\bGet-SECSecretValue\b)
        |(?<kv>\.\s*AddAzureKeyVault\s*\(|\bazure\.keyvault\.secrets\b|\bazure\.security\.keyvault\b|\bAzure\.Security\.KeyVault\b|@azure/keyvault-secrets|keyvault/azsecrets"|\baz\s+keyvault\s+secret\s+(?:show|download|list)\b|\bGet-AzKeyVaultSecret\b)
        """, RegexOptions.CultureInvariant | RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex Calls();
}
