using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Rekey.Core.Vaults;

/// <summary>The places in a cloud that keep secrets and that rekey can look up.</summary>
public static class VaultServices
{
    public const string AzureKeyVault = "azure-key-vault";
    public const string SecretsManager = "aws-secrets-manager";
    public const string ParameterStore = "aws-parameter-store";

    /// <summary>No vault, but a way into the cloud as a whole: see <see cref="SignInWays"/>. Never looked up.</summary>
    public const string AzureSignIn = "azure-sign-in", AwsSignIn = "aws-sign-in";

    public static readonly IReadOnlyList<string> All = [AzureKeyVault, SecretsManager, ParameterStore];

    /// <summary>The names of the containers that look, and of the panels in the viewers.</summary>
    public const string Azure = "azure", Aws = "aws";
    public static readonly IReadOnlyList<string> Clouds = [Azure, Aws];
    public static string CloudOf(string service) => service is AzureKeyVault or AzureSignIn ? Azure : Aws;
    public static string CloudText(string cloud) => cloud == Azure ? "Azure" : "AWS";

    public static string Text(string service) => service switch
    {
        AzureKeyVault => "Azure Key Vault",
        SecretsManager => "AWS Secrets Manager",
        ParameterStore => "AWS Parameter Store",
        AzureSignIn => "Azure",
        AwsSignIn => "AWS",
        _ => service,
    };
}

/// <summary>
/// A secret in a vault, or the vault itself. Only its name: rekey never reads what is in it. The gatherer never contacts a vault either. It notes the places that config
/// files name (<see cref="CredentialKind.VaultReference"/>).
/// </summary>
/// <param name="Where">The vault's name, or the AWS region. Empty when the file doesn't say which region.</param>
/// <param name="Item">Null for the vault as a whole.</param>
/// <param name="Account">The AWS account, when it is known.</param>
public sealed partial record VaultPlace(string Service, string Where, string? Item = null, string? Account = null)
{
    /// <summary>Why this can't be looked up, or null. All of it goes to a cloud's command line tool, and it can come from a file on any computer.</summary>
    public string? Problem() =>
        !VaultServices.All.Contains(Service) ? "Unknown kind of vault."
        : !(Service == VaultServices.AzureKeyVault ? VaultName() : Region()).IsMatch(Where) ? (Service == VaultServices.AzureKeyVault ? "That isn't the name of a Key Vault. Give 'myvault' for https://myvault.vault.azure.net." : "That isn't an AWS region, such as eu-west-1.")
        : Account is not null && !AccountId().IsMatch(Account) ? "That isn't an AWS account number."
        : Item is not null && !(Service switch { VaultServices.AzureKeyVault => KeyVaultSecret(), VaultServices.ParameterStore => Parameter(), _ => Secret() }).IsMatch(Item) ? $"{VaultServices.Text(Service)} has no such names."
        : null;

    /// <summary>Not a place in a vault: an application on a computer reads this service, and no file says what. See <see cref="AppAccess"/>.</summary>
    public bool IsAccess => Where.Length == 0 && Item is null;

    public override string ToString() => IsAccess ? VaultServices.Text(Service) : $"{VaultServices.Text(Service)} {(Where.Length == 0 ? "(region not known)" : Where)}{(Item is null ? "" : $": {Item}")}";

    /// <summary>What a file says about it, as a finding without a value. The same place in files of several computers is one credential.</summary>
    /// <param name="position">Where it starts in the text.</param>
    public Finding ToFinding(string analyzer, FileAnalysisContext file, int position)
    {
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [FindingKeys.VaultService] = Service,
            [FindingKeys.Line] = $"{file.FirstLine + file.Content.AsSpan(0, position).Count('\n')}",
        };
        if (Where.Length > 0) metadata[FindingKeys.Vault] = Where;
        if (Item is not null) metadata[FindingKeys.VaultItem] = Item;
        if (Account is not null) metadata[FindingKeys.VaultAccount] = Account;
        return new()
        {
            Analyzer = analyzer, FilePath = file.FilePath, Location = ToString(), Name = Item ?? Where, Kind = CredentialKind.VaultReference, Position = position, Metadata = metadata,
            Scope = $"vault|{Service}|{Where}|{Account}|{Item}".ToLowerInvariant(), Confidence = Item is null ? Confidence.Medium : Confidence.High,
        };
    }

    /// <summary>The place that a finding names, or null. Not checked yet: see <see cref="Problem"/>.</summary>
    public static VaultPlace? Of(IReadOnlyDictionary<string, string> metadata) =>
        metadata.GetValueOrDefault(FindingKeys.VaultService) is not { } service ? null
        : new(service, metadata.GetValueOrDefault(FindingKeys.Vault) ?? "", metadata.GetValueOrDefault(FindingKeys.VaultItem), metadata.GetValueOrDefault(FindingKeys.VaultAccount));

    /// <summary>
    /// Whether a setting and an item go by the same name. .NET writes 'Stripe:ApiKey' as 'Stripe--ApiKey' in Key Vault, where ':' isn't allowed, and as '/myapp/Stripe/ApiKey' in
    /// Parameter Store. Secrets Manager has no rule, but '/' is usual there. This is a hint, no proof: a person confirms it.
    /// </summary>
    public static bool SameName(string service, string item, string setting)
    {
        var a = item.Split(service == VaultServices.AzureKeyVault ? "--" : "/", StringSplitOptions.RemoveEmptyEntries);
        var b = setting.Replace("__", ":").Replace("--", ":").Split(':', StringSplitOptions.RemoveEmptyEntries);
        var n = Math.Min(a.Length, b.Length);
        // A last part such as 'Password' says nothing by itself.
        return n > 0 && (n > 1 || a.Length == b.Length) && a.TakeLast(n).SequenceEqual(b.TakeLast(n), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>What two of the <see cref="SameName">same names</see> always have in common, in an item as well as in a setting.</summary>
    public static string LastPart(string name) => name.Replace("--", ":").Replace("__", ":").Split([':', '/'], StringSplitOptions.RemoveEmptyEntries).LastOrDefault() ?? "";

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]\z")]
    private static partial Regex VaultName();

    [GeneratedRegex(@"\A[a-z]{2,3}(-[a-z]{2,12}){1,3}-[0-9]{1,2}\z")]
    private static partial Regex Region();

    [GeneratedRegex(@"\A[0-9]{12}\z")]
    private static partial Regex AccountId();

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9-]{0,126}\z")]
    private static partial Regex KeyVaultSecret();

    [GeneratedRegex(@"\A[A-Za-z0-9/_+=.@][A-Za-z0-9/_+=.@-]{0,518}\z")]
    private static partial Regex Secret();

    [GeneratedRegex(@"\A[A-Za-z0-9/_.][A-Za-z0-9/_.-]{0,1010}\z")]
    private static partial Regex Parameter();
}
