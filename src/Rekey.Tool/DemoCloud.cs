using Rekey.Core.Vaults;

namespace Rekey.Tool;

/// <summary>
/// The secrets in vaults that the demo's files name. In the person's own vaults (REKEY_AZURE_VAULTS and REKEY_AWS_REGIONS) when those are set, to try the lookups with: two that
/// exist there already (REKEY_DEMO_AZURE_SECRETS and REKEY_DEMO_AWS_SECRETS), or names of the demo's own. Otherwise made-up ones. The demo never contacts a cloud, and makes nothing there.
/// </summary>
/// <param name="AzureSecrets">Names of secrets that exist in the vault; none for the demo's own.</param>
/// <param name="AwsSecrets">The same in the region. One that starts with a slash is in Parameter Store, any other in Secrets Manager.</param>
internal sealed record DemoCloud(string? Vault, string? Region, IReadOnlyList<string> AzureSecrets, IReadOnlyList<string> AwsSecrets)
{
    public const string SigningKey = "RekeyDemo--Jwt--SigningKey", MailPassword = "RekeyDemo--Mail--Password", OrdersDb = "rekey-demo/orders-db", StripeKey = "/rekey-demo/Stripe/ApiKey";
    private const int Most = 2;
    public static readonly DemoCloud MadeUp = new(null, null, [], []);
    public bool IsMadeUp => Vault is null && Region is null;

    public static DemoCloud FromEnvironment()
    {
        static string? Get(string name) => Environment.GetEnvironmentVariable(name);
        return From(Get("REKEY_AZURE_VAULTS"), Get("REKEY_AWS_REGIONS"), Get("REKEY_DEMO_AZURE_SECRETS"), Get("REKEY_DEMO_AWS_SECRETS"));
    }

    /// <summary>All with commas between. Of vaults and regions the first is used, of secrets the first two.</summary>
    internal static DemoCloud From(string? vaults, string? regions, string? azureSecrets = null, string? awsSecrets = null)
    {
        var cloud = new DemoCloud(Split(vaults).FirstOrDefault(), Split(regions).FirstOrDefault(), [.. Split(azureSecrets).Take(Most)], [.. Split(awsSecrets).Take(Most)]);
        if (cloud is { Vault: null, AzureSecrets.Count: > 0 }) throw new ArgumentException("REKEY_DEMO_AZURE_SECRETS names secrets, but not in which vault. Set REKEY_AZURE_VAULTS too.");
        if (cloud is { Region: null, AwsSecrets.Count: > 0 }) throw new ArgumentException("REKEY_DEMO_AWS_SECRETS names secrets, but not in which region. Set REKEY_AWS_REGIONS too.");
        if (cloud.Vault is { } v)
        {
            Check("REKEY_AZURE_VAULTS", new(VaultServices.AzureKeyVault, v));
            foreach (var n in cloud.AzureSecrets) Check("REKEY_DEMO_AZURE_SECRETS", new(VaultServices.AzureKeyVault, v, n));
        }
        if (cloud.Region is { } r)
        {
            Check("REKEY_AWS_REGIONS", new(VaultServices.SecretsManager, r));
            foreach (var n in cloud.AwsSecrets) Check("REKEY_DEMO_AWS_SECRETS", new(InParameterStore(n) ? VaultServices.ParameterStore : VaultServices.SecretsManager, r, n));
        }
        return cloud;
    }

    private static string[] Split(string? list) => list?.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) ?? [];
    private static void Check(string setting, VaultPlace place) { if (place.Problem() is { } problem) throw new ArgumentException($"{setting}: {problem}"); }
    private static bool InParameterStore(string name) => name.StartsWith('/');

    /// <summary>In a file of the demo. An ARN has an account and an ending that only AWS knows, so for a real secret it is the name alone.</summary>
    public string Fill(string text)
    {
        static string Aws(string name) => $"{{{{resolve:{(InParameterStore(name) ? "ssm" : "secretsmanager")}:{name}}}}}";
        return text.Replace("[vault]", Vault ?? "rekey-demo-vault").Replace("[region]", Region ?? "eu-west-1")
            .Replace("[jwt]", AzureSecrets.Count > 0 ? AzureSecrets[0] : SigningKey).Replace("[mail]", AzureSecrets.Count > 0 ? AzureSecrets[^1] : MailPassword)
            .Replace("[orders]", AwsSecrets.Count > 0 ? Aws(AwsSecrets[0]) : Region is not null ? Aws(OrdersDb) : $"arn:aws:secretsmanager:eu-west-1:000000000000:secret:{OrdersDb}-AbCdEf")
            .Replace("[stripe]", AwsSecrets.Count > 0 ? "STRIPE_KEY=" + Aws(AwsSecrets[^1]) : "SSM_PARAMETER_NAME=" + StripeKey);
    }

    /// <summary>
    /// Settings that go by the names of the secrets in the person's own vaults: Demo3:ID for Demo3--ID in Key Vault. They are what a person links to the vault. Empty for made-up vaults:
    /// there is no list to link from. Each is a connection string, because that is found under any name. The passwords are made up, and have nothing to do with what is in the vault.
    /// </summary>
    public IReadOnlyList<string> AzureSettings => [.. (Vault is null ? [] : AzureSecrets.Count > 0 ? AzureSecrets : [SigningKey, MailPassword]).Select(n => n.Replace("--", ":")).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>The same for AWS: Demo3:ID for /Demo3/ID. In a file of their own, as both clouds can have a secret of the same name.</summary>
    public IReadOnlyList<string> AwsSettings => [.. (Region is null ? [] : AwsSecrets.Count > 0 ? AwsSecrets : [OrdersDb, StripeKey]).Select(n => n.Trim('/').Replace('/', ':')).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>A file with such settings. The login says for which cloud each is, where the names are the same.</summary>
    internal static string SettingsFile(string cloud, IReadOnlyList<string> settings) => "{\n" + string.Join(",\n", settings.Select((n, i) =>
        $"  \"{n}\": \"Server={cloud}-sql{i + 1}.example.test;Database=Vault{i + 1};User Id={cloud}_app{i + 1};Password=Demo-Vault-{cloud}-{i + 1}7!;\"")) + "\n}";

    /// <summary>The ones that exist, which the demo's files name.</summary>
    public string Existing => string.Join('\n', new[] { AzureSecrets.Count > 0 ? $"  Azure, in {Vault}: {string.Join(", ", AzureSecrets)}" : null, AwsSecrets.Count > 0 ? $"  AWS, in {Region}: {string.Join(", ", AwsSecrets)}" : null }.OfType<string>());

    /// <summary>
    /// Commands that make the demo's own secrets, or give them a new value; empty when there are none. They are for the person's own terminal and account: the containers may only list.
    /// There is none for secrets that exist: something may use those, so what they become is up to the person.
    /// </summary>
    public string Commands(bool change)
    {
        const string value = "\"$(openssl rand -base64 32)\"";
        List<string> lines = [];
        if (Vault is not null && AzureSecrets.Count == 0)
            lines.AddRange(new[] { SigningKey, MailPassword }.Select(n => $"  az keyvault secret set --vault-name {Vault} --name {n} --value {value} --output none"));
        if (Region is not null && AwsSecrets.Count == 0)
            lines.AddRange([
                change ? $"  aws secretsmanager put-secret-value --region {Region} --secret-id {OrdersDb} --secret-string {value}" : $"  aws secretsmanager create-secret --region {Region} --name {OrdersDb} --secret-string {value}",
                $"  aws ssm put-parameter --region {Region} --name {StripeKey} --type SecureString --value {value}{(change ? " --overwrite" : "")}"]);
        return string.Join('\n', lines);
    }
}
