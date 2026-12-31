using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace AzureVaults.Tests;

public class AzureVaultAnalyzerTests
{
    private static List<Finding> Analyze(string content) =>
        [.. new AzureVaultAnalyzer().Analyze(new FileAnalysisContext { FilePath = "/srv/app/appsettings.json", Content = content })];

    [Theory]
    [InlineData("""{ "Url": "https://shop-prod.vault.azure.net/secrets/Stripe--ApiKey/0123456789abcdef0123456789abcdef" }""", "shop-prod", "Stripe--ApiKey")]
    [InlineData("""{ "Url": "https:\/\/shop-prod.vault.azure.net\/secrets\/Stripe--ApiKey" }""", "shop-prod", "Stripe--ApiKey")]
    [InlineData("SMTP=@Microsoft.KeyVault(VaultName=Shop-Prod;SecretName=Smtp--Password)", "shop-prod", "Smtp--Password")]
    [InlineData("SMTP=@Microsoft.KeyVault(SecretUri=https://shop-prod.vault.azure.net/secrets/Smtp--Password/)", "shop-prod", "Smtp--Password")]
    [InlineData("AZURE_KEY_VAULT_NAME=shop-prod\n", "shop-prod", null)]
    [InlineData("""{ "KeyVaultName": "shop-prod" }""", "shop-prod", null)]
    [InlineData("""<add key="KeyVaultName" value="shop-prod" />""", "shop-prod", null)]
    [InlineData("vault: https://shop-prod.vault.azure.net/", "shop-prod", null)]
    public void Finds_what_a_file_names(string content, string vault, string? item)
    {
        var f = Assert.Single(Analyze(content));
        Assert.Equal((CredentialKind.VaultReference, vault, item), (f.Kind, f.Metadata[FindingKeys.Vault], f.Metadata.GetValueOrDefault(FindingKeys.VaultItem)));
        Assert.Null(f.Value); // there is no secret in the file
    }

    [Theory]
    [InlineData("the vault is in the cellar")]
    [InlineData("https://myvault.vault.azure.net/secrets/name")]
    [InlineData("https://your-vault.vault.azure.net/")]
    [InlineData("https://shop.vault.azure.net.evil.example/secrets/x")]
    [InlineData("https://-x.vault.azure.net/")]
    public void Leaves_the_rest(string content) => Assert.Empty(Analyze(content));

    [Fact]
    public void An_app_that_reads_Key_Vault_is_access()
    {
        var f = Assert.Single(new AzureVaultAnalyzer().Analyze(new FileAnalysisContext { FilePath = "/srv/api/Api.deps.json", Content = """{ "libraries": { "Azure.Extensions.AspNetCore.Configuration.Secrets/1.4.0": {} } }""" }));
        Assert.Equal(("azure-key-vault", CredentialKind.VaultReference), (f.Metadata[FindingKeys.VaultService], f.Kind));
    }

    [Fact]
    public void The_same_place_is_one_finding_and_keeps_its_line()
    {
        var f = Assert.Single(Analyze("\n\nA=https://shop-prod.vault.azure.net/secrets/One\nB=https://shop-prod.vault.azure.net/secrets/One\n"));
        Assert.Equal("3", f.Metadata[FindingKeys.Line]);
    }
}
