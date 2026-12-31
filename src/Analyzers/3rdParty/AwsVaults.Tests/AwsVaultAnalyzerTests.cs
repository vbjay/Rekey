using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace AwsVaults.Tests;

/// <summary>Account 000000000000 can't exist.</summary>
public class AwsVaultAnalyzerTests
{
    private const string Secrets = "aws-secrets-manager", Parameters = "aws-parameter-store";

    private static List<Finding> Analyze(string content) =>
        [.. new AwsVaultAnalyzer().Analyze(new FileAnalysisContext { FilePath = "/srv/app/.env", Content = content })];

    [Fact]
    public void An_app_that_reads_Parameter_Store_is_access()
    {
        var f = Assert.Single(new AwsVaultAnalyzer().Analyze(new FileAnalysisContext { FilePath = "/srv/shop/Shop.deps.json", Content = """{ "libraries": { "Amazon.Extensions.Configuration.SystemsManager/6.3.0": {} } }""" }));
        Assert.Equal((Parameters, CredentialKind.VaultReference), (f.Metadata[FindingKeys.VaultService], f.Kind));
    }

    [Theory]
    [InlineData("DB=arn:aws:secretsmanager:eu-west-1:000000000000:secret:shop/db-AbCdEf", Secrets, "eu-west-1", "shop/db-AbCdEf", "000000000000")]
    [InlineData("valueFrom: arn:aws:secretsmanager:eu-west-1:000000000000:secret:shop/db-AbCdEf:password::", Secrets, "eu-west-1", "shop/db-AbCdEf", "000000000000")]
    [InlineData("KEY=arn:aws:ssm:us-east-2:000000000000:parameter/shop/Stripe/ApiKey", Parameters, "us-east-2", "/shop/Stripe/ApiKey", "000000000000")]
    [InlineData("Password: '{{resolve:secretsmanager:shop/db:SecretString:password}}'", Secrets, null, "shop/db", null)]
    [InlineData("Password: '{{resolve:ssm-secure:/shop/db:3}}'\nRegion: eu-central-1", Parameters, "eu-central-1", "/shop/db", null)]
    [InlineData("AWS_REGION=eu-west-1\nSSM_PARAMETER_NAME=/shop/db", Parameters, "eu-west-1", "/shop/db", null)]
    [InlineData("AWS_REGION=eu-west-1\nOTHER_REGION=eu-west-2\nSSM_PARAMETER_NAME=/shop/db", Parameters, null, "/shop/db", null)]
    [InlineData("""{ "Region": "eu-west-1", "ParameterStoreName": "/shop/db" }""", Parameters, "eu-west-1", "/shop/db", null)]
    public void Finds_what_a_file_names(string content, string service, string? region, string item, string? account)
    {
        var f = Assert.Single(Analyze(content));
        Assert.Equal((CredentialKind.VaultReference, service, region, item, account),
            (f.Kind, f.Metadata[FindingKeys.VaultService], f.Metadata.GetValueOrDefault(FindingKeys.Vault), f.Metadata[FindingKeys.VaultItem], f.Metadata.GetValueOrDefault(FindingKeys.VaultAccount)));
        Assert.Null(f.Value); // there is no secret in the file
    }

    [Theory]
    [InlineData("a parameter of the ssm")]
    [InlineData("arn:aws:s3:::shop-files")]
    [InlineData("arn:aws:secretsmanager:eu-west-1:123456789012:secret:MySecret-a1b2c3")]
    public void Leaves_the_rest(string content) => Assert.Empty(Analyze(content));
}
