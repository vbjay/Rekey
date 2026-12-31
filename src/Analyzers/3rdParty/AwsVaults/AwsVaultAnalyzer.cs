using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;
using Rekey.Core.Vaults;

namespace AwsVaults;

/// <summary>
/// Notes which secrets in AWS Secrets Manager and Parameter Store a file names. It never contacts AWS: it only reads the names. Someone can then have the 'aws' container look
/// up when such a secret was last changed.
/// </summary>
public sealed partial class AwsVaultAnalyzer : IFileAnalyzer
{
    public string Name => "aws-vaults";

    /// <summary>Any file can name a secret, and others look for passwords in the same files.</summary>
    public bool RunsAlongside => true;
    public bool CanAnalyze(string filePath) => true;
    public bool ReadsPieces => true;

    /// <summary>The keys and sign-ins of the AWS CLI: with those someone gets at the secrets themselves. The analyzers that every gatherer has find what is in it.</summary>
    public IEnumerable<string> Folders => ["~/.aws", "~/AppData/Local/AWSToolkit", "/var/lib/amazon/ssm/registration", "/var/lib/amazon/ssm/Vault/Store", @"C:\ProgramData\Amazon\SSM\InstanceData"];

    public IEnumerable<Finding> Analyze(FileAnalysisContext context)
    {
        foreach (var app in AppAccess.Find(VaultServices.Aws, Name, context)) yield return app;
        var text = context.Content;
        // Most files have none of these words, and this is much quicker than the patterns.
        if (!text.Contains("secretsmanager", StringComparison.OrdinalIgnoreCase) && !text.Contains("ssm", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("parameter", StringComparison.OrdinalIgnoreCase)) yield break;
        // Only an ARN has the region in it. For the others it counts when the file names just one.
        var region = Region().Matches(text).Select(m => m.Groups["region"].Value.ToLowerInvariant()).Distinct().Take(2).ToList() is [var one] ? one : "";
        var seen = new HashSet<VaultPlace>();
        foreach (var m in Arn().Matches(text).Concat(Resolve().Matches(text)).Concat(Named().Matches(text)))
        {
            var account = m.Groups["account"] is { Success: true } a ? a.Value : null;
            if (account is "123456789012" or "111122223333") continue; // the ones in AWS's documentation
            var service = m.Groups["service"].Value.Equals("secretsmanager", StringComparison.OrdinalIgnoreCase) ? VaultServices.SecretsManager : VaultServices.ParameterStore;
            var place = new VaultPlace(service, m.Groups["region"] is { Success: true } r ? r.Value.ToLowerInvariant() : region, m.Groups["item"].Value, account);
            // Without a region it can still be looked up once someone says which.
            if ((place.Where.Length == 0 ? place with { Where = "us-east-1" } : place).Problem() is null && seen.Add(place)) yield return place.ToFinding(Name, context, m.Index);
        }
    }

    private const string InRegion = "(?<region>[a-z]{2,3}(?:-[a-z]{2,12}){1,3}-[0-9]{1,2})";

    /// <summary>arn:aws:secretsmanager:eu-west-1:000000000000:secret:shop/db-AbCdEf and arn:aws:ssm:eu-west-1:000000000000:parameter/shop/db.</summary>
    [GeneratedRegex(@"arn:aws[a-z-]{0,12}:(?<service>secretsmanager|ssm):" + InRegion + @":(?<account>[0-9]{12}):(?:secret:|parameter(?=/))(?<item>[A-Za-z0-9/_+=.@-]{1,512})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Arn();

    /// <summary>What CloudFormation replaces with the secret: {{resolve:secretsmanager:shop/db:SecretString:password}}, {{resolve:ssm:/shop/db}}. With an ARN, the pattern above has it.</summary>
    [GeneratedRegex(@"\{\{resolve:(?<service>secretsmanager|ssm)(?:-secure)?:(?!arn:)(?<item>[A-Za-z0-9/_+=.@-]{1,512})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Resolve();

    /// <summary>SSM_PARAMETER_NAME, ParameterStoreName and the like, with a path.</summary>
    [GeneratedRegex(@"(?:ssm_?parameter(?:_?(?:name|path))?|parameter_?store_?(?:name|path))[""']?(?:\s*[:=]\s*|\s+value\s*=\s*)[""']?(?<item>/[A-Za-z0-9/_.-]{1,512})", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Named();

    [GeneratedRegex(@"region[""']?(?:\s*[:=]\s*|\s+value\s*=\s*)[""']?" + InRegion + "(?![A-Za-z0-9-])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Region();
}
