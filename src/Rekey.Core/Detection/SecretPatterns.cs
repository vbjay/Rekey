using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;
using Rekey.Core.Models;

namespace Rekey.Core.Detection;

/// <summary>A secret found by its format somewhere in a text.</summary>
public readonly record struct PatternMatch(int Index, string Value, CredentialKind Kind, string Label);

/// <summary>
/// Formats that say what a secret is by themselves, formats that only mean something beside a keyword, and how random a value is.
/// Nothing here contacts a service to see whether a key works: that would send live secrets out of the network.
/// </summary>
public static partial class SecretPatterns
{
    /// <summary>Scanned files can be hostile: no pattern may take longer than this on one.</summary>
    internal const int Limit = 20_000;
    private const RegexOptions Options = RegexOptions.CultureInvariant;

    private sealed record Pattern(Regex Regex, CredentialKind Kind, string Label, string? Keyword = null, string? Mark = null)
    {
        public SearchValues<string>? Marks { get; } = Mark is null ? null : SearchValues.Create(Mark.Split('|'), StringComparison.Ordinal);
        public bool Is(string value) => Regex.Match(value) is { Success: true, Index: 0 } m && m.Length == value.Length;
    }

    // Most texts have none of the marks, and looking for one is far quicker than a pattern.
    private static bool HasMark(ReadOnlySpan<char> text, Pattern p) => p.Marks is null || text.ContainsAny(p.Marks);

    private const string Pem = @"-----BEGIN [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----";
    [GeneratedRegex(Pem + @"[\s\S]{0,20000}?-----END [A-Z ]{0,40}PRIVATE KEY(?: BLOCK)?-----", Options, Limit)] private static partial Regex PemBlock { get; }
    [GeneratedRegex(Pem, Options, Limit)] private static partial Regex PemStart { get; }

    private static readonly Pattern[] Known =
    [
        new(AWSAccessKeyId, CredentialKind.ApiKey, Vaults.CloudAccess.AwsKeyId, Mark: "AKIA|ASIA"),
        new(GitHubToken, CredentialKind.Token, "GitHub token", Mark: "ghp_|gho_|ghu_|ghs_|ghr_"),
        new(GitHubFineGrainedToken, CredentialKind.Token, "GitHub fine-grained token", Mark: "github_pat_"),
        new(GitLabToken, CredentialKind.Token, "GitLab token", Mark: "glpat-|gldt-|glrt-|glptt-|glcbt-"),
        new(StripeKey, CredentialKind.ApiKey, "Stripe key", Mark: "_live_|_test_"),
        new(StripeWebhookSecret, CredentialKind.GenericSecret, "Stripe webhook secret", Mark: "whsec_"),
        new(SlackToken, CredentialKind.Token, "Slack token", Mark: "xox"),
        new(SlackAppToken, CredentialKind.Token, "Slack app token", Mark: "xapp-"),
        new(SlackWebhook, CredentialKind.Token, "Slack webhook", Mark: "hooks.slack.com"),
        new(TeamsWebhook, CredentialKind.Token, "Teams webhook", Mark: "webhook.office.com"),
        new(DiscordWebhook, CredentialKind.Token, "Discord webhook", Mark: "/api/webhooks/"),
        new(SendGridKey, CredentialKind.ApiKey, "SendGrid key", Mark: "SG."),
        new(GoogleAPIKey, CredentialKind.ApiKey, "Google API key", Mark: "AIza"),
        new(GoogleClientSecret, CredentialKind.ClientSecret, "Google client secret", Mark: "GOCSPX-"),
        new(GoogleAccessToken, CredentialKind.Token, "Google access token", Mark: "ya29."),
        new(JWT, CredentialKind.Token, "JWT", Mark: "eyJ"),
        new(AIProviderAPIKey, CredentialKind.ApiKey, "AI provider API key", Mark: "sk-"),
        new(HuggingFaceToken, CredentialKind.Token, "Hugging Face token", Mark: "hf_"),
        new(NpmToken, CredentialKind.Token, "npm token", Mark: "npm_"),
        new(PyPIToken, CredentialKind.Token, "PyPI token", Mark: "pypi-"),
        new(NuGetAPIKey, CredentialKind.ApiKey, "NuGet API key", Mark: "oy2"),
        new(DockerHubToken, CredentialKind.Token, "Docker Hub token", Mark: "dckr_"),
        new(DigitalOceanToken, CredentialKind.Token, "DigitalOcean token", Mark: "_v1_"),
        new(DatabricksToken, CredentialKind.Token, "Databricks token", Mark: "dapi"),
        new(ShopifyToken, CredentialKind.Token, "Shopify token", Mark: "shp"),
        new(SquareToken, CredentialKind.Token, "Square token", Mark: "sq0"),
        new(MailgunKey, CredentialKind.ApiKey, "Mailgun key", Mark: "key-"),
        new(MailchimpKey, CredentialKind.ApiKey, "Mailchimp key", Mark: "-us"),
        new(BrevoKey, CredentialKind.ApiKey, "Brevo key", Mark: "xkeysib-"),
        new(NewRelicKey, CredentialKind.ApiKey, "New Relic key", Mark: "NRAK-"),
        new(GrafanaToken, CredentialKind.Token, "Grafana token", Mark: "glsa_"),
        new(HashiCorpVaultToken, CredentialKind.Token, "HashiCorp Vault token", Mark: "hvs.|hvb."),
        new(TerraformCloudToken, CredentialKind.Token, "Terraform Cloud token", Mark: ".atlasv1."),
        new(AtlassianToken, CredentialKind.Token, "Atlassian token", Mark: "ATATT3"),
        new(LinearKey, CredentialKind.ApiKey, "Linear key", Mark: "lin_api_"),
        new(TelegramBotToken, CredentialKind.Token, "Telegram bot token", Mark: ":AA"),
        new(EntraIDClientSecret, CredentialKind.ClientSecret, Vaults.CloudAccess.EntraSecret, Mark: "Q~"),
        new(AzureSASURL, CredentialKind.SharedAccessKey, "Azure SAS URL", Mark: "sig="),
        // These have no mark of their own: they count only when the keyword is in the setting's name, or on the same line.
        new(TwilioKey, CredentialKind.ApiKey, "Twilio key", "twilio"),
        new(TwilioAuthToken, CredentialKind.Token, "Twilio auth token", "twilio"),
        new(DatadogKey, CredentialKind.ApiKey, "Datadog key", "datadog"),
        new(AWSSecretAccessKey, CredentialKind.ApiKey, Vaults.CloudAccess.AwsSecretKey, "aws"),
        new(AzureStorageOrCosmosDBKey, CredentialKind.StorageAccountKey, "Azure storage or Cosmos DB key", "azure|cosmos|storage|account"),
        new(AzureAIOrAPIManagementKey, CredentialKind.ApiKey, "Azure AI or API Management key", "cognitive|openai|subscription"),
        new(AzureDevOpsToken, CredentialKind.Token, "Azure DevOps token", "devops|vsts|azdo"),
        new(CloudflareToken, CredentialKind.Token, "Cloudflare token", "cloudflare"),
        new(AtlassianAPIToken, CredentialKind.Token, "Atlassian API token", "jira|atlassian|confluence"),
        new(HerokuKey, CredentialKind.ApiKey, "Heroku key", "heroku"),
        new(PagerDutyKey, CredentialKind.ApiKey, "PagerDuty key", "pagerduty"),
        new(SonarQubeToken, CredentialKind.Token, "SonarQube token", "sonar"),
    ];

    // A value on its own: not a part of a longer word.
    private const string Start = "(?<![A-Za-z0-9_-])(?:";
    private const string End = ")(?![A-Za-z0-9_-])";

    [GeneratedRegex(Start + "(?:AKIA|ASIA)[0-9A-Z]{16}" + End, Options, Limit)] private static partial Regex AWSAccessKeyId { get; }
    [GeneratedRegex(Start + "gh[pousr]_[A-Za-z0-9]{36,255}" + End, Options, Limit)] private static partial Regex GitHubToken { get; }
    [GeneratedRegex(Start + "github_pat_[A-Za-z0-9_]{40,255}" + End, Options, Limit)] private static partial Regex GitHubFineGrainedToken { get; }
    [GeneratedRegex(Start + "gl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,64}" + End, Options, Limit)] private static partial Regex GitLabToken { get; }
    [GeneratedRegex(Start + "(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,247}" + End, Options, Limit)] private static partial Regex StripeKey { get; }
    [GeneratedRegex(Start + "whsec_[A-Za-z0-9+/=]{24,100}" + End, Options, Limit)] private static partial Regex StripeWebhookSecret { get; }
    [GeneratedRegex(Start + "xox[abpors]-[A-Za-z0-9-]{10,250}" + End, Options, Limit)] private static partial Regex SlackToken { get; }
    [GeneratedRegex(Start + "xapp-[0-9]-[A-Za-z0-9-]{20,250}" + End, Options, Limit)] private static partial Regex SlackAppToken { get; }
    [GeneratedRegex(Start + @"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{10,200}" + End, Options, Limit)] private static partial Regex SlackWebhook { get; }
    [GeneratedRegex(Start + @"https://(?:[a-z0-9-]+\.)?webhook\.office\.com/webhookb2/[^\s""'<>]{40,400}" + End, Options, Limit)] private static partial Regex TeamsWebhook { get; }
    [GeneratedRegex(Start + @"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/[0-9]{15,21}/[A-Za-z0-9_-]{40,100}" + End, Options, Limit)] private static partial Regex DiscordWebhook { get; }
    [GeneratedRegex(Start + @"SG\.[A-Za-z0-9_-]{16,64}\.[A-Za-z0-9_-]{16,64}" + End, Options, Limit)] private static partial Regex SendGridKey { get; }
    [GeneratedRegex(Start + "AIza[0-9A-Za-z_-]{35}" + End, Options, Limit)] private static partial Regex GoogleAPIKey { get; }
    [GeneratedRegex(Start + "GOCSPX-[A-Za-z0-9_-]{28}" + End, Options, Limit)] private static partial Regex GoogleClientSecret { get; }
    [GeneratedRegex(Start + @"ya29\.[A-Za-z0-9_-]{30,400}" + End, Options, Limit)] private static partial Regex GoogleAccessToken { get; }
    [GeneratedRegex(Start + @"eyJ[A-Za-z0-9_-]{8,4000}\.eyJ[A-Za-z0-9_-]{8,8000}\.[A-Za-z0-9_-]{8,2000}" + End, Options, Limit)] private static partial Regex JWT { get; }
    [GeneratedRegex(Start + "sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,250}" + End, Options, Limit)] private static partial Regex AIProviderAPIKey { get; }
    [GeneratedRegex(Start + "hf_[A-Za-z0-9]{34}" + End, Options, Limit)] private static partial Regex HuggingFaceToken { get; }
    [GeneratedRegex(Start + "npm_[A-Za-z0-9]{36}" + End, Options, Limit)] private static partial Regex NpmToken { get; }
    [GeneratedRegex(Start + "pypi-[A-Za-z0-9_-]{50,250}" + End, Options, Limit)] private static partial Regex PyPIToken { get; }
    [GeneratedRegex(Start + "oy2[a-z0-9]{43}" + End, Options, Limit)] private static partial Regex NuGetAPIKey { get; }
    [GeneratedRegex(Start + "dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,64}" + End, Options, Limit)] private static partial Regex DockerHubToken { get; }
    [GeneratedRegex(Start + "do[opr]_v1_[a-f0-9]{64}" + End, Options, Limit)] private static partial Regex DigitalOceanToken { get; }
    [GeneratedRegex(Start + "dapi[a-f0-9]{32}(?:-[0-9])?" + End, Options, Limit)] private static partial Regex DatabricksToken { get; }
    [GeneratedRegex(Start + "shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}" + End, Options, Limit)] private static partial Regex ShopifyToken { get; }
    [GeneratedRegex(Start + "sq0(?:atp|csp)-[A-Za-z0-9_-]{22,43}" + End, Options, Limit)] private static partial Regex SquareToken { get; }
    [GeneratedRegex(Start + "key-[a-f0-9]{32}" + End, Options, Limit)] private static partial Regex MailgunKey { get; }
    [GeneratedRegex(Start + "[a-f0-9]{32}-us[0-9]{1,2}" + End, Options, Limit)] private static partial Regex MailchimpKey { get; }
    [GeneratedRegex(Start + "xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}" + End, Options, Limit)] private static partial Regex BrevoKey { get; }
    [GeneratedRegex(Start + "NRAK-[A-Z0-9]{27}" + End, Options, Limit)] private static partial Regex NewRelicKey { get; }
    [GeneratedRegex(Start + "glsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}" + End, Options, Limit)] private static partial Regex GrafanaToken { get; }
    [GeneratedRegex(Start + "hv[sb]\\.[A-Za-z0-9_-]{24,300}" + End, Options, Limit)] private static partial Regex HashiCorpVaultToken { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9]{14}\\.atlasv1\\.[A-Za-z0-9_=-]{60,70}" + End, Options, Limit)] private static partial Regex TerraformCloudToken { get; }
    [GeneratedRegex(Start + "ATATT3[A-Za-z0-9_=-]{100,250}" + End, Options, Limit)] private static partial Regex AtlassianToken { get; }
    [GeneratedRegex(Start + "lin_api_[A-Za-z0-9]{40}" + End, Options, Limit)] private static partial Regex LinearKey { get; }
    [GeneratedRegex(Start + "[0-9]{8,10}:AA[A-Za-z0-9_-]{33}" + End, Options, Limit)] private static partial Regex TelegramBotToken { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}" + End, Options, Limit)] private static partial Regex EntraIDClientSecret { get; }
    [GeneratedRegex(Start + @"https://[a-z0-9.-]{3,200}/[^\s""'<>?]{0,500}\?[^\s""'<>]{0,800}\bsig=[A-Za-z0-9%+/=]{30,200}[^\s""'<>]{0,300}" + End, Options, Limit)] private static partial Regex AzureSASURL { get; }
    [GeneratedRegex(Start + "SK[a-f0-9]{32}" + End, Options, Limit)] private static partial Regex TwilioKey { get; }
    [GeneratedRegex(Start + "[a-f0-9]{32}" + End, Options, Limit)] private static partial Regex TwilioAuthToken { get; }
    [GeneratedRegex(Start + "[a-f0-9]{32}|[a-f0-9]{40}" + End, Options, Limit)] private static partial Regex DatadogKey { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9/+]{40}" + End, Options, Limit)] private static partial Regex AWSSecretAccessKey { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9/+]{86}==" + End, Options, Limit)] private static partial Regex AzureStorageOrCosmosDBKey { get; }
    [GeneratedRegex(Start + "[a-f0-9]{32}|[A-Za-z0-9]{84}" + End, Options, Limit)] private static partial Regex AzureAIOrAPIManagementKey { get; }
    [GeneratedRegex(Start + "[a-z2-7]{52}|[A-Za-z0-9]{76}[A-Z0-9]{8}" + End, Options, Limit)] private static partial Regex AzureDevOpsToken { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9_-]{40}" + End, Options, Limit)] private static partial Regex CloudflareToken { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9]{24}" + End, Options, Limit)] private static partial Regex AtlassianAPIToken { get; }
    [GeneratedRegex(Start + "[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}" + End, Options, Limit)] private static partial Regex HerokuKey { get; }
    [GeneratedRegex(Start + "[A-Za-z0-9_+-]{20}" + End, Options, Limit)] private static partial Regex PagerDutyKey { get; }
    [GeneratedRegex(Start + "[a-f0-9]{40}" + End, Options, Limit)] private static partial Regex SonarQubeToken { get; }

    /// <summary>The keywords of the table above, with the rest of the line. A test checks that none is missing.</summary>
    [GeneratedRegex(@"(?:twilio|datadog|aws|azure|cosmos|storage|account|cognitive|openai|subscription|devops|vsts|azdo|cloudflare|jira|atlassian|confluence|heroku|pagerduty|sonar)[^\r\n]{0,300}", Options | RegexOptions.IgnoreCase, Limit)] internal static partial Regex LineWithKeyword { get; }
    internal static IEnumerable<string> Labels => Known.Select(p => p.Label);
    internal static IEnumerable<string> Keywords => Known.Where(p => p.Keyword is not null).SelectMany(p => p.Keyword!.Split('|')).Distinct();
    // Only secrets' own words: "twilio" beside a random value could also be an account or a commit id.
    [GeneratedRegex("key|token|secret|passw|auth|credential", Options | RegexOptions.IgnoreCase, Limit)] private static partial Regex SecretWord { get; }

    /// <summary>What a whole value is by its format. With the setting's name, also the formats that need a keyword.</summary>
    public static (CredentialKind Kind, string Label)? Classify(string value, string name = "")
    {
        if (PemStart.IsMatch(value)) return (CredentialKind.PrivateKey, "PEM private key");
        if (value.Length > 16000) return null;
        foreach (var p in Known)
        {
            if (p.Keyword is not null && !(HasKeyword(name, p.Keyword) && SecretWord.IsMatch(name) && LooksRandom(value))) continue;
            if (p.Is(value)) return (p.Kind, p.Label);
        }
        return null;
    }

    /// <summary>Every secret with a known format in a text, whatever is around it. Samples from manuals are left out.</summary>
    public static IEnumerable<PatternMatch> FindIn(string text)
    {
        if (text.Contains("-----BEGIN", StringComparison.Ordinal))
            foreach (Match m in PemBlock.Matches(text)) yield return new(m.Index, m.Value, CredentialKind.PrivateKey, "PEM private key");
        foreach (var p in Known.Where(p => p.Keyword is null && HasMark(text, p)))
            foreach (Match m in p.Regex.Matches(text))
                if (!IsSample(m.Value)) yield return new(m.Index, m.Value, p.Kind, p.Label);
        foreach (Match line in LineWithKeyword.Matches(text))
        {
            if (!SecretWord.IsMatch(line.Value)) continue;
            foreach (var p in Known.Where(p => p.Keyword is not null && HasKeyword(line.Value, p.Keyword)))
                if (p.Regex.Match(line.Value) is { Success: true } m && LooksRandom(m.Value) && !IsSample(m.Value))
                {
                    yield return new(line.Index + m.Index, m.Value, p.Kind, p.Label);
                    break;
                }
        }
    }

    private static bool HasKeyword(string text, string keyword) => keyword.Split('|').Any(k => text.Contains(k, StringComparison.OrdinalIgnoreCase));

    private static bool IsSample(string value) => value.Contains("EXAMPLE", StringComparison.Ordinal) || value.Contains("xxxx", StringComparison.OrdinalIgnoreCase) || Entropy(value) < 2.5;

    /// <summary>Shannon entropy in bits per character: about 2 to 3.5 for words, 3.5 to 4 for random hex, more for random base64.</summary>
    public static double Entropy(ReadOnlySpan<char> s)
    {
        // Keys are ASCII. Whatever isn't shares one place, which only makes such a text look less random.
        Span<int> counts = stackalloc int[129];
        counts.Clear();
        foreach (var c in s) counts[Math.Min(c, (char)128)]++;
        var sum = 0.0;
        foreach (var n in counts) if (n > 0) sum -= (double)n / s.Length * Math.Log2((double)n / s.Length);
        return sum;
    }

    /// <summary>True for text that a generator made rather than a person: long, without spaces, with digits among the letters, and high entropy for its length.</summary>
    public static bool LooksRandom(string s)
    {
        var digits = s.Count(char.IsAsciiDigit);
        if (s.Length < 16 || s.Any(char.IsWhiteSpace) || digits == 0 || !s.Any(char.IsAsciiLetter)) return false;
        if (digits < s.Length / 8 && !(s.Any(char.IsAsciiLetterUpper) && s.Any(char.IsAsciiLetterLower))) return false; // "customer-region-name1"
        return Entropy(s) >= (s.All(c => char.IsAsciiHexDigit(c) || c == '-') ? 2.9 : 3.4);
    }

    /// <summary>The text that a base64 (or base64url) value stands for; null when it isn't one or holds something else than text.</summary>
    public static string? DecodeBase64(string value)
    {
        var v = value.Trim();
        if (v.Length is < 8 or > 1_000_000 || v.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=' or '-' or '_'))) return null;
        v = v.TrimEnd('=').Replace('-', '+').Replace('_', '/');
        var bytes = new byte[v.Length];
        if (!Convert.TryFromBase64String(v.PadRight((v.Length + 3) / 4 * 4, '='), bytes, out var n) || n == 0) return null;
        // PowerShell's -EncodedCommand and Windows answer files hold UTF-16.
        var utf16 = n % 2 == 0 && n >= 4 && bytes.Take(n).Where((_, i) => i % 2 == 1).All(b => b == 0);
        try
        {
            var text = (utf16 ? Encoding.Unicode : new UTF8Encoding(false, true)).GetString(bytes, 0, n);
            return text.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')) ? null : text;
        }
        catch (DecoderFallbackException) { return null; }
    }
}
