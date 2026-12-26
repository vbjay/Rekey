using System.Text;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

public class KeyVaultTests
{
    private const string Url = "https://myvault.vault.azure.net/secrets/";

    private static Task<AzureCliResult> FakeAz(IReadOnlyList<string> a, List<string>? calls = null)
    {
        var line = string.Join(' ', a);
        lock (calls ?? []) calls?.Add(line);
        AzureCliResult Ok(string json) => new(0, json, "");
        string Secret(string name, string value, string type = "null") =>
            $$"""{"id":"{{Url}}{{name}}/abc123","value":"{{value}}","contentType":{{type}},"attributes":{"enabled":true,"updated":"2026-01-02T00:00:00+00:00"} }""";
        return Task.FromResult(line switch
        {
            _ when line.StartsWith("keyvault list", StringComparison.Ordinal) => Ok("""[{"name":"myvault"},{"name":"locked"}]"""),
            _ when line.Contains("secret list --vault-name locked") => new(1, "", "ERROR: (Forbidden) Caller is not authorized.\nmore"),
            _ when line.Contains("secret list") => Ok("[" + string.Join(",", new[] { "Db", "Stripe", "Odd", "Cert", "Denied" }.Select(n => $$"""{"id":"{{Url}}{{n}}","attributes":{"enabled":true} }"""))
                                                     + $$""",{"id":"{{Url}}Off","attributes":{"enabled":false} }]"""),
            _ when line.Contains("--name Db") => Ok(Secret("Db", "Server=sql01;Database=d;User Id=app;Password=FakeVaultPw1")),
            _ when line.Contains("--name Stripe") => Ok(Secret("Stripe", "sk_test_FAKEVAULTKEY1234567")),
            _ when line.Contains("--name Odd") => Ok(Secret("Odd", "plain words")),
            _ when line.Contains("--name Cert") => Ok(Secret("Cert", "TUlJ", "\"application/x-pkcs12\"")),
            _ => new(1, "", "ERROR: denied"),
        });
    }

    private static Task<GatherBundle> Scan(ScanOptions o) => new ConfigScanner(AnalyzerRegistry.CreateDefault()).ScanAsync(o);

    [Fact]
    public async Task Reads_every_enabled_secret_and_records_what_it_could_not_read()
    {
        var calls = new List<string>();
        var b = await Scan(new ScanOptions { AllKeyVaults = true, AzureSubscription = "Prod 1", AzureCli = (a, _) => FakeAz(a, calls), ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Equal(["Cert", "Db", "Odd", "Stripe"], b.Findings.Select(f => f.Name).Order());
        var db = b.Findings.Single(f => f.Name == "Db");
        Assert.Equal((CredentialKind.ConnectionStringPassword, "FakeVaultPw1", "sql01"), (db.Kind, db.Value, db.Endpoint!.Host));
        Assert.Equal(Url + "Db", db.FilePath); // no version, so the next version is found in the same place
        Assert.Equal("abc123", db.Metadata["version"]);
        Assert.Equal(CredentialKind.PrivateKey, b.Findings.Single(f => f.Name == "Cert").Kind);
        Assert.Equal(CredentialKind.GenericSecret, b.Findings.Single(f => f.Name == "Odd").Kind);
        Assert.Equal(["keyvault:locked", "keyvault:myvault/Denied"], b.Errors.Select(e => e.Path).Order());
        Assert.Contains("Forbidden", b.Errors.Single(e => e.Path == "keyvault:locked").Message);
        Assert.DoesNotContain(calls, c => c.Contains("Off"));
        Assert.All(calls, c => Assert.EndsWith("--subscription Prod 1", c));
    }

    [Theory]
    [InlineData("a & calc")]
    [InlineData("%PATH%")]
    [InlineData("x\"y")]
    public async Task Arguments_cmd_would_interpret_are_refused_before_anything_runs(string bad) =>
        await Assert.ThrowsAsync<ArgumentException>(() => AzureCli.Runner("does-not-exist")([bad], CancellationToken.None));

    [Fact]
    public async Task Invalid_vault_names_never_reach_the_cli()
    {
        var b = await Scan(new ScanOptions { KeyVaults = ["--help", "a/b"], AzureCli = (_, _) => throw new InvalidOperationException("called"), ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Equal(2, b.Errors.Count(e => e.Message == "Not a valid Key Vault name."));
    }

    [Fact]
    public void Utf8_output_is_decoded() => Assert.Equal("pässwörd", AzureCli.Decode(Encoding.UTF8.GetBytes("pässwörd")));

    [Fact]
    public void Ansi_output_from_az_on_Windows_is_decoded()
    {
        if (!OperatingSystem.IsWindows()) return;
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        Assert.Equal("pässwörd", AzureCli.Decode(Encoding.GetEncoding(0).GetBytes("pässwörd")));
    }
}
