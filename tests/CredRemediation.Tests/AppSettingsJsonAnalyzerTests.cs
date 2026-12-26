using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

public class AppSettingsJsonAnalyzerTests
{
    private readonly AppSettingsJsonAnalyzer _analyzer = new();
    private List<Finding> Site3() => TestHelpers.Analyze(_analyzer, TestHelpers.Sample("site3", "appsettings.json"));

    [Theory]
    [InlineData("appsettings.json", true)]
    [InlineData("appsettings.Production.json", true)]
    [InlineData("AppSettings.Staging.JSON", true)]
    [InlineData("secrets.json", true)]
    [InlineData("package.json", false)]
    public void Matches_expected_file_names(string file, bool expected) => Assert.Equal(expected, _analyzer.CanAnalyze(file));

    [Fact]
    public void Reads_connection_strings_section()
    {
        var f = Site3().Single("ConnectionStrings:Default", CredentialKind.ConnectionStringPassword);
        Assert.Equal("ConnectionStrings:Default", f.Location);
        Assert.Equal("FakeCrmPass#22", f.Value);
        Assert.Equal("somesql.corp.example.test", f.Endpoint!.Host);
        Assert.Equal("crm_user", f.Endpoint.Login);
        Assert.DoesNotContain(Site3(), x => x.Name.EndsWith("Integrated"));
    }

    [Fact]
    public void Uses_sibling_settings_for_the_endpoint()
    {
        var f = Site3().Single(x => x.Location == "Smtp:Password");
        Assert.Equal("FakeMailPw9", f.Value);
        Assert.Equal("smtp.example.test", f.Endpoint!.Host);
        Assert.Equal(587, f.Endpoint.Port);
        Assert.Equal("mailer", f.Endpoint.Login);
        Assert.Equal("smtp", f.Endpoint.Service);
    }

    [Fact]
    public void Finds_known_formats_and_named_secrets()
    {
        var findings = Site3();
        Assert.Equal("AWS access key id", findings.Single(x => x.Location == "Aws:AccessKeyId").Metadata["detector"]);
        Assert.Contains(findings, x => x.Location == "Jwt:SigningKey");
        Assert.Contains(findings, x => x.Location == "Kestrel:Certificates:Default:Password" && x.Value == "FakeCertPw");
    }

    [Fact]
    public void Reads_uri_credentials()
    {
        var f = Site3().Single(x => x.Location == "Mongo:Url");
        Assert.Equal(CredentialKind.UriCredential, f.Kind);
        Assert.Equal("FakeMongo!", f.Value);
        Assert.Equal("mongo1.example.test", f.Endpoint!.Host);
        Assert.Equal(27017, f.Endpoint.Port);
        Assert.Equal("app", f.Endpoint.Login);
    }

    [Fact]
    public void Ignores_placeholders_and_non_secrets()
    {
        var findings = Site3();
        Assert.DoesNotContain(findings, x => x.Location.StartsWith("Placeholders", StringComparison.Ordinal));
        Assert.DoesNotContain(findings, x => x.Location is "Jwt:Issuer" or "AllowedHosts" or "Aws:Region");
    }

    [Fact]
    public void Reads_environment_file_and_arrays()
    {
        var findings = TestHelpers.Analyze(_analyzer, TestHelpers.Sample("site3", "appsettings.Production.json"));
        Assert.Equal("10.20.30.41", findings.Single("ConnectionStrings:Default", CredentialKind.ConnectionStringPassword).Endpoint!.Host);
        var hook = findings.Single(x => x.Location == "Payments:Webhooks:0");
        Assert.Equal("Slack webhook", hook.Metadata["detector"]);
    }

    [Fact]
    public void Invalid_json_is_a_format_error()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("appsettings.json"), "{ \"a\": ");
        Assert.Throws<FormatException>(() => TestHelpers.Analyze(_analyzer, dir.File("appsettings.json")));
    }

    [Fact]
    public void Names_are_full_keys_and_flat_user_secrets_keys_work_like_nested_ones()
    {
        List<Finding> Read(string json) => _analyzer.Analyze(new FileAnalysisContext { FilePath = "secrets.json", Content = json, MachineName = "M" }).ToList();
        var nested = Read("""{ "ConnectionStrings": { "Default": "Server=sql1;User ID=app;Password=FakePw123" }, "Smtp": { "Host": "mail.example.test", "User": "mailer", "Password": "FakeMailPw9" }, "Clients": [ { "ApiKey": "fake-client-key-1" } ] }""");
        var flat = Read("""{ "ConnectionStrings:Default": "Server=sql1;User ID=app;Password=FakePw123", "Host": "other.example.test", "Smtp:Host": "mail.example.test", "Smtp:User": "mailer", "Smtp:Relay:Host": "relay.example.test", "Smtp:Password": "FakeMailPw9", "Clients:0:ApiKey": "fake-client-key-1" }""");

        Assert.Equal(["Clients:0:ApiKey", "ConnectionStrings:Default", "Smtp:Password"], nested.Select(f => f.Name).Order());
        Assert.Equal(nested.Select(f => (f.Name, f.Location, f.Kind, f.Value, f.Scope)).OrderBy(f => f.Name), flat.Select(f => (f.Name, f.Location, f.Kind, f.Value, f.Scope)).OrderBy(f => f.Name));
        Assert.Equal("mail.example.test", flat.Single(f => f.Name == "Smtp:Password").Endpoint!.Host);

        // The part of a connection string is in the location only, not in the key.
        var key = Assert.Single(Read("""{ "Storage": { "Main": "DefaultEndpointsProtocol=https;AccountName=fake;AccountKey=ZmFrZWZha2VmYWtlZmFrZWZha2VmYWtl;EndpointSuffix=core.windows.net" } }"""));
        Assert.Equal("Storage:Main", key.Name);
    }
}
