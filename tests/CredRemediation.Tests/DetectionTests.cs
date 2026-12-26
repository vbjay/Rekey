using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

public class DetectionTests
{
    [Theory]
    [InlineData("tcp:sql01.corp.example.test,1433", "sql01.corp.example.test", 1433, null)]
    [InlineData("10.0.0.5\\SQLEXPRESS", "10.0.0.5", null, "SQLEXPRESS")]
    [InlineData("SQL01\\MSSQLSERVER", "sql01", null, null)]
    [InlineData("db.example.test:5432", "db.example.test", 5432, null)]
    [InlineData("[fe80::1]:1433", "fe80::1", 1433, null)]
    public void Parses_server_strings(string server, string host, int? port, string? instance)
    {
        var e = EndpointParser.FromServer(server, null, "u", "sqlserver", "M1")!;
        Assert.Equal(host, e.Host);
        Assert.Equal(port, e.Port);
        Assert.Equal(instance, e.Instance);
    }

    [Theory]
    [InlineData(".")]
    [InlineData("(local)")]
    [InlineData("localhost")]
    [InlineData("(localdb)\\MSSQLLocalDB")]
    public void Local_names_map_to_machine(string server)
    {
        var e = EndpointParser.FromServer(server, null, "u", "sqlserver", "WEB01")!;
        Assert.Equal("web01", e.Host);
        Assert.True(e.IsLocal);
    }

    [Fact]
    public void Parses_azure_storage_account_key()
    {
        var p = ConnectionStringParser.Parse("DefaultEndpointsProtocol=https;AccountName=fakeacct;AccountKey=RkFLRUtFWUZBS0VLRVk=;EndpointSuffix=core.windows.net")!;
        Assert.Equal("azure-storage", p.Service);
        Assert.Contains(p.OtherSecrets, s => s.Kind == CredentialKind.StorageAccountKey);
    }

    [Fact]
    public void Detects_postgres()
    {
        var p = ConnectionStringParser.Parse("Host=pg01;Port=5433;Username=app;Password=FakePg1;Database=x")!;
        Assert.Equal("postgres", p.Service);
        Assert.Equal(5433, p.Port);
        Assert.Equal("app", p.UserName);
    }

    [Theory]
    [InlineData("")]
    [InlineData("${SECRET}")]
    [InlineData("#{Token}#")]
    [InlineData("__PASSWORD__")]
    [InlineData("<your password>")]
    [InlineData("%DB_PASS%")]
    public void Placeholders(string v) => Assert.True(SecretHeuristics.IsPlaceholder(v));

    [Theory]
    [InlineData("DbPassword", CredentialKind.Password)]
    [InlineData("Stripe:SecretKey", CredentialKind.ApiKey)]
    [InlineData("AzureAd:ClientSecret", CredentialKind.ClientSecret)]
    [InlineData("SendGridApiKey", CredentialKind.ApiKey)]
    public void Secret_names(string name, CredentialKind kind) => Assert.Equal(kind, SecretHeuristics.ClassifyName(name));

    [Theory]
    [InlineData("TokenEndpoint")]
    [InlineData("PasswordPolicy")]
    [InlineData("PartitionKey")]
    [InlineData("PageSize")]
    [InlineData("UserSecretsId")]
    public void Non_secret_names(string name) => Assert.Null(SecretHeuristics.ClassifyName(name));

    [Fact]
    public void Mask_never_shows_whole_value()
    {
        Assert.DoesNotContain("SuperSecretValue", SecretHeuristics.Mask("SuperSecretValue"));
        Assert.StartsWith("Supe", SecretHeuristics.Mask("SuperSecretValue"));
        Assert.DoesNotContain("abc", SecretHeuristics.Mask("abc"));
    }

    [Fact]
    public void Same_password_for_different_logins_has_different_scope()
    {
        var ctx = new FileAnalysisContext { FilePath = "x", Content = "", MachineName = "M" };
        var a = FindingFactory.FromConnectionString("t", ctx, "l", "a", "Server=s1;Database=d;User Id=u1;Password=Same1").Single();
        var b = FindingFactory.FromConnectionString("t", ctx, "l", "b", "Server=s1;Database=d;User Id=u2;Password=Same1").Single();
        Assert.NotEqual(a.Scope, b.Scope);
    }
}
