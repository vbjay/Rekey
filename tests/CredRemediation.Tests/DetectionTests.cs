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

    /// <summary>The drivers' own builders write the strings, so what the parser reads is what a program would get. Only here: credgather itself has no database drivers.</summary>
    [Fact]
    public void Reads_what_the_drivers_connection_string_builders_write()
    {
        foreach (var password in RemediationTests.Difficult.Where(p => !p.StartsWith("${", StringComparison.Ordinal)))
        {
            var sql = ConnectionStringParser.Parse(new Microsoft.Data.SqlClient.SqlConnectionStringBuilder { DataSource = "tcp:sql1,1444", UserID = "app", Password = password, InitialCatalog = "d" }.ConnectionString)!;
            Assert.Equal((password, "app", "tcp:sql1,1444", "d", "sqlserver"), (sql.Password, sql.UserName, sql.Server, sql.Database, sql.Service));
            var pg = ConnectionStringParser.Parse(new Npgsql.NpgsqlConnectionStringBuilder { Host = "pg1", Port = 5433, Username = "app", Password = password, Database = "d", SslPassword = "FakeKeyPw" }.ConnectionString)!;
            Assert.Equal((password, "app", "pg1", 5433, "d", "postgres"), (pg.Password, pg.UserName, pg.Server, pg.Port, pg.Database, pg.Service));
            Assert.Equal("FakeKeyPw", Assert.Single(pg.OtherSecrets).Value);
        }
    }

    [Fact]
    public void Knows_every_spelling_the_drivers_accept()
    {
        foreach (var server in new[] { "Data Source", "Server", "Address", "Addr", "Network Address" })
            foreach (var user in new[] { "User ID", "UID", "User" })
                foreach (var password in new[] { "Password", "PWD" })
                {
                    var text = $"{server}=sql1;{user}=app;{password}=FakePw1";
                    var real = new Microsoft.Data.SqlClient.SqlConnectionStringBuilder(text);
                    var p = ConnectionStringParser.Parse(text)!;
                    Assert.Equal((real.DataSource, real.UserID, real.Password), (p.Server, p.UserName, p.Password));
                }
        foreach (var server in new[] { "Host", "Server" })
            foreach (var user in new[] { "Username", "User Name", "UserId", "User Id", "UID" })
                foreach (var password in new[] { "Password", "PSW", "PWD" })
                {
                    var text = $"{server}=pg1;{user}=app;{password}=FakePw1;DB=d";
                    var real = new Npgsql.NpgsqlConnectionStringBuilder(text);
                    var p = ConnectionStringParser.Parse(text)!;
                    Assert.Equal((real.Host, real.Username, real.Password, real.Database), (p.Server, p.UserName, p.Password, p.Database));
                }
    }

    [Theory]
    [InlineData("Driver={SQL Server};Server=s;Uid=u;Pwd={a;b}}c};Database=d", "a;b}c", true)]
    [InlineData("Driver={ODBC Driver 18 for SQL Server};Server=s;Uid=u;Pwd=plain", "plain", false)]
    [InlineData("DSN=x;UID=u;PWD='q;r'", "q;r", false)]
    [InlineData("Server=s;User ID=u;Password={abc}", "{abc}", false)]
    public void Reads_odbc_braces(string text, string password, bool braced)
    {
        var p = ConnectionStringParser.Parse(text)!;
        Assert.Equal((password, "u", braced), (p.Password, p.UserName, p.Braced));
    }
}
