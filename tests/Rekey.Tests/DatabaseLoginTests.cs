using Npgsql;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

/// <summary>The second login to the PostgreSQL in Docker, for looking into it with other programs.</summary>
public class DatabaseLoginTests
{
    /// <summary>With REKEY_TEST_POSTGRES only, like the other tests of PostgreSQL.</summary>
    [Fact]
    public void The_login_reads_the_findings_and_changes_nothing()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("REKEY_TEST_POSTGRES"))) return;
        using var db = new TestDb(StoreProvider.Postgres);
        using (db.Open()) { }
        var user = "reader_" + Guid.NewGuid().ToString("N")[..8];
        const string Password = "made-up '1' \\ %s";
        DatabaseLogin.Ensure(db.Target, "an earlier one", user);
        DatabaseLogin.Ensure(db.Target, Password, user);
        try
        {
            using var c = new NpgsqlConnection(new NpgsqlConnectionStringBuilder(db.Target) { Username = user, Password = Password }.ToString());
            c.Open();
            string? Run(string sql)
            {
                using var cmd = new NpgsqlCommand(sql, c);
                try { return Convert.ToString(cmd.ExecuteScalar()); }
                catch (PostgresException ex) { return ex.SqlState; }
            }
            const string ReadOnly = "25006", NotAllowed = "42501";
            Assert.Equal("0", Run("SELECT count(*) FROM credentials"));
            Assert.Equal(NotAllowed, Run("SELECT value FROM meta"));
            Assert.Equal(ReadOnly, Run("DELETE FROM hosts"));
            Run("SET default_transaction_read_only = off"); // anyone can; it still has no rights
            foreach (var sql in new[] { "DELETE FROM hosts", "UPDATE credentials SET status = 'x'", "DROP TABLE hosts", "CREATE TABLE more (id int)", "CREATE ROLE other", "SELECT pg_read_file('/etc/passwd')", "COPY hosts TO PROGRAM 'cat'" })
                Assert.Equal(NotAllowed, Run(sql));
        }
        finally
        {
            using var c = new NpgsqlConnection(db.Target);
            c.Open();
            using var cmd = new NpgsqlCommand($"DROP OWNED BY {user}; DROP ROLE {user}", c);
            cmd.ExecuteNonQuery();
        }
    }

    [Fact]
    public void Get_viewer_says_how_to_look_into_the_database_and_never_shows_the_password()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        IntakeConfig Set(StoreProvider? provider = null)
        {
            Setup.Run(SetupDefaults.Options(dir.Path, SetupDefaults.Before(d), provider, null, ["localhost"], null, "docker", [], false, null, _ => true));
            return IntakeConfig.Load(d.IntakeConfig) with { Database = "file:" + d.Secret("db_connection") };
        }
        var folder = Path.Combine(d.Secrets, "postgres");
        var cfg = Set();
        var password = ViewerLink.DatabasePassword(folder)!;
        Assert.NotEqual(File.ReadAllText(Path.Combine(folder, "password.txt")), password);
        var shown = ViewerLink.Database(cfg, "172.20.0.2", folder)!;
        Assert.Contains("172.20.0.2", shown);
        Assert.Contains("docker compose exec db cat /run/secrets/viewer_password.txt", shown);
        Assert.DoesNotContain(password, shown);
        Assert.Contains("doesn't run", ViewerLink.Database(cfg, null, folder));
        Set();
        Assert.Equal(password, ViewerLink.DatabasePassword(folder)); // stays

        Assert.Null(ViewerLink.Database(Set(StoreProvider.Sqlite), null, folder));
        Assert.False(DatabaseLogin.IsOwn(StoreProvider.Postgres, "Host=pg.example.test;Username=u")); // no logins are made on somebody else's server
    }
}
