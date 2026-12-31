using Npgsql;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

/// <summary>The second login to the PostgreSQL in Docker, for looking into it with other programs.</summary>
public class DatabaseLoginTests
{
    /// <summary>With REKEY_TEST_POSTGRES only, like the other tests of PostgreSQL.</summary>
    [Fact]
    public void The_api_changes_only_rows_and_the_viewer_nothing()
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable("REKEY_TEST_POSTGRES"))) return;
        using var db = new TestDb(StoreProvider.Postgres);
        using (db.Open()) { }
        var id = Guid.NewGuid().ToString("N")[..8];
        var (api, reader) = ("api_" + id, "reader_" + id);
        void Admin(string sql)
        {
            using var c = new NpgsqlConnection(db.Target);
            c.Open();
            using var cmd = new NpgsqlCommand(sql, c);
            cmd.ExecuteNonQuery();
        }
        Admin($"CREATE ROLE {api} LOGIN PASSWORD 'made-up'; CREATE ROLE {reader} LOGIN PASSWORD 'made-up'");
        DatabaseLogin.Grant(db.Target, api, reader);
        DatabaseLogin.Grant(db.Target, api, reader); // at every start
        try
        {
            string Target(string user) => new NpgsqlConnectionStringBuilder(db.Target) { Username = user, Password = "made-up" }.ToString();
            string? Run(string user, string sql)
            {
                using var c = new NpgsqlConnection(Target(user));
                c.Open();
                using var cmd = new NpgsqlCommand(sql, c);
                try { return Convert.ToString(cmd.ExecuteScalar()); }
                catch (PostgresException ex) { return ex.SqlState; }
            }
            const string NotAllowed = "42501";
            Assert.Equal("0", Run(reader, "SELECT count(*) FROM credentials"));
            foreach (var sql in new[] { "SELECT value FROM meta", "DELETE FROM hosts", "UPDATE credentials SET status = 'x'" }) Assert.Equal(NotAllowed, Run(reader, sql));
            Assert.Equal("", Run(api, "DELETE FROM hosts"));
            foreach (var user in new[] { api, reader })
                foreach (var sql in new[] { "DROP TABLE hosts", "ALTER TABLE hosts ADD more int", "CREATE TABLE more (id int)", "CREATE ROLE other", "SELECT pg_read_file('/etc/passwd')", "COPY hosts TO PROGRAM 'cat'" })
                    Assert.Equal(NotAllowed, Run(user, sql));
            using var store = CredentialStore.Open(StoreProvider.Postgres, Target(api), TestDb.Key, createIfMissing: false); // what the API does with it
            store.NewProject("again", new ProjectOptions());
        }
        finally { Admin($"DROP OWNED BY {api}, {reader}; DROP ROLE {api}, {reader}"); }
    }

    [Fact]
    public void Get_viewer_says_how_to_look_into_the_database_and_never_shows_the_password()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        IntakeConfig Set(StoreProvider? provider = null)
        {
            TestSetup.Make(SetupDefaults.Options(dir.Path, SetupDefaults.Before(d), provider, null, ["localhost"], null, "docker", [], false, null, _ => true));
            return IntakeConfig.Load(d.IntakeConfig) with { Database = "file:" + d.Secret("db_connection") };
        }
        var folder = Path.Combine(d.Secrets, "postgres");
        var cfg = Set();
        string Password(string file) => File.ReadAllText(Path.Combine(folder, file));
        var password = Password(DatabaseLogin.PasswordFile);
        Assert.Equal(3, new[] { password, Password("password.txt"), Password(DatabaseLogin.ApiPasswordFile) }.Distinct().Count());
        var api = File.ReadAllText(d.Secret("api_db_connection"));
        Assert.Contains("Username=api;", api);
        Assert.Contains(Password(DatabaseLogin.ApiPasswordFile), api);
        Assert.DoesNotContain(Password("password.txt"), api);
        var shown = ViewerLink.Database(cfg, "172.20.0.2", folder)!;
        Assert.Contains("172.20.0.2", shown);
        Assert.Contains("docker compose exec db cat /run/secrets/viewer_password.txt", shown);
        Assert.DoesNotContain(password, shown);
        Assert.Contains("doesn't run", ViewerLink.Database(cfg, null, folder));
        Set();
        Assert.Equal((password, api), (Password(DatabaseLogin.PasswordFile), File.ReadAllText(d.Secret("api_db_connection")))); // stays

        Assert.Null(ViewerLink.Database(Set(StoreProvider.Sqlite), null, folder));
        Assert.False(DatabaseLogin.IsOwn(StoreProvider.Postgres, "Host=pg.example.test;Username=u")); // no logins are made on somebody else's server
    }
}
