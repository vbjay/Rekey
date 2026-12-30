using Npgsql;

namespace Rekey.Store;

/// <summary>
/// The logins of the PostgreSQL that runs in Docker, which docker-compose.yml makes. The intake's owns the tables. The API's can change what is in them and nothing else.
/// The third is for looking into it with other programs: it can read the findings and change nothing.
/// </summary>
public static class DatabaseLogin
{
    public const string User = "viewer", PasswordFile = "viewer_password.txt";
    public const string ApiUser = "api", ApiPasswordFile = "api_password.txt";

    /// <summary>Is it the database that runs beside the intake? Rekey changes no logins on somebody else's server.</summary>
    public static bool IsOwn(StoreProvider provider, string target) =>
        provider == StoreProvider.Postgres && new NpgsqlConnectionStringBuilder(target).Host == IntakeConfig.DockerDatabaseHost;

    /// <summary>Gives the other two their rights, or sets them right again. The tables must be there.</summary>
    /// <param name="target">The connection string of the login that owns the tables.</param>
    public static void Grant(string target, string api = ApiUser, string reader = User)
    {
        using var c = new NpgsqlConnection(target);
        c.Open();
        using var all = c.BeginTransaction();
        object? Ask(string sql, params (string Name, object Value)[] with)
        {
            using var cmd = new NpgsqlCommand(sql, c, all);
            foreach (var (name, value) in with) cmd.Parameters.AddWithValue(name, value);
            return cmd.ExecuteScalar();
        }
        // These statements take no parameters, so the server itself quotes what goes in.
        void Do(string sql, string user) => Ask((string)Ask("SELECT format(@sql, @user, current_schema())", ("sql", sql), ("user", user))!);

        foreach (var user in new[] { api, reader })
        {
            Do("GRANT USAGE ON SCHEMA %2$I TO %1$I", user);
            Do("REVOKE ALL ON ALL TABLES IN SCHEMA %2$I FROM %1$I", user);
        }
        Do("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %2$I TO %1$I", api);
        Do("GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA %2$I TO %1$I", api);
        Do("GRANT SELECT ON ALL TABLES IN SCHEMA %2$I TO %1$I", reader);
        Do("REVOKE ALL ON %2$I.meta FROM %1$I", reader); // it has the wrapped key of the hashes
        all.Commit();
    }
}
