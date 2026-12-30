using Npgsql;

namespace Rekey.Store;

/// <summary>A second login for the PostgreSQL that runs in Docker, to look into it with other programs. It can read the findings and change nothing.</summary>
public static class DatabaseLogin
{
    public const string User = "viewer", PasswordFile = "viewer_password.txt";

    /// <summary>Is it the database that runs beside the intake? Rekey makes no logins on somebody else's server.</summary>
    public static bool IsOwn(StoreProvider provider, string target) =>
        provider == StoreProvider.Postgres && new NpgsqlConnectionStringBuilder(target).Host == IntakeConfig.DockerDatabaseHost;

    /// <summary>Makes the login, or sets it right again. The tables must be there.</summary>
    /// <param name="target">The connection string of the login that owns the tables.</param>
    public static void Ensure(string target, string password, string user = User)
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
        void Do(string sql) => Ask((string)Ask("SELECT format(@sql, @user, @password, current_schema(), current_database())", ("sql", sql), ("user", user), ("password", password))!);

        if (Ask("SELECT 1 FROM pg_roles WHERE rolname = @user", ("user", user)) is null) Do("CREATE ROLE %1$I");
        Do("ALTER ROLE %1$I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %2$L");
        Do("ALTER ROLE %1$I SET default_transaction_read_only = on");
        Do("ALTER ROLE %1$I SET idle_in_transaction_session_timeout = '10min'"); // a forgotten window holds nothing up
        Do("GRANT CONNECT ON DATABASE %4$I TO %1$I");
        Do("GRANT USAGE ON SCHEMA %3$I TO %1$I");
        Do("REVOKE ALL ON ALL TABLES IN SCHEMA %3$I FROM %1$I");
        Do("GRANT SELECT ON ALL TABLES IN SCHEMA %3$I TO %1$I");
        Do("REVOKE ALL ON %3$I.meta FROM %1$I"); // it has the wrapped key of the hashes
        all.Commit();
    }
}
