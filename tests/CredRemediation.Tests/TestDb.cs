using CredRemediation.Store;
using Npgsql;

namespace CredRemediation.Tests;

/// <summary>
/// A throwaway database for one test. SQLite always runs. PostgreSQL runs too when CREDREM_TEST_POSTGRES holds a
/// connection string (each test gets its own schema, dropped afterwards). SQL Server: CREDREM_TEST_SQLSERVER, same idea.
/// </summary>
public sealed class TestDb : IDisposable
{
    public const string Key = "test-db-key-not-real";

    public StoreProvider Provider { get; }
    public string Target { get; }
    private readonly TempDir? _dir;
    private readonly string? _schema;
    private readonly string? _adminConnection;

    public TestDb(StoreProvider provider)
    {
        Provider = provider;
        switch (provider)
        {
            case StoreProvider.Sqlite:
                _dir = new TempDir();
                Target = _dir.File("findings.db");
                break;
            case StoreProvider.Postgres:
                _adminConnection = Environment.GetEnvironmentVariable("CREDREM_TEST_POSTGRES")!;
                _schema = "t_" + Guid.NewGuid().ToString("N")[..12];
                using (var c = new NpgsqlConnection(_adminConnection))
                {
                    c.Open();
                    using var cmd = new NpgsqlCommand($"CREATE SCHEMA {_schema}", c);
                    cmd.ExecuteNonQuery();
                }
                Target = new NpgsqlConnectionStringBuilder(_adminConnection) { SearchPath = _schema, Pooling = false }.ToString();
                break;
            case StoreProvider.SqlServer:
                Target = Environment.GetEnvironmentVariable("CREDREM_TEST_SQLSERVER")!;
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(provider));
        }
    }

    public CredentialStore Open(string key = Key, bool create = true) => CredentialStore.Open(Provider, Target, key, create);

    public static IEnumerable<object[]> Providers()
    {
        yield return [StoreProvider.Sqlite];
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CREDREM_TEST_POSTGRES"))) yield return [StoreProvider.Postgres];
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CREDREM_TEST_SQLSERVER"))) yield return [StoreProvider.SqlServer];
    }

    public void Dispose()
    {
        _dir?.Dispose();
        if (_schema is not null)
        {
            using var c = new NpgsqlConnection(_adminConnection);
            c.Open();
            using var cmd = new NpgsqlCommand($"DROP SCHEMA {_schema} CASCADE", c);
            cmd.ExecuteNonQuery();
        }
    }
}
