using System.Data.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace Rekey.Store;

/// <summary>Which database engine holds the findings.</summary>
public enum StoreProvider
{
    /// <summary>A local SQLite file encrypted with SQLCipher (default; the target is a file path).</summary>
    Sqlite,
    /// <summary>Microsoft SQL Server / Azure SQL (the target is an ADO.NET connection string).</summary>
    SqlServer,
    /// <summary>PostgreSQL (the target is an Npgsql connection string).</summary>
    Postgres,
}

/// <summary>
/// The few things that differ between engines: opening a connection, column types in the schema, and how an insert returns its new id.
/// All other SQL in the store is written to run unchanged on every provider. To add an engine, implement this and add it to <see cref="Dialect.For"/>.
/// </summary>
public interface IStoreDialect
{
    StoreProvider Provider { get; }

    /// <summary>True when the engine itself encrypts the whole database with the user's key (SQLCipher).</summary>
    bool EncryptsWholeDatabase { get; }

    DbConnection Open(string target, string databaseKey, bool createIfMissing);

    /// <summary>Column type for an id primary key, short indexed text, long text, and integers.</summary>
    string IdColumn { get; }
    string KeyText { get; }
    string LongText { get; }
    string BigInt { get; }

    bool TableExists(DbConnection conn, string table);

    /// <summary>INSERT that returns the new row's id as a single scalar.</summary>
    string InsertReturningId(string table, string columns, string values);

    /// <summary>Held until the transaction ends: shared by all who change something, exclusive for whoever copies or replaces the whole project.</summary>
    void LockProject(DbConnection conn, DbTransaction tx, bool exclusive);

    /// <summary>Around inserting rows that keep the ids they had: allows that, and makes later ids follow on.</summary>
    void BeforeCopy(DbConnection conn, DbTransaction tx, string table);
    void AfterCopy(DbConnection conn, DbTransaction tx, string table);

    /// <summary>Change the engine-level key (SQLCipher only; others do nothing).</summary>
    void RekeyDatabase(DbConnection conn, string newKey);
}

public static class Dialect
{
    internal const int LockSeconds = 300;

    internal static void Run(DbConnection conn, DbTransaction tx, string sql)
    {
        using var cmd = conn.CreateCommand();
        (cmd.CommandText, cmd.Transaction, cmd.CommandTimeout) = (sql, tx, LockSeconds + 10);
        cmd.ExecuteNonQuery();
    }

    public static IStoreDialect For(StoreProvider p) => p switch
    {
        StoreProvider.Sqlite => new SqliteCipherDialect(),
        StoreProvider.SqlServer => new SqlServerDialect(),
        StoreProvider.Postgres => new PostgresDialect(),
        _ => throw new ArgumentOutOfRangeException(nameof(p)),
    };
}

internal sealed class SqliteCipherDialect : IStoreDialect
{
    static SqliteCipherDialect() => SQLitePCL.Batteries_V2.Init();

    public StoreProvider Provider => StoreProvider.Sqlite;
    public bool EncryptsWholeDatabase => true;
    public string IdColumn => "INTEGER PRIMARY KEY";
    public string KeyText => "TEXT";
    public string LongText => "TEXT";
    public string BigInt => "INTEGER";

    public DbConnection Open(string path, string key, bool createIfMissing)
    {
        ArgumentException.ThrowIfNullOrEmpty(key); // without one the file would not be encrypted
        if (!File.Exists(path) && !createIfMissing) throw new FileNotFoundException("Database not found. Run 'rekey init' first.", path);
        var cs = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = createIfMissing ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadWrite,
            Pooling = false,
        }.ToString();
        var conn = new SqliteConnection(cs);
        try
        {
            conn.Open();
            // SQLCipher 4's file format (AES-256, HMAC-SHA512). The library knows others, so this comes before the key.
            Exec(conn, "PRAGMA cipher = 'sqlcipher';");
            Exec(conn, "PRAGMA legacy = 4;");
            using (var cipher = conn.CreateCommand())
            {
                cipher.CommandText = "PRAGMA cipher;";
                if (cipher.ExecuteScalar() is not "sqlcipher")
                    throw new InvalidOperationException("The SQLite library in use can't encrypt; refusing to store secrets unencrypted.");
            }
            Exec(conn, $"PRAGMA key = {Quoted(key)};");
            Exec(conn, "SELECT count(*) FROM sqlite_master;");
            Exec(conn, "PRAGMA foreign_keys = ON;");
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 26) // SQLITE_NOTADB
        {
            conn.Dispose();
            throw new InvalidDataException("Cannot open the database: the key is wrong or the file is not a credential database.", ex);
        }
        Exec(conn, "PRAGMA journal_mode = WAL;");
        // Temporary tables and sort spills stay in memory, never in unencrypted temp files.
        Exec(conn, "PRAGMA temp_store = MEMORY;");
        return conn;
    }

    public bool TableExists(DbConnection conn, string table)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = $t";
        var p = cmd.CreateParameter(); p.ParameterName = "$t"; p.Value = table; cmd.Parameters.Add(p);
        return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
    }

    public string InsertReturningId(string table, string columns, string values) => $"INSERT INTO {table} ({columns}) VALUES ({values}) RETURNING id";

    // One transaction writes at a time anyway, and the next id is always above the highest.
    public void LockProject(DbConnection conn, DbTransaction tx, bool exclusive) { }
    public void BeforeCopy(DbConnection conn, DbTransaction tx, string table) { }
    public void AfterCopy(DbConnection conn, DbTransaction tx, string table) { }

    public void RekeyDatabase(DbConnection conn, string newKey)
    {
        ArgumentException.ThrowIfNullOrEmpty(newKey); // that would decrypt the file
        Exec(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
        Exec(conn, "PRAGMA journal_mode = DELETE;");
        Exec(conn, $"PRAGMA rekey = {Quoted(newKey)};");
        Exec(conn, "PRAGMA journal_mode = WAL;");
    }

    /// <summary>As SQL text, since a PRAGMA takes no parameters. SQLite's own quote() is no option: a SELECT reads the file, and that fails before the key is set.</summary>
    private static string Quoted(string key) =>
        key.Contains('\0') ? throw new ArgumentException("A key can't contain a null character.", nameof(key)) : "'" + key.Replace("'", "''") + "'";

    private static void Exec(DbConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}

internal sealed class PostgresDialect : IStoreDialect
{
    public StoreProvider Provider => StoreProvider.Postgres;
    public bool EncryptsWholeDatabase => false;
    public string IdColumn => "BIGSERIAL PRIMARY KEY";
    public string KeyText => "TEXT";
    public string LongText => "TEXT";
    public string BigInt => "BIGINT";

    public DbConnection Open(string connectionString, string key, bool createIfMissing)
    {
        var conn = new NpgsqlConnection(connectionString);
        conn.Open();
        return conn;
    }

    public bool TableExists(DbConnection conn, string table)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = @t";
        var p = cmd.CreateParameter(); p.ParameterName = "t"; p.Value = table; cmd.Parameters.Add(p);
        return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
    }

    public string InsertReturningId(string table, string columns, string values) => $"INSERT INTO {table} ({columns}) VALUES ({values}) RETURNING id";

    public void LockProject(DbConnection conn, DbTransaction tx, bool exclusive) =>
        Dialect.Run(conn, tx, $"SET LOCAL lock_timeout = '{Dialect.LockSeconds}s'; SELECT pg_advisory_xact_lock{(exclusive ? "" : "_shared")}(hashtext('rekey project'), hashtext(current_schema()))");

    public void BeforeCopy(DbConnection conn, DbTransaction tx, string table) { }

    // Never lowered: a sequence doesn't go back when the transaction is rolled back.
    public void AfterCopy(DbConnection conn, DbTransaction tx, string table) =>
        Dialect.Run(conn, tx, $"SELECT setval(s, GREATEST(nextval(s), (SELECT max(id) FROM {table}))) FROM (SELECT pg_get_serial_sequence('{table}', 'id')::regclass AS s) q");

    public void RekeyDatabase(DbConnection conn, string newKey) { }
}

internal sealed class SqlServerDialect : IStoreDialect
{
    public StoreProvider Provider => StoreProvider.SqlServer;
    public bool EncryptsWholeDatabase => false;
    public string IdColumn => "BIGINT IDENTITY(1,1) PRIMARY KEY";
    public string KeyText => "NVARCHAR(450)";
    public string LongText => "NVARCHAR(MAX)";
    public string BigInt => "BIGINT";

    public DbConnection Open(string connectionString, string key, bool createIfMissing)
    {
        var conn = new SqlConnection(connectionString);
        conn.Open();
        return conn;
    }

    public bool TableExists(DbConnection conn, string table)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT count(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = SCHEMA_NAME() AND TABLE_NAME = @t";
        var p = cmd.CreateParameter(); p.ParameterName = "@t"; p.Value = table; cmd.Parameters.Add(p);
        return Convert.ToInt64(cmd.ExecuteScalar()) > 0;
    }

    public string InsertReturningId(string table, string columns, string values) => $"INSERT INTO {table} ({columns}) OUTPUT INSERTED.id VALUES ({values})";

    public void LockProject(DbConnection conn, DbTransaction tx, bool exclusive) =>
        Dialect.Run(conn, tx, $"""
            DECLARE @name nvarchar(255) = N'rekey project ' + SCHEMA_NAME(), @result int;
            EXEC @result = sp_getapplock @Resource = @name, @LockMode = '{(exclusive ? "Exclusive" : "Shared")}', @LockOwner = 'Transaction', @LockTimeout = {Dialect.LockSeconds * 1000};
            IF @result < 0 RAISERROR('Another program is still working on this project. Try again.', 16, 1);
            """);

    public void BeforeCopy(DbConnection conn, DbTransaction tx, string table) => Dialect.Run(conn, tx, $"SET IDENTITY_INSERT {table} ON");
    public void AfterCopy(DbConnection conn, DbTransaction tx, string table) => Dialect.Run(conn, tx, $"SET IDENTITY_INSERT {table} OFF"); // the next id is already above the highest

    public void RekeyDatabase(DbConnection conn, string newKey) { }
}
