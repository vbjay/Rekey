using System.Data.Common;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Npgsql;

namespace CredRemediation.Store;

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

    /// <summary>Change the engine-level key (SQLCipher only; others do nothing).</summary>
    void RekeyDatabase(DbConnection conn, string newKey);
}

public static class Dialect
{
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
        if (!File.Exists(path) && !createIfMissing) throw new FileNotFoundException("Database not found. Run 'credrem init' first.", path);
        var cs = new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Password = key, // Microsoft.Data.Sqlite issues PRAGMA key with this (SQLCipher).
            Mode = createIfMissing ? SqliteOpenMode.ReadWriteCreate : SqliteOpenMode.ReadWrite,
            Pooling = false,
            ForeignKeys = true,
        }.ToString();
        var conn = new SqliteConnection(cs);
        try
        {
            conn.Open();
            Exec(conn, "SELECT count(*) FROM sqlite_master;");
            using (var cipher = conn.CreateCommand())
            {
                cipher.CommandText = "PRAGMA cipher_version;";
                if (cipher.ExecuteScalar() is not string v || v.Length == 0)
                    throw new InvalidOperationException("The SQLite library in use is not SQLCipher; refusing to store secrets unencrypted.");
            }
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

    public void RekeyDatabase(DbConnection conn, string newKey)
    {
        using var q = conn.CreateCommand();
        q.CommandText = "SELECT quote($k);";
        var p = q.CreateParameter(); p.ParameterName = "$k"; p.Value = newKey; q.Parameters.Add(p);
        var quoted = (string)q.ExecuteScalar()!;
        Exec(conn, "PRAGMA wal_checkpoint(TRUNCATE);");
        Exec(conn, "PRAGMA journal_mode = DELETE;");
        Exec(conn, $"PRAGMA rekey = {quoted};");
        Exec(conn, "PRAGMA journal_mode = WAL;");
    }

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

    public void RekeyDatabase(DbConnection conn, string newKey) { }
}
