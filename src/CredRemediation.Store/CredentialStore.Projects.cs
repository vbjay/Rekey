using CredRemediation.Core.Logging;
using Dapper;
using Microsoft.Data.Sqlite;
using System.Data.Common;

namespace CredRemediation.Store;

public sealed record ProjectOptions
{
    /// <summary>Export the current project before replacing it. Nothing is replaced unless that file was saved and read back.</summary>
    public bool SaveCurrent { get; init; } = true;
    /// <summary>New project only: carry over the DNS suffixes and aliases people entered.</summary>
    public bool KeepDnsSettings { get; init; } = true;
}

/// <summary>What replacing the project did. <paramref name="SavedTo"/> is null when the old one was empty or deliberately not saved.</summary>
public sealed record ProjectChange(string Project, int Credentials, int Hosts, string? SavedTo);

/// <summary>An exported project in the projects folder.</summary>
public sealed record ProjectFile(string Path, string Name, DateTime Saved, long Size);

/// <summary>
/// The database holds one project at a time: its findings, statuses, links, hosts, web farms and DNS settings. Exporting writes it to one encrypted file,
/// importing replaces the current project with such a file, and a new project starts empty.
/// </summary>
public sealed partial class CredentialStore
{
    public const string ProjectExtension = ".credproj";
    public const int MinProjectPassword = 12;

    /// <summary>What a person types to replace a project without saving it.</summary>
    public const string DiscardWord = "DISCARD";

    /// <summary>Whether someone typed that word, in capitals or not.</summary>
    public static bool IsDiscard(string? typed) => string.Equals(typed?.Trim(), DiscardWord, StringComparison.OrdinalIgnoreCase);

    /// <summary>What a viewer says when the current project won't be saved.</summary>
    public const string DiscardWarning = "The current project will be lost.";

    // Parents before children, so foreign keys hold while copying; deletes run in reverse.
    private static readonly string[] ProjectTables =
        ["hosts", "bundles", "files", "gather_errors", "link_groups", "credentials", "findings", "credential_links", "status_history", "dns_resolutions", "dns_suffixes"];

    private string _loadedProject = "";

    /// <summary>Where exported projects go: beside a SQLite file. Whoever opens a database on a server says where; otherwise it is the current folder.</summary>
    public string ProjectsFolder { get => field ??= Path.Combine(Provider == StoreProvider.Sqlite ? Path.GetDirectoryName(DatabasePath)! : Environment.CurrentDirectory, "projects"); set; }

    /// <summary>Changes each time another project takes over the database. Empty for a database that never had one replaced.</summary>
    public string ProjectId => Meta("project_id") ?? "";

    public string ProjectName => Meta("project_name") ?? "";

    public void RenameProject(string? name)
    {
        using var scope = Begin();
        SetMeta("project_name", CleanName(name));
        scope.Commit();
    }

    /// <summary>True when replacing the project would lose something.</summary>
    public bool ProjectHasData =>
        Scalar<long>("SELECT count(*) FROM bundles") + Scalar<long>("SELECT count(*) FROM credentials") + Scalar<long>("SELECT count(*) FROM dns_suffixes")
        + Scalar<long>("SELECT count(*) FROM dns_resolutions WHERE source = 'manual'") > 0;

    public IReadOnlyList<ProjectFile> ProjectFiles() =>
        Directory.Exists(ProjectsFolder)
            ? new DirectoryInfo(ProjectsFolder).GetFiles("*" + ProjectExtension).OrderByDescending(f => f.LastWriteTimeUtc)
                .Select(f => new ProjectFile(f.FullName, f.Name, f.LastWriteTime, f.Length)).ToList()
            : [];

    /// <summary>
    /// Saves the whole project to one encrypted file and reads it back. Without a password the file opens with this database's key;
    /// with one it can be imported into any other credrem database. The file is the same whichever engine the project was in. Never overwrites a file.
    /// </summary>
    public string ExportProject(string? path = null, string? password = null)
    {
        if (password is not null && password.Length < MinProjectPassword)
            throw new ArgumentException($"Use at least {MinProjectPassword} characters for the export password: the file holds live secrets.");
        if (path is null)
        {
            Directory.CreateDirectory(ProjectsFolder);
            var stem = Path.Combine(ProjectsFolder, $"{Slug(ProjectName)}-{DateTime.Now:yyyyMMdd-HHmmss}");
            path = stem + ProjectExtension;
            for (var n = 2; File.Exists(path); n++) path = $"{stem}-{n}{ProjectExtension}";
        }
        path = Path.GetFullPath(path);
        if (File.Exists(path)) throw new InvalidOperationException($"{path} already exists; not overwriting it.");

        var partial = $"{path}.{Guid.NewGuid():N}.partial";
        try
        {
            using var still = Begin(exclusive: true); // nobody writes while this copies; reading goes on
            using (var copy = Open(partial, _key)) // SQLCipher encrypts the file with this database's key
            {
                using (var scope = copy.Begin())
                {
                    CopyProject(this, copy);
                    // The values stay encrypted with the project's own data key, which is locked with the database key.
                    SaveWrapped(copy._conn, copy._tx!, LoadWrapped(_conn, _tx), insert: false);
                    foreach (var name in new[] { "project_name", "project_id", "created_at", FarmsKey })
                        if (Meta(name) is { } value) copy.SetMeta(name, value);
                    scope.Commit();
                }
                if (password is not null) copy.Rekey(_key, password);
            }
            using (var check = Open(partial, password ?? _key, createIfMissing: false))
                if (!check.Counts().SequenceEqual(Counts())) throw new InvalidOperationException("The export did not copy everything, so it was not kept.");
            File.Move(partial, path);
            return path;
        }
        catch (Exception ex) when (ex is DbException or IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"Could not save the project to {path}: {ex.Message}", ex);
        }
        finally { DeleteFiles(partial); }
    }

    /// <summary>Starts an empty project. Keys, configuration and bundle files on disk are not touched.</summary>
    public ProjectChange NewProject(string? name, ProjectOptions options)
    {
        string? saved;
        using (var scope = Begin(exclusive: true))
        {
            saved = SaveCurrent(options);
            Clear(options.KeepDnsSettings);
            SetMeta("project_name", CleanName(name));
            SetMeta("project_id", Guid.NewGuid().ToString("N"));
            SetMeta("created_at", Now());
            scope.Commit();
        }
        _loadedProject = ProjectId; // the data key is unchanged
        Compact();
        return new ProjectChange(ProjectName, 0, 0, saved);
    }

    /// <summary>Replaces the current project with an exported one. All or nothing, and the file itself is not changed.</summary>
    public ProjectChange ImportProject(string file, string? password, ProjectOptions options)
    {
        file = Path.GetFullPath(file);
        if (!File.Exists(file)) throw new InvalidOperationException($"{file} was not found.");
        if (string.Equals(file, DatabasePath, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("That is the database that is already open.");
        if (new FileInfo(file + "-wal") is { Exists: true, Length: > 0 }) throw new InvalidOperationException($"{file} is in use by another program. Close it first.");

        var temp = Path.Combine(Directory.CreateDirectory(Path.GetDirectoryName(ProjectsFolder)!).FullName, $".import-{Guid.NewGuid():N}.partial"); // still encrypted
        try
        {
            File.Copy(file, temp);
            File.SetAttributes(temp, FileAttributes.Normal);
            var key = password ?? _key;
            using var source = OpenExported(temp, file, key, password is not null);
            var wrapped = KeyVault.Rewrap(key, _key, LoadWrapped(source._conn, null));
            var name = source.ProjectName;
            string? saved;
            using (var scope = Begin(exclusive: true))
            {
                saved = SaveCurrent(options);
                Clear(keepDnsSettings: false);
                CopyProject(source, this);
                // The values stay encrypted with the project's own data key; that key is now locked with this database's key.
                SaveWrapped(_conn, _tx!, wrapped, insert: false);
                SetMeta("project_name", name);
                if (source.Meta(FarmsKey) is { } farms) SetMeta(FarmsKey, farms);
                SetMeta("project_id", Guid.NewGuid().ToString("N"));
                if (!Counts().SequenceEqual(source.Counts())) throw new InvalidOperationException("The import did not copy everything, so nothing was changed.");
                scope.Commit();
            }
            UseCurrentProject();
            Compact();
            return new ProjectChange(name, (int)Scalar<long>("SELECT count(*) FROM credentials"), (int)Scalar<long>("SELECT count(*) FROM hosts"), saved);
        }
        catch (Exception ex) when (ex is DbException or IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"Could not import {file}, so nothing was changed: {ex.Message}", ex);
        }
        finally { DeleteFiles(temp); }
    }

    /// <summary>Opens a copy of an exported project and reads every value in it, so a damaged file is refused before anything is replaced.</summary>
    private static CredentialStore OpenExported(string temp, string file, string key, bool hasPassword)
    {
        CredentialStore? source = null;
        try
        {
            source = Open(temp, key, createIfMissing: false);
            if (source.Meta("schema_version") is var v && v != Schema.Version.ToString())
                throw new InvalidOperationException($"{Path.GetFileName(file)} was made by a different version of credrem (format {v}, this one uses {Schema.Version}).");
            source.ListCredentials(new() { Replacements = true });
            return source;
        }
        catch (Exception ex)
        {
            source?.Dispose();
            if (ex is not (InvalidDataException or SqliteException or System.Security.Cryptography.CryptographicException)) throw;
            throw new InvalidOperationException($"Can't open {Path.GetFileName(file)}. " + (hasPassword
                ? "The password is wrong, or it isn't a credrem project. Leave the password empty if it was exported without one."
                : "It isn't a credrem project, or it needs the password it was exported with."), ex);
        }
    }

    /// <summary>Copies every row, with its number, between databases of any engine. Both hold the same tables; only the column types differ.</summary>
    private static void CopyProject(CredentialStore from, CredentialStore to)
    {
        foreach (var table in ProjectTables)
            Spans.Run("copy table", span =>
            {
                using var read = from._conn.CreateCommand();
                (read.CommandText, read.Transaction) = ($"SELECT * FROM {table}", from._tx);
                using var rows = read.ExecuteReader();
                var columns = Enumerable.Range(0, rows.FieldCount).Select(rows.GetName).ToList();
                using var write = to._conn.CreateCommand();
                (write.CommandText, write.Transaction) = ($"INSERT INTO {table} ({string.Join(", ", columns)}) VALUES ({string.Join(", ", columns.Select(c => "@" + c))})", to._tx);
                var numbered = columns.Contains("id") && table != "bundles"; // a bundle's id is its GUID
                if (numbered) to._dialect.BeforeCopy(to._conn, to._tx!, table);
                var count = 0;
                while (rows.Read())
                {
                    write.Parameters.Clear();
                    for (var i = 0; i < columns.Count; i++)
                    {
                        var p = write.CreateParameter();
                        (p.ParameterName, p.Value) = ("@" + columns[i], rows.GetValue(i));
                        write.Parameters.Add(p);
                    }
                    write.ExecuteNonQuery();
                    count++;
                }
                if (numbered) to._dialect.AfterCopy(to._conn, to._tx!, table);
                span.With("Table", table).With("Rows", count);
                return count;
            });
    }

    /// <summary>An imported project brings its own data key. Every open connection (viewer, intake) notices here and switches to it.</summary>
    private void UseCurrentProject()
    {
        var id = ProjectId;
        if (id == _loadedProject) return;
        var vault = KeyVault.Unlock(_key, LoadWrapped(_conn, _tx));
        _vault.Dispose();
        _vault = vault;
        _loadedProject = id;
    }

    private string? SaveCurrent(ProjectOptions options) => options.SaveCurrent && ProjectHasData ? ExportProject() : null;

    private void Clear(bool keepDnsSettings)
    {
        Exec("DELETE FROM meta WHERE name = @name", new { name = FarmsKey });
        foreach (var t in ProjectTables.Reverse())
        {
            if (keepDnsSettings && t == "dns_suffixes") continue;
            Exec($"DELETE FROM {t}{(keepDnsSettings && t == "dns_resolutions" ? " WHERE source <> 'manual'" : "")}");
        }
    }

    private void Compact()
    {
        if (Provider != StoreProvider.Sqlite) return;
        // The old rows are already gone; this drops their emptied (still encrypted) pages. A busy database just keeps them as free space.
        try
        {
            _conn.Execute("VACUUM");
            _conn.Execute("PRAGMA wal_checkpoint(TRUNCATE)");
        }
        catch (SqliteException) { }
    }

    private List<long> Counts() => ProjectTables.Select(t => Scalar<long>($"SELECT count(*) FROM {t}")).ToList();

    private string? Meta(string name) => QueryFirstOrDefault<string>("SELECT value FROM meta WHERE name = @name", new { name });

    private void SetMeta(string name, string value)
    {
        if (Exec("UPDATE meta SET value = @value WHERE name = @name", new { name, value }) == 0)
            Exec("INSERT INTO meta (name, value) VALUES (@name, @value)", new { name, value });
    }

    private static string CleanName(string? name)
    {
        var clean = new string((name ?? "").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return clean.Length <= 80 ? clean : throw new ArgumentException("Use at most 80 characters for the project name.");
    }

    private static string Slug(string name)
    {
        var s = string.Join("-", new string(name.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : ' ').ToArray()).Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return s.Length == 0 ? "project" : s;
    }

    private static void DeleteFiles(string path)
    {
        foreach (var f in new[] { path, path + "-wal", path + "-shm", path + "-journal" })
            try { File.Delete(f); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
