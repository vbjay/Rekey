using Dapper;
using Microsoft.Data.Sqlite;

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
/// The database holds one project at a time: its findings, statuses, links, hosts and DNS settings. Exporting writes it to one encrypted file,
/// importing replaces the current project with such a file, and a new project starts empty.
/// </summary>
public sealed partial class CredentialStore
{
    public const string ProjectExtension = ".credproj";
    public const int MinProjectPassword = 12;

    /// <summary>What a person types to replace a project without saving it.</summary>
    public const string DiscardWord = "DISCARD";

    // Parents before children, so foreign keys hold while copying; deletes run in reverse.
    private static readonly string[] ProjectTables =
        ["hosts", "bundles", "files", "gather_errors", "link_groups", "credentials", "findings", "credential_links", "status_history", "dns_resolutions", "dns_suffixes"];

    private string _loadedProject = "";

    /// <summary>Export and import work on SQLite files. Server databases have their own backup tools.</summary>
    public bool CanExport => Provider == StoreProvider.Sqlite;

    public string? ProjectsFolder => CanExport ? Path.Combine(Path.GetDirectoryName(DatabasePath)!, "projects") : null;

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
        ProjectsFolder is { } folder && Directory.Exists(folder)
            ? new DirectoryInfo(folder).GetFiles("*" + ProjectExtension).OrderByDescending(f => f.LastWriteTimeUtc)
                .Select(f => new ProjectFile(f.FullName, f.Name, f.LastWriteTime, f.Length)).ToList()
            : [];

    /// <summary>
    /// Saves the whole project to one encrypted file and reads it back. Without a password the file opens with this database's key;
    /// with one it can be imported into any other credrem database. Never overwrites a file.
    /// </summary>
    public string ExportProject(string? path = null, string? password = null)
    {
        if (!CanExport) throw new InvalidOperationException($"Projects in a {Provider} database can't be exported here. Use the server's own backup tools.");
        if (password is not null && password.Length < MinProjectPassword)
            throw new ArgumentException($"Use at least {MinProjectPassword} characters for the export password: the file holds live secrets.");
        if (path is null)
        {
            Directory.CreateDirectory(ProjectsFolder!);
            var stem = Path.Combine(ProjectsFolder!, $"{Slug(ProjectName)}-{DateTime.Now:yyyyMMdd-HHmmss}");
            path = stem + ProjectExtension;
            for (var n = 2; File.Exists(path); n++) path = $"{stem}-{n}{ProjectExtension}";
        }
        path = Path.GetFullPath(path);
        if (File.Exists(path)) throw new InvalidOperationException($"{path} already exists; not overwriting it.");

        var partial = $"{path}.{Guid.NewGuid():N}.partial";
        try
        {
            _conn.Execute("VACUUM INTO @partial", new { partial }); // SQLCipher encrypts the copy with this database's key
            if (password is not null)
                using (var copy = Open(partial, _key, createIfMissing: false)) copy.Rekey(_key, password);
            using (var check = Open(partial, password ?? _key, createIfMissing: false))
                if (check.Counts() != Counts()) throw new InvalidOperationException("The project changed while it was being exported. Try again.");
            File.Move(partial, path);
            return path;
        }
        catch (Exception ex) when (ex is SqliteException or IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"Could not save the project to {path}: {ex.Message}", ex);
        }
        finally { DeleteFiles(partial); }
    }

    /// <summary>Starts an empty project. Keys, configuration and bundle files on disk are not touched.</summary>
    public ProjectChange NewProject(string? name, ProjectOptions options)
    {
        var (saved, version) = SaveCurrent(options);
        using (var scope = Begin())
        {
            StopIfChanged(version, saved);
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
        if (!CanExport) throw new InvalidOperationException($"Projects can't be imported into a {Provider} database.");
        file = Path.GetFullPath(file);
        if (!File.Exists(file)) throw new InvalidOperationException($"{file} was not found.");
        if (string.Equals(file, DatabasePath, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("That is the database that is already open.");
        if (new FileInfo(file + "-wal") is { Exists: true, Length: > 0 }) throw new InvalidOperationException($"{file} is in use by another program. Close it first.");

        var temp = Path.Combine(Path.GetDirectoryName(DatabasePath)!, $".import-{Guid.NewGuid():N}.partial"); // still encrypted
        try
        {
            File.Copy(file, temp);
            File.SetAttributes(temp, FileAttributes.Normal);
            var key = password ?? _key;
            KeyVault.Wrapped wrapped;
            string name;
            (long, long, long) counts;
            try
            {
                using var source = Open(temp, key, createIfMissing: false);
                if (source.Meta("schema_version") is var v && v != Schema.Version.ToString())
                    throw new InvalidOperationException($"{Path.GetFileName(file)} was made by a different version of credrem (format {v}, this one uses {Schema.Version}).");
                source.ListCredentials(new() { Replacements = true }); // decrypts every stored value, so a damaged file is refused before anything is replaced
                wrapped = KeyVault.Rewrap(key, _key, LoadWrapped(source._conn, null));
                name = source.ProjectName;
                counts = source.Counts();
            }
            catch (Exception ex) when (ex is InvalidDataException or SqliteException or System.Security.Cryptography.CryptographicException)
            {
                throw new InvalidOperationException($"Can't open {Path.GetFileName(file)}. " + (password is null
                    ? "It isn't a credrem project, or it needs the password it was exported with."
                    : "The password is wrong, or it isn't a credrem project. Leave the password empty if it was exported without one."), ex);
            }

            var (saved, version) = SaveCurrent(options);
            _conn.Execute("ATTACH DATABASE @temp AS source KEY @key", new { temp, key });
            try
            {
                using var scope = Begin();
                StopIfChanged(version, saved);
                Clear(keepDnsSettings: false);
                foreach (var t in ProjectTables) Exec($"INSERT INTO main.{t} SELECT * FROM source.{t}");
                // The values stay encrypted with the project's own data key; that key is now locked with this database's key.
                SaveWrapped(_conn, _tx!, wrapped, insert: false);
                SetMeta("project_name", name);
                SetMeta("project_id", Guid.NewGuid().ToString("N"));
                if (Counts() != counts) throw new InvalidOperationException("The import did not copy everything, so nothing was changed.");
                scope.Commit();
            }
            finally { _conn.Execute("DETACH DATABASE source"); }
            UseCurrentProject();
            Compact();
            return new ProjectChange(name, (int)counts.Item1, (int)counts.Item2, saved);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"Could not import {file}: {ex.Message}", ex);
        }
        finally { DeleteFiles(temp); }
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

    private (string? SavedTo, long? Version) SaveCurrent(ProjectOptions options)
    {
        if (!options.SaveCurrent || !ProjectHasData) return (null, null);
        var version = DataVersion();
        return (ExportProject(), version);
    }

    private void StopIfChanged(long? version, string? saved)
    {
        // The write lock is held here, so nothing can arrive between this check and the change.
        if (version is { } v && v != DataVersion())
            throw new InvalidOperationException($"New data arrived while the current project was being saved, so nothing was replaced. Try again. (Saved so far: {saved}.)");
    }

    /// <summary>SQLite changes this number when another connection writes.</summary>
    private long DataVersion() => Scalar<long>("PRAGMA main.data_version");

    private void Clear(bool keepDnsSettings)
    {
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

    private (long Credentials, long Hosts, long History) Counts() =>
        (Scalar<long>("SELECT count(*) FROM credentials"), Scalar<long>("SELECT count(*) FROM hosts"), Scalar<long>("SELECT count(*) FROM status_history"));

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
