namespace CredRemediation.Store;

/// <summary>
/// The database setting on a command line or in intake.json: a file path (SQLite) or a connection string, or where to read it:
/// "file:path" or "env:NAME", which keep a connection string with a password off the command line.
/// </summary>
public static class DatabaseTarget
{
    /// <param name="mapPath">Finds the named file from here, when intake.json was written for Docker.</param>
    public static string Read(string setting, Func<string, string>? mapPath = null)
    {
        if (setting.StartsWith("file:", StringComparison.Ordinal))
            return File.ReadAllText(mapPath is null ? setting[5..] : mapPath(setting[5..])).Trim();
        if (!setting.StartsWith("env:", StringComparison.Ordinal)) return setting;
        // Never carry on with an empty name: SQLite would open a temporary database and lose what is stored in it.
        return Environment.GetEnvironmentVariable(setting[4..]) is { Length: > 0 } value ? value
            : throw new InvalidOperationException($"Environment variable {setting[4..]} is not set.");
    }
}
