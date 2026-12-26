namespace CredRemediation.Core.Gathering;

/// <summary>Where dotnet user-secrets keeps secrets.json for each user profile on this machine.</summary>
public static class UserSecretsLocator
{
    /// <summary>The UserSecrets folders of every profile that can be listed (skips ones access is denied to).</summary>
    public static IEnumerable<string> SecretRoots()
    {
        var roots = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            var profiles = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            foreach (var p in SafeDirs(profiles)) roots.Add(Path.Combine(p, "AppData", "Roaming", "Microsoft", "UserSecrets"));
            var appData = Environment.GetEnvironmentVariable("APPDATA");
            if (!string.IsNullOrEmpty(appData)) roots.Add(Path.Combine(appData, "Microsoft", "UserSecrets"));
        }
        else
        {
            foreach (var p in SafeDirs("/home").Append("/root").Append(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)))
                roots.Add(Path.Combine(p, ".microsoft", "usersecrets"));
        }
        return roots.Where(r => !string.IsNullOrEmpty(r)).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>The current user's UserSecrets folder.</summary>
    public static string CurrentUserRoot() => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "UserSecrets")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".microsoft", "usersecrets");

    /// <summary>
    /// Runs 'dotnet user-secrets list --id ID --json' (no project evaluation, so no project code runs) and returns the JSON
    /// between its //BEGIN and //END markers, or null when the CLI is missing or the id has no secrets.
    /// </summary>
    public static string? ReadViaCli(string userSecretsId, TimeSpan timeout)
    {
        try
        {
            if (ToolFinder.Dotnet("user-secrets", "list", "--id", userSecretsId, "--json") is not { } psi) return null;
            using var p = System.Diagnostics.Process.Start(psi);
            if (p is null) return null;
            var stdout = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(timeout)) { p.Kill(entireProcessTree: true); return null; }
            var text = stdout.Result;
            var begin = text.IndexOf("//BEGIN", StringComparison.Ordinal);
            var end = text.IndexOf("//END", StringComparison.Ordinal);
            if (p.ExitCode != 0 || begin < 0 || end <= begin) return null;
            return text[(begin + "//BEGIN".Length)..end].Trim();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return null; }
    }

    public static IEnumerable<string> CandidatePaths(string userSecretsId) =>
        SecretRoots().Select(r => Path.Combine(r, userSecretsId, "secrets.json"));

    private static IEnumerable<string> SafeDirs(string? parent)
    {
        if (string.IsNullOrEmpty(parent)) return [];
        try { return Directory.GetDirectories(parent); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }
}
