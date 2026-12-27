namespace CredRemediation.Tool;

/// <summary>What the web viewer shows when it lost the program behind it: the command that starts it again. Null when it isn't known.</summary>
public sealed record Relaunch(string? Command)
{
    /// <summary>The command this program was started with, for a PowerShell or sh terminal in any folder. 'credrem serve' takes no secrets on its command line, only where they are.</summary>
    /// <param name="webInConfig">The config already starts the web viewer.</param>
    public static Relaunch Current(bool webInConfig)
    {
        if (GathererBuilder.Alone) return new($"docker start {Environment.MachineName} && docker exec {Environment.MachineName} get-viewer"); // a container's name for itself is its id
        if (GathererBuilder.InContainer) return new("docker compose up -d && docker compose exec intake get-viewer");
        var all = Environment.GetCommandLineArgs();
        if (Environment.ProcessPath is not { } program || all.Length < 2 || all[1] != "serve") return new((string?)null);
        // Started with 'dotnet credrem.dll serve': the first argument is the DLL.
        var dll = Path.GetFileNameWithoutExtension(program).Equals("dotnet", StringComparison.OrdinalIgnoreCase) ? Path.GetFullPath(all[0]) : null;
        return new(Text(OperatingSystem.IsWindows(), Environment.CurrentDirectory, [program, .. dll is null ? Array.Empty<string>() : [dll], .. WithWeb(all[1..], webInConfig)]));
    }

    /// <summary>The same arguments, with the web viewer on: it may have been opened later, by typing 'gui'.</summary>
    internal static string[] WithWeb(string[] args, bool webInConfig)
    {
        var at = Array.FindIndex(args, a => a == "--gui" || a.StartsWith("--gui=", StringComparison.Ordinal) || a.StartsWith("--gui:", StringComparison.Ordinal));
        if (at < 0) return webInConfig ? args : [.. args, "--gui", "web"];
        var separate = args[at] == "--gui" && at + 1 < args.Length && args[at + 1] is "web" or "desktop" or "none";
        return [.. args[..at], "--gui", "web", .. args[(at + (separate ? 2 : 1))..]];
    }

    internal static string Text(bool windows, string folder, string[] command)
    {
        string Quote(string s) => s.Length > 0 && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '/' or ':' or '=' || windows && c == '\\') ? s
            : windows ? $"'{s.Replace("'", "''")}'" : $"'{s.Replace("'", "'\\''")}'";
        var line = string.Join(' ', command.Select(Quote));
        // PowerShell takes a quoted name for text, unless "&" is before it.
        return windows ? $"cd {Quote(folder)}; & {line}" : $"cd {Quote(folder)} && {line}";
    }
}
