using Rekey.Core.Detection;

namespace Rekey.Core.Gathering;

/// <summary>
/// Folders of your own that gatherers scan besides the usual places. Kept as POSIX paths, so one list serves every system:
/// C:\Windows\SomeCompanyConfig is /mnt/c/Windows/SomeCompanyConfig, as WSL sees it.
/// </summary>
public static class ExtraFolders
{
    private const int MostLength = 1000;
    private static readonly string[] NotFiles = ["/proc", "/sys", "/dev", "/run"]; // the scanner skips them too

    /// <summary>One folder per line, in either spelling. A line that starts with # is a comment.</summary>
    public static IReadOnlyList<string> Parse(string text)
    {
        var lines = text.TrimStart('\uFEFF').Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#').ToList();
        foreach (var l in lines)
            if (Refused(l) is { } why)
                throw new ArgumentException($"'{PlainText.OneLine(l.Length > 80 ? l[..80] : l)}' {why} Nothing was changed.");
        return lines.Select(l => PathKey.Posix(Typed(l))).Distinct(Same).ToList();
    }

    private static string Typed(string line) => line.Length > 1 && line[0] == '"' && line[^1] == '"' ? line[1..^1] : line;

    /// <summary>Why a folder can't be on the list, to put after its name, or null when it can.</summary>
    public static string? Refused(string folder)
    {
        var path = Typed(folder);
        // \srv\config is on whichever drive is current on Windows. It isn't the Linux folder /srv/config.
        return path.StartsWith('\\') && !path.StartsWith(@"\\", StringComparison.Ordinal)
            ? "has no drive. Give the full path, such as C:\\Windows\\SomeCompanyConfig, or /srv/config for a Linux folder." : Problem(PathKey.Posix(path));
    }

    private static string? Problem(string path)
    {
        if (path.StartsWith("//", StringComparison.Ordinal)) return "is on the network. Give folders on the scanned computers themselves.";
        if (!path.StartsWith('/')) return @"isn't a full path. Start with a drive or a slash, such as C:\Windows\SomeCompanyConfig or /srv/config.";
        if (path.Length > MostLength || path.Any(char.IsControl)) return "isn't a path.";
        if (path.Split('/').Any(p => p is "." or "..")) return "has . or .. in it. Give the full path.";
        if (path.Contains('*') || path.Contains('?')) return "has a wildcard in it. Give a folder; everything below it is scanned.";
        if (System.Array.Exists(NotFiles, d => path == d || path.StartsWith(d + "/", StringComparison.Ordinal))) return "is part of the running system, not a folder with files.";
        return PathKey.IsOnDrive(path) && path.IndexOfAny(['<', '>', ':', '"', '|', '\\']) >= 0 ? "has a character that Windows doesn't allow in a path." : null;
    }

    /// <summary>The path as a computer has it, or null when it can't have it: /srv/config doesn't exist on Windows. Never a network path.</summary>
    public static string? On(string posix, bool windows)
    {
        if (Problem(posix) is not null) return null;
        if (!windows) return posix;
        return PathKey.IsOnDrive(posix) ? $@"{char.ToUpperInvariant(posix[5])}:\{(posix.Length > 7 ? posix[7..].Replace('/', '\\') : "")}" : null;
    }

    /// <summary>For showing it: the Windows spelling for a folder on a drive.</summary>
    public static string Shown(string posix) => On(posix, windows: true) ?? posix;

    /// <summary>Case matters on Linux, and not on a Windows drive.</summary>
    public static readonly IEqualityComparer<string> Same = EqualityComparer<string>.Create((a, b) => PathKey.Of(a!) == PathKey.Of(b!), p => PathKey.Of(p).GetHashCode(StringComparison.Ordinal));
}
