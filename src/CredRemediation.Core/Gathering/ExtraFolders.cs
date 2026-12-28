using CredRemediation.Core.Detection;

namespace CredRemediation.Core.Gathering;

/// <summary>
/// Folders of your own that gatherers scan besides the usual places. Kept as POSIX paths, so one list serves every system:
/// C:\Windows\SomeCompanyConfig is /mnt/c/Windows/SomeCompanyConfig, as WSL sees it.
/// </summary>
public static class ExtraFolders
{
    private const int MostLength = 1000;

    /// <summary>One folder per line, in either spelling. A line that starts with # is a comment.</summary>
    public static IReadOnlyList<string> Parse(string text)
    {
        var lines = text.TrimStart('\uFEFF').Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#').ToList();
        var paths = lines.Select(l => PathKey.Posix(l.Trim('"'))).Distinct(Same).ToList();
        for (var i = 0; i < lines.Count; i++)
            if (Problem(PathKey.Posix(lines[i].Trim('"'))) is { } why)
                throw new ArgumentException($"'{PlainText.OneLine(lines[i].Length > 80 ? lines[i][..80] : lines[i])}' {why} Nothing was changed.");
        return paths;
    }

    private static string? Problem(string path)
    {
        if (path.StartsWith("//", StringComparison.Ordinal)) return "is on the network. Give folders on the scanned computers themselves.";
        if (!path.StartsWith('/')) return @"isn't a full path. Start with a drive or a slash, such as C:\Windows\SomeCompanyConfig or /srv/config.";
        if (path.Length > MostLength || path.Any(char.IsControl)) return "isn't a path.";
        if (path.Split('/').Any(p => p is "." or "..")) return "has . or .. in it. Give the full path.";
        if (path.Contains('*') || path.Contains('?')) return "has a wildcard in it. Give a folder; everything below it is scanned.";
        return IsOnDrive(path) && path.IndexOfAny(['<', '>', ':', '"', '|', '\\']) >= 0 ? "has a character that Windows doesn't allow in a path." : null;
    }

    /// <summary>The path as a computer has it, or null when it can't have it: /srv/config doesn't exist on Windows. Never a network path.</summary>
    public static string? On(string posix, bool windows)
    {
        if (Problem(posix) is not null) return null;
        if (!windows) return posix;
        return IsOnDrive(posix) ? $@"{char.ToUpperInvariant(posix[5])}:\{(posix.Length > 7 ? posix[7..].Replace('/', '\\') : "")}" : null;
    }

    /// <summary>For showing it: the Windows spelling for a folder on a drive.</summary>
    public static string Shown(string posix) => On(posix, windows: true) ?? posix;

    private static bool IsOnDrive(string p) => p.StartsWith("/mnt/", StringComparison.Ordinal) && p.Length >= 6 && char.IsAsciiLetter(p[5]) && (p.Length == 6 || p[6] == '/');

    /// <summary>Case matters on Linux, and not on a Windows drive.</summary>
    public static readonly IEqualityComparer<string> Same = EqualityComparer<string>.Create((a, b) => Key(a!) == Key(b!), p => Key(p).GetHashCode(StringComparison.Ordinal));
    private static string Key(string p) => IsOnDrive(p) ? p.ToLowerInvariant() : p;
}
