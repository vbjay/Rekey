using System.Text.RegularExpressions;
using Rekey.Core.Detection;

namespace Rekey.Core.Gathering;

/// <summary>Folders that are never scanned only because a file names them: a wrong or common value would turn into a scan of the whole computer.</summary>
public static partial class WideFolders
{
    private static readonly HashSet<string> TooWide = new(StringComparer.OrdinalIgnoreCase)
    {
        "", "/bin", "/boot", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt", "/root", "/sbin", "/tmp", "/usr", "/usr/local", "/usr/local/bin", "/usr/share", "/var", "/var/lib", "/var/log", "/var/tmp",
        "/Program Files", "/Program Files (x86)", "/ProgramData", "/Users", "/Windows",
    };
    private static readonly string[] OfTheSystem = ["/proc", "/sys", "/dev", "/run", "/var/run", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/Windows"];

    /// <param name="path">A full path in either spelling, C:\Users or /mnt/c/Users.</param>
    public static bool Has(string path)
    {
        path = PathKey.Posix(path).TrimEnd('/');
        if (PathKey.IsOnDrive(path)) path = path[6..];
        return TooWide.Contains(path) || path.Contains("/..", StringComparison.Ordinal) || Home().IsMatch(path)
            || OfTheSystem.Any(s => path.Equals(s, StringComparison.OrdinalIgnoreCase) || path.StartsWith(s + "/", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Someone's whole home folder.</summary>
    [GeneratedRegex("^/(?:home|Users)/[^/]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Home();
}
