namespace Rekey.Core.Detection;

/// <summary>
/// One spelling for a file, to compare with: a POSIX path, as WSL sees it. C:\Inetpub\web.config, C:/inetpub/web.config and /mnt/c/inetpub/web.config are all
/// /mnt/c/inetpub/web.config, and \\wsl.localhost\Ubuntu\srv\app.json is /srv/app.json. Only for comparing: people and scripts get the path as the host has it.
/// Drives and shares are in lower case. Any other Linux path stays exactly as it is, because there App.json and app.json are two files.
/// </summary>
public static class PathKey
{
    public static string Of(string path) => Posix(path) is var p && p.StartsWith('/') && !p.StartsWith("//", StringComparison.Ordinal) && !IsOnDrive(p) ? p : p.ToLowerInvariant();

    /// <summary>On a Windows drive: /mnt/c or below it. Not /mnt/data, and not /mnt/C, which WSL never makes.</summary>
    public static bool IsOnDrive(string posix) => posix.StartsWith("/mnt/", StringComparison.Ordinal) && posix.Length >= 6 && char.IsAsciiLetterLower(posix[5]) && (posix.Length == 6 || posix[6] == '/');

    /// <summary>The same with upper and lower case kept, for a path that is used again later.</summary>
    public static string Posix(string path)
    {
        var linux = path.StartsWith('/'); // everything can be part of a name there, also a backslash, a colon and a space at the end
        var p = linux ? path : path.Trim();
        if (!linux && p.Contains("://", StringComparison.Ordinal)) return p; // an address, such as that of a secret in a vault
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) p = p.StartsWith(@"\\?\unc\", StringComparison.OrdinalIgnoreCase) ? @"\\" + p[8..] : p[4..];
        if (!linux) p = p.Replace('\\', '/');
        var share = p.StartsWith("//", StringComparison.Ordinal);
        var parts = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (share && parts is [var server, _, .. var inside] && server.ToLowerInvariant() is ("wsl$" or "wsl.localhost")) return "/" + string.Join('/', inside);
        if (!linux && parts is [[(>= 'a' and <= 'z') or (>= 'A' and <= 'Z'), ':'] drive, .. var rest]) return $"/mnt/{char.ToLowerInvariant(drive[0])}" + string.Concat(rest.Select(r => "/" + r));
        return (share ? "//" : p.StartsWith('/') ? "/" : "") + string.Join('/', parts);
    }

    /// <summary>The name of the file in lower case, without folders. For comparing files of different computers.</summary>
    public static string FileName(string path) => Of(path).ToLowerInvariant() is var p ? p[(p.LastIndexOf('/') + 1)..] : p;
}
