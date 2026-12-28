namespace CredRemediation.Core.Detection;

/// <summary>
/// One spelling for a file, to compare with: a POSIX path in lower case, as WSL sees it. C:\inetpub\web.config, C:/inetpub/web.config and /mnt/c/inetpub/web.config are all
/// /mnt/c/inetpub/web.config, and \\wsl.localhost\Ubuntu\srv\app.json is /srv/app.json. Only for comparing: people and scripts get the path as the host has it.
/// </summary>
public static class PathKey
{
    public static string Of(string path) => Posix(path).ToLowerInvariant();

    /// <summary>The same with upper and lower case kept, for a path that is used again later.</summary>
    public static string Posix(string path)
    {
        var p = path.Trim();
        if (p.Contains("://", StringComparison.Ordinal)) return p; // a Key Vault secret
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) p = p.StartsWith(@"\\?\unc\", StringComparison.OrdinalIgnoreCase) ? @"\\" + p[8..] : p[4..];
        if (!p.StartsWith('/')) p = p.Replace('\\', '/'); // in a Linux path it is part of a name
        var share = p.StartsWith("//", StringComparison.Ordinal);
        var parts = p.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (share && parts is [var server, _, .. var inside] && server.ToLowerInvariant() is ("wsl$" or "wsl.localhost")) return "/" + string.Join('/', inside);
        if (parts is [[(>= 'a' and <= 'z') or (>= 'A' and <= 'Z'), ':'] drive, .. var rest]) return $"/mnt/{char.ToLowerInvariant(drive[0])}" + string.Concat(rest.Select(r => "/" + r));
        return (share ? "//" : p.StartsWith('/') ? "/" : "") + string.Join('/', parts);
    }

    /// <summary>The name of the file, without folders.</summary>
    public static string FileName(string path) => Of(path) is var p ? p[(p.LastIndexOf('/') + 1)..] : p;
}
