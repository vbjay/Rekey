namespace Rekey.Tool;

/// <summary>
/// The NuGet servers that the 'analyzers' container may reach, as in REKEY_NUGET_HOSTS. The firewall that holds it to them is Squid, in a container of its own: docker/firewall.
/// </summary>
internal static class NugetHosts
{
    public const string Setting = "REKEY_NUGET_HOSTS";

    /// <summary>Nothing may be downloaded.</summary>
    public static bool None => Environment.GetEnvironmentVariable(Setting)?.Trim().Equals("none", StringComparison.OrdinalIgnoreCase) == true;

    /// <summary>A name with or without a port. Null when it is something else.</summary>
    internal static (string Host, int Port)? Split(string at)
    {
        var parts = at.Split(':');
        var port = 443;
        if (parts.Length > 2 || (parts.Length == 2 && (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, null, out port) || port is < 1 or > 65535))) return null;
        var host = parts[0].ToLowerInvariant();
        return host.Length is > 0 and <= 253 && host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') && !host.StartsWith('.') && !host.EndsWith('.') && !host.Contains("..") ? (host, port) : null;
    }
}
