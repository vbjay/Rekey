using System.Net;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Detection;

/// <summary>Turns server strings like "tcp:sql01.corp.local,1433", "10.0.0.5\SQLEXPRESS" or "." into a normalized endpoint.</summary>
public static class EndpointParser
{
    public static CredentialEndpoint? FromServer(string? server, int? port, string? login, string? service, string? localMachineName)
    {
        if (string.IsNullOrWhiteSpace(server)) return null;
        var s = server.Trim();

        // SQL Server protocol prefixes.
        foreach (var prefix in new[] { "tcp:", "np:", "lpc:", "admin:" })
            if (s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { s = s[prefix.Length..]; break; }

        // Several hosts (failover / postgres multi-host): take the first.
        if (service != "sqlserver" && s.Contains(','))
        {
            // Postgres/MySQL multi host lists use commas; SQL Server uses ",port".
            var parts = s.Split(',');
            if (!int.TryParse(parts[^1], out _)) s = parts[0];
        }

        string? instance = null;
        int? effectivePort = port;

        var comma = s.LastIndexOf(',');
        if (comma > 0 && int.TryParse(s[(comma + 1)..].Trim(), out var cp))
        {
            effectivePort ??= cp;
            s = s[..comma];
        }

        var slash = s.IndexOf('\\');
        if (slash > 0)
        {
            instance = s[(slash + 1)..].Trim().ToUpperInvariant();
            s = s[..slash];
            if (instance.Length == 0 || instance == "MSSQLSERVER") instance = null;
        }

        // host:port (non SQL Server style), but leave bare IPv6 addresses alone.
        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            if (close > 0)
            {
                if (s.Length > close + 2 && s[close + 1] == ':' && int.TryParse(s[(close + 2)..], out var p6)) effectivePort ??= p6;
                s = s[1..close];
            }
        }
        else if (s.Count(c => c == ':') == 1)
        {
            var c = s.IndexOf(':');
            if (int.TryParse(s[(c + 1)..], out var hp)) { effectivePort ??= hp; s = s[..c]; }
        }

        var host = s.Trim().ToLowerInvariant();
        if (host.Length == 0) return null;
        var isLocal = host is "." or "(local)" or "localhost" or "(localdb)" or "127.0.0.1" or "::1" or "local";
        if (host.StartsWith("(localdb)", StringComparison.Ordinal)) isLocal = true;
        if (isLocal && !string.IsNullOrEmpty(localMachineName)) host = localMachineName.ToLowerInvariant();

        return new CredentialEndpoint
        {
            Host = host,
            Port = effectivePort,
            Instance = instance,
            Login = string.IsNullOrWhiteSpace(login) ? null : login.Trim().ToLowerInvariant(),
            Service = service,
            IsLocal = isLocal,
        };
    }

    public static bool IsIpAddress(string host) => IPAddress.TryParse(host, out _);

    /// <summary>Builds the scope string that keeps equal passwords for different logins/servers apart.</summary>
    public static string ScopeFor(CredentialEndpoint? e) =>
        e is null ? "" : $"{e.Service ?? "?"}|{e.Host}|{e.EffectivePort?.ToString() ?? ""}|{e.Instance ?? ""}|{e.Login ?? ""}";
}
