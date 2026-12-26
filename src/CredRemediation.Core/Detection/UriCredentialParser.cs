namespace CredRemediation.Core.Detection;

public sealed record UriCredential(string Scheme, string? UserName, string Password, string Host, int? Port, string? Path, string? Service);

/// <summary>Finds credentials embedded in URIs, e.g. mongodb://user:pass@host:27017/db or https://user:pass@host/.</summary>
public static class UriCredentialParser
{
    public static bool TryParse(string text, out UriCredential credential)
    {
        credential = null!;
        var schemeEnd = text.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd <= 0 || text.Contains(' ')) return false;
        var scheme = text[..schemeEnd].ToLowerInvariant();
        var rest = text[(schemeEnd + 3)..];
        var authorityEnd = IndexOfAny(rest, '/', '?', '#');
        var at = rest[..authorityEnd].LastIndexOf('@');
        if (at <= 0) return false;
        var userInfo = rest[..at];
        var colon = userInfo.IndexOf(':');
        if (colon < 0) return false; // user only, no password
        var user = Uri.UnescapeDataString(userInfo[..colon]);
        var password = Uri.UnescapeDataString(userInfo[(colon + 1)..]);
        if (password.Length == 0) return false;

        var hostPart = rest[(at + 1)..];
        var pathStart = IndexOfAny(hostPart, '/', '?', '#');
        var authority = hostPart[..pathStart];
        string? path = pathStart < hostPart.Length && hostPart[pathStart] == '/' ? hostPart[(pathStart + 1)..].Split('?', '#')[0] : null;
        // mongodb can list several hosts: take the first for endpoint purposes.
        authority = authority.Split(',')[0];
        string host = authority;
        int? port = null;
        if (authority.StartsWith('['))
        {
            var close = authority.IndexOf(']');
            if (close > 0)
            {
                host = authority[1..close];
                if (close + 2 <= authority.Length && authority.Length > close + 1 && authority[close + 1] == ':' && int.TryParse(authority[(close + 2)..], out var p6)) port = p6;
            }
        }
        else
        {
            var pc = authority.LastIndexOf(':');
            if (pc > 0 && int.TryParse(authority[(pc + 1)..], out var p))
            {
                host = authority[..pc];
                port = p;
            }
        }
        if (host.Length == 0) return false;

        var service = scheme switch
        {
            "mongodb" or "mongodb+srv" => "mongodb",
            "postgres" or "postgresql" => "postgres",
            "mysql" => "mysql",
            "redis" or "rediss" => "redis",
            "amqp" or "amqps" => "amqp",
            "sqlserver" or "mssql" => "sqlserver",
            "ftp" => "ftp",
            "sftp" => "sftp",
            "ssh" => "ssh",
            "ldap" => "ldap",
            "ldaps" => "ldaps",
            "smtp" or "smtps" => "smtp",
            "http" => "http",
            "https" => "https",
            _ => scheme,
        };
        credential = new UriCredential(scheme, user.Length == 0 ? null : user, password, host.ToLowerInvariant(), port, string.IsNullOrEmpty(path) ? null : path, service);
        return true;
    }

    private static int IndexOfAny(string s, params char[] chars)
    {
        var i = s.IndexOfAny(chars);
        return i < 0 ? s.Length : i;
    }
}
