using System.Data.Common;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Detection;

/// <summary>What a connection string contains, split into the secret part and the non-secret context.</summary>
public sealed record ParsedConnectionString
{
    public string? Password { get; init; }
    public string? UserName { get; init; }
    public string? Server { get; init; }
    public int? Port { get; init; }
    public string? Database { get; init; }
    public string? Service { get; init; }
    /// <summary>The password is in ODBC's braces, which the remediation scripts don't write.</summary>
    public bool Braced { get; init; }
    public bool IntegratedSecurity { get; init; }
    public List<(string Key, string Value, CredentialKind Kind)> OtherSecrets { get; init; } = [];
}

public static partial class ConnectionStringParser
{
    private static readonly string[] PasswordKeys = ["password", "pwd", "pass", "passwd", "psw"];
    private static readonly string[] UserKeys = ["user id", "userid", "uid", "user", "username", "user name", "login"];
    private static readonly string[] ServerKeys = ["server", "data source", "datasource", "host", "hostname", "address", "addr", "network address", "endpoint", "dsn"];
    private static readonly string[] DatabaseKeys = ["database", "initial catalog", "dbname", "catalog", "db"];

    /// <summary>
    /// Parses ADO.NET style (key=value;...) and URI style (scheme://user:pass@host:port/db) connection strings.
    /// Entity Framework "metadata=...;provider connection string=..." values are unwrapped.
    /// Returns null when the text does not look like a connection string at all.
    /// </summary>
    public static ParsedConnectionString? Parse(string text, string? providerName = null)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        text = text.Trim();

        if (text.StartsWith("jdbc:", StringComparison.OrdinalIgnoreCase)) return ParseJdbc(text["jdbc:".Length..]);

        if (UriCredentialParser.TryParse(text, out var uriCred))
        {
            return new ParsedConnectionString
            {
                Password = uriCred.Password,
                UserName = uriCred.UserName,
                Server = uriCred.Host,
                Port = uriCred.Port,
                Database = uriCred.Path,
                Service = uriCred.Service,
            };
        }

        if (!text.Contains('=')) return null;

        var dict = Read(text, odbc: false);
        // ODBC quotes with braces instead: Driver={SQL Server};Pwd={a;b}}c} has the password a;b}c.
        var braced = false;
        if ((dict is null || dict.ContainsKey("driver") || dict.ContainsKey("dsn")) && Read(text, odbc: true) is { } odbc && (odbc.ContainsKey("driver") || odbc.ContainsKey("dsn")))
        {
            dict = odbc;
            foreach (var (k, v) in odbc.Where(x => x.Value.Length > 1 && x.Value[0] == '{' && x.Value[^1] == '}').ToList())
            {
                dict[k] = v[1..^1].Replace("}}", "}");
                braced |= PasswordKeys.Contains(k, StringComparer.OrdinalIgnoreCase);
            }
        }
        if (dict is null) return null;

        // Entity Framework wrapper.
        if (dict.TryGetValue("provider connection string", out var inner))
        {
            dict.TryGetValue("provider", out var efProvider);
            return Parse(inner, providerName ?? efProvider);
        }

        string? Get(string[] keys) => keys.Select(k => dict.TryGetValue(k, out var v) ? v : null).FirstOrDefault(v => !string.IsNullOrEmpty(v));

        var others = new List<(string, string, CredentialKind)>();
        foreach (var (k, v) in dict)
        {
            if (string.IsNullOrEmpty(v)) continue;
            var nk = SecretHeuristics.NormalizeName(k);
            if (nk == "accountkey") others.Add((k, v, CredentialKind.StorageAccountKey));
            else if (nk is "sharedaccesskey" or "sharedaccesssignature") others.Add((k, v, CredentialKind.SharedAccessKey));
            else if (nk is "clientsecret" or "appsecret") others.Add((k, v, CredentialKind.ClientSecret));
            else if (nk is "sslpassword" or "certificatepassword" or "keystorepassword" or "truststorepassword") others.Add((k, v, CredentialKind.Password));
            else if (nk is "apikey" or "accesskey" or "authkey" or "token") others.Add((k, v, CredentialKind.ApiKey));
        }

        var server = Get(ServerKeys);
        var password = Get(PasswordKeys);
        var looksLikeConnectionString = server is not null || password is not null || others.Count > 0 || Get(DatabaseKeys) is not null
                                        || dict.ContainsKey("endpoint") || dict.ContainsKey("accountname");
        if (!looksLikeConnectionString) return null;

        var integrated = dict.TryGetValue("integrated security", out var isec) && IsTrue(isec)
                         || dict.TryGetValue("trusted_connection", out var tc) && IsTrue(tc);

        int? port = null;
        if (dict.TryGetValue("port", out var portText) && int.TryParse(portText, out var p)) port = p;

        return new ParsedConnectionString
        {
            Braced = braced,
            Password = password,
            UserName = Get(UserKeys),
            Server = server,
            Port = port,
            Database = Get(DatabaseKeys),
            Service = DetectService(dict, providerName),
            IntegratedSecurity = integrated,
            OtherSecrets = others,
        };
    }

    /// <summary>Java's forms: sqlserver://host\\instance:port;user=u;password=p, mysql://host/db?user=u&amp;password=p and oracle:thin:u/p@host:port:sid.</summary>
    private static ParsedConnectionString? ParseJdbc(string text)
    {
        if (OracleThin().Match(text) is { Success: true } o)
            return new() { UserName = o.Groups["user"].Value, Password = o.Groups["pw"].Value, Server = o.Groups["host"].Value, Port = int.TryParse(o.Groups["port"].Value, out var op) ? op : null, Service = "oracle" };
        var at = text.IndexOf("://", StringComparison.Ordinal);
        if (at <= 0) return null;
        if (UriCredentialParser.TryParse(text, out var u)) return new() { Password = u.Password, UserName = u.UserName, Server = u.Host, Port = u.Port, Database = u.Path, Service = u.Service };
        var scheme = text[..at].ToLowerInvariant();
        var service = scheme switch { "sqlserver" or "jtds:sqlserver" => "sqlserver", "postgresql" => "postgres", "mysql" or "mariadb" => "mysql", _ => scheme };
        var rest = text[(at + 3)..];
        var end = rest.IndexOfAny(['/', ';', '?']);
        var server = end < 0 ? rest : rest[..end];
        int? port = null;
        if (server.LastIndexOf(':') is > 0 and var c && int.TryParse(server[(c + 1)..], out var p)) (server, port) = (server[..c], p);
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var options = rest.IndexOfAny([';', '?']) is >= 0 and var q ? rest[(q + 1)..] : "";
        foreach (var pair in options.Split(rest.Contains('?') ? '&' : ';').Select(x => x.Split('=', 2)).Where(x => x.Length == 2))
            values.TryAdd(pair[0].Trim(), rest.Contains('?') ? Uri.UnescapeDataString(pair[1]) : pair[1].Trim('{', '}'));
        var path = end >= 0 && rest[end] == '/' ? rest[(end + 1)..].Split(';', '?')[0] : "";
        return new()
        {
            Server = server, Port = port, Service = service, Password = values.GetValueOrDefault("password"), UserName = values.GetValueOrDefault("user") ?? values.GetValueOrDefault("userName"),
            Database = values.GetValueOrDefault("databaseName") ?? values.GetValueOrDefault("database") ?? (path.Length > 0 ? path : null),
        };
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"^oracle:\w+:(?<user>[^/@]+)/(?<pw>[^@]+)@(?://)?(?<host>[^:/]+)(?::(?<port>\d+))?", System.Text.RegularExpressions.RegexOptions.IgnoreCase)]
    private static partial System.Text.RegularExpressions.Regex OracleThin();

    private static Dictionary<string, string>? Read(string text, bool odbc)
    {
        try
        {
            var builder = new DbConnectionStringBuilder(odbc) { ConnectionString = text };
            return builder.Keys.Cast<string>().ToDictionary(k => k, k => builder[k]?.ToString() ?? "", StringComparer.OrdinalIgnoreCase);
        }
        catch (ArgumentException) { return null; }
    }

    private static bool IsTrue(string v) => v.Equals("true", StringComparison.OrdinalIgnoreCase)
                                             || v.Equals("sspi", StringComparison.OrdinalIgnoreCase)
                                             || v.Equals("yes", StringComparison.OrdinalIgnoreCase);

    private static string? DetectService(Dictionary<string, string> d, string? providerName)
    {
        var p = providerName?.ToLowerInvariant() ?? "";
        if (p.Contains("npgsql") || p.Contains("postgres")) return "postgres";
        if (p.Contains("mysql") || p.Contains("mariadb")) return "mysql";
        if (p.Contains("oracle")) return "oracle";
        if (p.Contains("sqlite")) return "sqlite";
        if (p.Contains("sqlclient") || p.Contains("sqlserver")) return "sqlserver";
        if (d.ContainsKey("accountname") || d.ContainsKey("defaultendpointsprotocol")) return "azure-storage";
        if (d.ContainsKey("sharedaccesskeyname")) return "azure-servicebus";
        if (d.ContainsKey("initial catalog") || d.ContainsKey("trustservercertificate") || d.ContainsKey("multipleactiveresultsets")
            || d.ContainsKey("integrated security") || d.ContainsKey("trusted_connection") || d.ContainsKey("encrypt")
            || d.ContainsKey("application name") || d.ContainsKey("persist security info"))
            return "sqlserver";
        if (d.ContainsKey("host") && (d.ContainsKey("username") || d.ContainsKey("sslmode"))) return "postgres";
        if (d.ContainsKey("sslmode") || d.ContainsKey("allowuservariables")) return "mysql";
        if (d.ContainsKey("data source") && (d.ContainsKey("user id") || d.ContainsKey("uid"))) return "sqlserver";
        if (d.ContainsKey("server") && d.ContainsKey("database")) return "sqlserver";
        return null;
    }
}
