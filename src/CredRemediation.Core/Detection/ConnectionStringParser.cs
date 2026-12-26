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
    public bool IntegratedSecurity { get; init; }
    public List<(string Key, string Value, CredentialKind Kind)> OtherSecrets { get; init; } = [];
}

public static class ConnectionStringParser
{
    private static readonly string[] PasswordKeys = ["password", "pwd", "pass", "passwd"];
    private static readonly string[] UserKeys = ["user id", "userid", "uid", "user", "username", "user name", "login"];
    private static readonly string[] ServerKeys = ["server", "data source", "datasource", "host", "hostname", "address", "addr", "network address", "endpoint", "dsn"];
    private static readonly string[] DatabaseKeys = ["database", "initial catalog", "dbname", "catalog"];

    /// <summary>
    /// Parses ADO.NET style (key=value;...) and URI style (scheme://user:pass@host:port/db) connection strings.
    /// Entity Framework "metadata=...;provider connection string=..." values are unwrapped.
    /// Returns null when the text does not look like a connection string at all.
    /// </summary>
    public static ParsedConnectionString? Parse(string text, string? providerName = null)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        text = text.Trim();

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

        DbConnectionStringBuilder builder;
        try
        {
            builder = new DbConnectionStringBuilder { ConnectionString = text };
        }
        catch (ArgumentException)
        {
            return null;
        }

        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string key in builder.Keys) dict[key] = builder[key]?.ToString() ?? "";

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
