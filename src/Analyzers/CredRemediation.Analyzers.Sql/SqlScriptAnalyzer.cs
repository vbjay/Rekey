using System.Text.RegularExpressions;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// SQL scripts for SQL Server, PostgreSQL, MySQL and Oracle: logins and users with a password or password hash, credentials, linked servers, mail accounts,
/// key passwords, password variables, and the commands and connection strings in job steps. Text in comments and in dynamic SQL counts too: whoever reads the file can read it.
/// </summary>
public sealed partial class SqlScriptAnalyzer : IFileAnalyzer
{
    public string Name => "sql";
    public bool ReadsPieces => true;

    public bool CanAnalyze(string filePath) => Path.GetExtension(filePath).ToLowerInvariant() is ".sql" or ".tsql" or ".psql" or ".pgsql" or ".mysql" or ".ddl" or ".pks" or ".pkb" or ".plsql";

    private const string Login = """(?<login>\[(?:[^\]\r\n]|\]\]){1,128}\]|"[^"\r\n]{1,128}"|`[^`\r\n]{1,128}`|'[^'\r\n]{1,128}'|[\w.$#\\-]{1,128})(?:@(?:'[^'\r\n]{0,255}'|`[^`\r\n]{0,255}`|"[^"\r\n]{0,255}"|[\w.%-]{1,255}))?""";
    // ''text'' is a string inside a string: dynamic SQL.
    private const string Text = """(?:[NE]?(?:''(?<pw>[^'\s,;]{1,500})''|'(?<pw>(?:[^']|''){1,2000}?)'(?!')))""";
    private const string TextOrHash = "(?:" + Text + "|(?<hash>0x[0-9A-F]{16,}))";
    private const RegexOptions Options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private const int Limit = 20_000;

    /// <summary>CREATE LOGIN x WITH PASSWORD = '...', CREATE USER x WITH PASSWORD '...', CREATE ROLE x LOGIN ENCRYPTED PASSWORD '...'. Between the name and the password there is no other statement.</summary>
    [GeneratedRegex(@"\b(?:CREATE|ALTER)\s+(?<what>LOGIN|USER|APPLICATION\s+ROLE|ROLE)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?" + Login + @"\s(?:(?!\b(?:CREATE|ALTER|DROP|GO|EXEC|IDENTIFIED)\b)[^;']){0,400}?\bPASSWORD\s*(?<equals>=)?\s*" + TextOrHash, Options, Limit)]
    private static partial Regex WithPassword();

    /// <summary>MySQL and Oracle: CREATE USER x IDENTIFIED BY ..., GRANT ... TO x IDENTIFIED BY ...</summary>
    [GeneratedRegex(Login + @"\s+IDENTIFIED\s+(?:WITH\s+[\w'""]+\s+)?(?:BY|AS)\s+(?<hashed>PASSWORD\s+|VALUES\s+)?(?!RANDOM\b)(?:" + Text + @"|""(?<oracle>[^""\r\n]{1,128})""|(?<oracle>[\w$#]{1,128}))", Options, Limit)]
    private static partial Regex IdentifiedBy();

    [GeneratedRegex(@"\bSET\s+PASSWORD\s+FOR\s+" + Login + @"\s*(?:=|TO)\s*(?:PASSWORD\s*\(\s*)?" + Text, Options, Limit)]
    private static partial Regex SetPassword();

    /// <summary>CREATE CREDENTIAL x WITH IDENTITY = '...', SECRET = '...'</summary>
    [GeneratedRegex(@"\bCREDENTIAL\s+" + Login + @"\s+(?:FOR\s+[^;']{0,200}?)?WITH\s+IDENTITY\s*=\s*N?'(?<user>(?:[^']|''){0,300}?)'\s*,\s*SECRET\s*=\s*" + Text, Options, Limit)]
    private static partial Regex Credential();

    [GeneratedRegex(@"(?:(?<object>MASTER\s+KEY|(?:SYMMETRIC\s+KEY|CERTIFICATE)\s+[\w\[\]]{1,128})(?:(?!\b(?:CREATE|ALTER|DROP|GO)\b)[^;']){0,300}?)?\b(?:ENCRYPTION|DECRYPTION)\s+BY\s+PASSWORD\s*=\s*" + Text, Options, Limit)]
    private static partial Regex KeyPassword();

    /// <summary>PostgreSQL foreign servers: CREATE USER MAPPING FOR x SERVER y OPTIONS (user '...', password '...').</summary>
    [GeneratedRegex(@"\bSERVER\s+(?<server>[\w""]{1,128})\s+OPTIONS\s*\((?:[^)']{0,300}\buser\s+'(?<login>[^']{1,128})')?[^)']{0,300}\bpassword\s+" + Text, Options, Limit)]
    private static partial Regex UserMapping();

    [GeneratedRegex(@"\bOPENROWSET\s*\(\s*N?'[^']{1,200}'\s*,\s*N?'(?<server>[^';]{1,200})'\s*;\s*N?'(?<login>[^']{1,128})'\s*;\s*" + Text, Options, Limit)]
    private static partial Regex OpenRowset();

    [GeneratedRegex(@"\[?\b(?<proc>sp_addlogin|sp_password|sp_addlinkedsrvlogin|sp_addapprole|sp_setapprole|sp_approlepassword|sysmail_add_account_sp|sysmail_update_account_sp|sp_xp_cmdshell_proxy_account)\b\]?\s*(?<args>(?:@\w+\s*=\s*)?(?:N?'(?:[^']|'')*'|[@\w]+)(?:\s*,\s*(?:@\w+\s*=\s*)?(?:N?'(?:[^']|'')*'|[@\w]+)){0,30})", Options, Limit)]
    private static partial Regex Procedure();

    [GeneratedRegex(@"(?:@(?<name>\w+)\s*=\s*)?(?:N?'(?<text>(?:[^']|'')*)'|(?<other>[@\w]+))(?:\s*,\s*|$)", Options, Limit)]
    private static partial Regex Argument();

    /// <summary>DECLARE @password nvarchar(50) = N'...', SET @pwd = '...', and arguments by name.</summary>
    [GeneratedRegex(@"(?:@|\bDEFINE\s+|\\set\s+|:setvar\s+)(?<name>\w{2,128})\s*(?:(?:AS\s+)?n?(?:var)?char\s*(?:\(\s*\w+\s*\))?|(?:AS\s+)?sysname)?\s*(?:(?::?=\s*)" + Text + @"|(?<=(?:DEFINE|\\set|:setvar)\s+\w+\s+)=?\s*(?:" + Text + @"|""(?<pw>[^""\r\n]{1,300})""|(?<pw>[^\s'"";]{1,300})))", Options, Limit)]
    private static partial Regex Variable();

    /// <summary>A statement about a login, at the start of a line. The same words in a sentence don't count.</summary>
    public bool Recognizes(string start) => Content().IsMatch(start);

    [GeneratedRegex(@"^[ \t]*(?:(?:CREATE|ALTER)\s+(?:LOGIN|USER|ROLE)\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?\S{1,200}\s+(?:WITH|LOGIN|(?:ENCRYPTED\s+)?PASSWORD|IDENTIFIED)\b|GRANT\s[^;\r\n]{1,300}\sIDENTIFIED\s+BY\b|(?:EXEC(?:UTE)?\s+)?(?:\w+\.){0,2}sp_add(?:login|linkedsrvlogin)\b)", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase | RegexOptions.Multiline, 5_000)]
    private static partial Regex Content();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var t = ctx.Content;
        var found = new TextSecrets(Name, ctx);

        foreach (Match m in WithPassword().Matches(t))
        {
            var what = Regex.Replace(m.Groups[Part.What].Value, @"\s+", " ").ToUpperInvariant();
            // SQL Server writes PASSWORD = '...'; PostgreSQL has no equals sign.
            var service = what is "LOGIN" or "APPLICATION ROLE" || m.Groups[Part.EqualsSign].Success ? Services.SqlServer : Services.Postgres;
            Add(m, what, service, m.Groups[Part.Hash].Success ? m.Groups[Part.Hash].Value : Unquote(m.Groups[Part.Pw].Value));
        }
        // These two start with a name of any kind or have a long way to go, so they are slow. Looking for the word they need is not.
        if (Has("IDENTIFIED")) foreach (Match m in IdentifiedBy().Matches(t))
        {
            var oracle = m.Groups[Part.Oracle];
            Add(m, "USER", oracle.Success || m.Groups[Part.Hashed].Value.StartsWith("VALUES", StringComparison.OrdinalIgnoreCase) ? Services.Oracle : Services.MySql, oracle.Success ? oracle.Value : Unquote(m.Groups[Part.Pw].Value), m.Groups[Part.Hashed].Success);
        }
        foreach (Match m in SetPassword().Matches(t)) Add(m, "USER", Services.MySql, Unquote(m.Groups[Part.Pw].Value));
        foreach (Match m in OpenRowset().Matches(t))
            AddLogin(m.Groups[Part.Pw].Index, $"OPENROWSET {m.Groups[Part.Login].Value} on {m.Groups[Part.Server].Value}", m.Groups[Part.Login].Value, Unquote(m.Groups[Part.Pw].Value), m.Groups[Part.Login].Value, m.Groups[Part.Server].Value, Services.SqlServer);
        foreach (Match m in UserMapping().Matches(t))
        {
            var login = m.Groups[Part.Login].Success ? m.Groups[Part.Login].Value : null;
            AddLogin(m.Groups[Part.Pw].Index, $"USER MAPPING {login} on {m.Groups[Part.Server].Value}", login ?? "user mapping", Unquote(m.Groups[Part.Pw].Value), login, null, Services.Postgres);
        }

        foreach (Match m in Credential().Matches(t))
        {
            var name = Bare(m.Groups[Part.Login].Value);
            var user = Unquote(m.Groups[Part.User].Value);
            var sas = user.Equals("SHARED ACCESS SIGNATURE", StringComparison.OrdinalIgnoreCase);
            var server = Uri.TryCreate(name, UriKind.Absolute, out var u) && u.Host.Length > 0 ? u.Host : null;
            Known(m, m.Groups[Part.Pw].Value, value => found.AddLogin(m.Groups[Part.Pw].Index, $"CREDENTIAL {name}", name, sas ? CredentialKind.SharedAccessKey : CredentialKind.Password, value, sas ? null : user, server, null));
        }
        if (Has("CRYPTION")) foreach (Match m in KeyPassword().Matches(t))
        {
            var what = m.Groups[Part.Object].Success ? Regex.Replace(m.Groups[Part.Object].Value, @"\s+", " ") : "key";
            Known(m, m.Groups[Part.Pw].Value, value => found.AddLogin(m.Groups[Part.Pw].Index, $"{what} password", $"{what} password", CredentialKind.Password, value, null, null, null, "It protects a key in the database. Changing it means regenerating or re-encrypting that key."));
        }

        foreach (Match m in Procedure().Matches(t)) AddCall(m);

        foreach (Match m in Variable().Matches(t))
        {
            var name = m.Groups[Part.Name].Value;
            if (SecretHeuristics.ClassifyName(name) is null) continue;
            var value = Unquote(m.Groups[Part.Pw].Value);
            if (value.Contains("$(", StringComparison.Ordinal) || value.Any(char.IsWhiteSpace) && !value.Contains('=')) continue;
            found.Add(m.Groups[Part.Pw].Index, $"@{name}", FindingFactory.FromSetting(Name, ctx, $"@{name}", name, value));
        }
        return found.AddTheRest();

        bool Has(string word) => t.AsSpan().Contains(word, StringComparison.OrdinalIgnoreCase);

        void Add(Match m, string what, string service, string value, bool hashed = false)
        {
            var login = Bare(m.Groups[Part.Login].Value);
            var at = new[] { Part.Pw, Part.Hash, Part.Oracle }.Select(g => m.Groups[g]).First(g => g.Success).Index;
            hashed |= value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && value.Length > 40 || value.StartsWith("SCRAM-SHA-256$", StringComparison.Ordinal) || Md5().IsMatch(value);
            AddLogin(at, $"{what} {login}", login, value, login, null, service, hashed);
        }

        void AddLogin(int at, string location, string name, string value, string? login, string? server, string? service, bool hashed = false)
        {
            if (value.Contains("$(", StringComparison.Ordinal)) return; // a sqlcmd variable
            found.AddLogin(at, location, name, CredentialKind.SqlLogin, value, login, server, service,
                hashed ? "A password hash, not the password. It can be guessed offline, and it recreates the login elsewhere, so change the password." : null);
        }

        static void Known(Match m, string raw, Action<string> add) { if (Unquote(raw) is { } v && !v.Contains("$(", StringComparison.Ordinal)) add(v); }

        void AddCall(Match m)
        {
            var proc = m.Groups[Part.Proc].Value.ToLowerInvariant();
            string[] order = proc switch
            {
                "sp_addlogin" => ["loginame", "passwd"],
                "sp_password" => ["old", "new", "loginame"],
                "sp_addlinkedsrvlogin" => ["rmtsrvname", "useself", "locallogin", "rmtuser", "rmtpassword"],
                "sp_addapprole" or "sp_setapprole" => ["rolename", "password"],
                "sp_approlepassword" => ["rolename", "newpwd"],
                "sp_xp_cmdshell_proxy_account" => ["login", "password"],
                _ => [], // the mail ones have many, always given by name
            };
            var args = new Dictionary<string, (string Value, int At)>(StringComparer.OrdinalIgnoreCase);
            var i = 0;
            foreach (Match a in Argument().Matches(m.Groups[Part.Args].Value))
            {
                var name = a.Groups[Part.Name].Success ? a.Groups[Part.Name].Value : i < order.Length ? order[i] : "";
                i++;
                if (a.Groups[Part.Text].Success) args.TryAdd(name, (Unquote(a.Groups[Part.Text].Value), m.Groups[Part.Args].Index + a.Groups[Part.Text].Index));
            }
            string? Of(params string[] names) => names.Select(n => args.TryGetValue(n, out var v) ? v.Value : null).FirstOrDefault(v => v is not null);
            var password = new[] { "passwd", "new", "rmtpassword", "password", "newpwd" }.FirstOrDefault(args.ContainsKey);
            if (password is null) return;
            var (value, at) = args[password];
            if (value.Contains("$(", StringComparison.Ordinal)) return;
            var login = Of("loginame", "rmtuser", "rolename", "login", "username");
            var server = Of("rmtsrvname", "mailserver_name");
            if (proc.StartsWith("sysmail", StringComparison.Ordinal))
                found.AddLogin(at, $"mail account {login}", login ?? "mail account", CredentialKind.Password, value, login, server, Services.Smtp);
            else if (proc == "sp_xp_cmdshell_proxy_account") found.AddLogin(at, $"{proc} {login}", login ?? proc, CredentialKind.Password, value, login, null, null);
            else AddLogin(at, $"{proc} {login}{(server is null ? "" : $" on {server}")}", login ?? proc, value, login, server, Services.SqlServer);
        }
    }

    [GeneratedRegex(@"^(?:md5[0-9a-f]{32}|\*[0-9A-F]{40}|S:[0-9A-F]{60}.*)$", RegexOptions.CultureInvariant)]
    private static partial Regex Md5();

    private static string Unquote(string text) => text.Replace("''", "'");

    private static string Bare(string name) => name.Length > 1 && name[0] is '[' or '"' or '`' or '\'' ? name[1..^1].Replace("]]", "]") : name;

    /// <summary>The groups in the patterns.</summary>
    private static class Part
    {
        public const string Args = "args";
        public const string EqualsSign = "equals";
        public const string Hash = "hash";
        public const string Hashed = "hashed";
        public const string Login = "login";
        public const string Name = "name";
        public const string Object = "object";
        public const string Oracle = "oracle";
        public const string Proc = "proc";
        public const string Pw = "pw";
        public const string Server = "server";
        public const string Text = "text";
        public const string User = "user";
        public const string What = "what";
    }
}
