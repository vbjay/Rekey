using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Analyzers;

/// <summary>
/// Files with a name and a value on each line, with or without [sections]: .env, .properties, .cnf, .tfvars, .toml, systemd units, AWS credentials, .npmrc,
/// .pypirc, ODBC .dsn and OLE DB .udl. An .ini file has an analyzer of its own; one under another name is recognized here.
/// </summary>
public sealed partial class KeyValueAnalyzer : IFileAnalyzer
{
    public string Name => "key-value";
    public bool ReadsPieces => true; // a later piece only lacks the [section] it starts in

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return f == ".env" || f.StartsWith(".env.", StringComparison.Ordinal) || f is ".npmrc" or "_npmrc" or ".pypirc" or ".s3cfg" or ".boto" or "rclone.conf" or ".my.cnf" or "gradle.properties" or ".smbcredentials"
               || Path.GetExtension(f) is ".env" or ".properties" or ".cnf" or ".cfg" or ".conf" or ".tfvars" or ".toml" or ".service" or ".dsn" or ".udl"
               || f is "env" or "environment" || Path.GetExtension(f).Length == 0 && Path.GetFileName(Path.GetDirectoryName(filePath)) is "default" or "sysconfig" // what systemd services read
               || f is "credentials" or "config" && Path.GetFileName(Path.GetDirectoryName(filePath)) is ".aws";
    }

    /// <summary>Its first lines are all "name = value", a [section] or a comment, and at least two are the first.</summary>
    public bool Recognizes(string start)
    {
        var (settings, lines) = (0, 0);
        // The last line may be cut off.
        foreach (var line in (start.LastIndexOf('\n') is > 0 and var end ? start[..end] : start).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Take(40))
        {
            if (line[0] is '#' or ';') continue;
            lines++;
            if (NameAndValue().IsMatch(line)) settings++;
            else if (line[0] != '[' || line[^1] != ']') return false;
        }
        return settings >= 2 && lines > 0;
    }

    [GeneratedRegex(@"^(?:export )?[\w.:/-]{1,100}\s?=\s?[^=>;{][^;{]*$|^(?:export )?[\w.:/-]{1,100}\s?=\s*$", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex NameAndValue();

    /// <summary>Several in one line, and quotes around those with a space.</summary>
    [GeneratedRegex("""(?<!\S)(?:"[^"]*"|'[^']*'|[^\s"'][^\s]*)""", RegexOptions.CultureInvariant)]
    private static partial Regex Assignments();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var settings = new List<Setting>();
        var strings = new List<Finding>();
        var section = "";
        var number = 0;
        // Only here "#" after a value can start a comment without a doubt: elsewhere it may be part of a password.
        var env = Path.GetFileName(ctx.FilePath).Contains(".env", StringComparison.OrdinalIgnoreCase);
        var start = 0;
        foreach (var range in ctx.Content.AsSpan().Split('\n'))
        {
            number++;
            start = range.Start.Value;
            // Only a line with a setting becomes a string of its own.
            var text = ctx.Content.AsSpan(range).Trim();
            if (text.Length == 0 || text[0] is '#' or ';' or '!') continue;
            if (text[0] == '[' && text[^1] == ']') { section = text.Trim("[] \"").ToString(); continue; }
            if (text.IndexOfAny('=', ':', ' ') < 0) continue;
            var line = text.ToString();
            // A .udl file is one connection string.
            if (line.Contains(';') && ConnectionStringParser.Parse(line) is { Server: not null })
            {
                strings.AddRange(FindingFactory.FromConnectionString(Name, ctx, section.Length > 0 ? section : "connection string", Path.GetFileNameWithoutExtension(ctx.FilePath), line).Select(f => f with { Position = start }));
                continue;
            }
            if (line.StartsWith("export ", StringComparison.Ordinal)) line = line[7..].TrimStart();
            Add(line, section);
        }
        return strings.Concat(SettingList.Findings(Name, ctx, settings));

        void Add(string line, string parent)
        {
            var at = line.IndexOf('=');
            // Java's properties may have a colon, and redis.conf a space.
            if (line.IndexOf(": ", StringComparison.Ordinal) is > 0 and var colon && (at < 0 || colon < at) && line.AsSpan(0, colon).IndexOf(' ') < 0) at = colon;
            if (at < 0 && line.IndexOf(' ') is > 0 and var space && line[..space] is "requirepass" or "masterauth" or "bindpw" or "rootpw") at = line.IndexOf(' ');
            if (at <= 0) return;
            var name = line[..at].Trim();
            var value = Unquote(line[(at + 1)..].Trim(), env);
            if (parent == "Service" && name == "Environment") // systemd: Environment="NAME=value" OTHER=value
            {
                foreach (Match one in Assignments().Matches(line[(at + 1)..])) Add(one.Value.Trim('"', '\''), "Service:Environment");
                return;
            }
            if (parent == "Service" && name is "ImportCredential" or "LoadCredential" or "LoadCredentialEncrypted") return; // systemd: which secrets to hand over, not the secrets
            // .npmrc: //registry.example.com/:_authToken=...; "_auth" is the login and password in base64.
            if (name.StartsWith("//", StringComparison.Ordinal) && name.LastIndexOf(":_", StringComparison.Ordinal) is > 0 and var npm) { parent = name[2..npm].TrimEnd('/'); name = name[(npm + 1)..]; }
            if (name == "_auth") name = "_authToken";
            if (name is "requirepass" or "masterauth" or "bindpw" or "rootpw") name += " password";
            settings.Add(new(parent.Length == 0 ? name : $"{parent}:{name}", name, value, parent, number, start));
        }
    }

    private static string Unquote(string v, bool comments)
    {
        if (v.Length > 1 && v[0] is '"' or '\'' && v.IndexOf(v[0], 1) is > 0 and var end && (end == v.Length - 1 || v[(end + 1)..].TrimStart().StartsWith('#'))) return v[1..end];
        return comments && v.IndexOf(" #", StringComparison.Ordinal) is >= 0 and var c ? v[..c].TrimEnd() : v;
    }
}
