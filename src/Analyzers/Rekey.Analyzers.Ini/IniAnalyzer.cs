using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Analyzers;

/// <summary>
/// .ini files: [sections] with name = value or name: value, or a [name] with only its value below it, and comments after a value. Also the answer files of older Windows versions (sysprep.inf, winnt.sif,
/// unattend.txt), which are written the same way.
/// </summary>
public sealed partial class IniAnalyzer : IFileAnalyzer
{
    public string Name => "ini";
    public bool ReadsPieces => true; // a later piece only lacks the [section] it starts in

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return Path.GetExtension(f) is ".ini" && !f.StartsWith(".env.", StringComparison.Ordinal) || Path.GetExtension(f) is ".sif" || f is "sysprep.inf" or "unattend.txt";
    }

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var settings = new List<Setting>();
        var seen = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var section = "";
        var number = 0;
        var lines = 0; // in this section
        Setting? alone = null;
        foreach (var range in ctx.Content.AsSpan().Split('\n'))
        {
            number++;
            // Only a line with a setting becomes a string of its own.
            var text = ctx.Content.AsSpan(range).Trim();
            if (text.Length == 0 || text[0] is ';' or '#') continue;
            if (text[0] == '[')
            {
                EndSection();
                if (text.IndexOf(']') is > 0 and var end) section = Numbered(text[1..end].Trim("\" ").ToString());
                continue;
            }
            lines++;
            var at = Separator(text);
            // Base64 may end in "=".
            if (at <= 0 || text[at] == '=' && text[at..].Trim("= ").Length == 0)
            {
                if (section.Length > 0) alone = new(section, section, Value(text.ToString()), "", number, range.Start.Value);
                if (at <= 0) continue;
            }
            var name = text[..at].Trim().ToString();
            var value = Value(text[(at + 1)..].Trim().ToString());
            if (name.StartsWith("Encrypted", StringComparison.OrdinalIgnoreCase) && value.ToLowerInvariant() is "yes" or "no") continue; // whether the password beside it is encrypted
            settings.Add(new(section.Length == 0 ? name : $"{section}:{name}", name, value, section, number, range.Start.Value));
        }
        EndSection();
        return SettingList.Findings(Name, ctx, settings);

        // [password] with nothing but the password below it. With more lines it is a list, such as of servers.
        void EndSection()
        {
            if (lines == 1 && alone is not null) settings.Add(alone);
            (lines, alone) = (0, null);
        }

        // Two sections of one name, such as two servers, are kept apart.
        string Numbered(string name)
        {
            var n = seen[name] = seen.GetValueOrDefault(name) + 1;
            return n == 1 ? name : $"{name}#{n}";
        }
    }

    /// <summary>Where the name ends: at the first "=", or at a ":" before it that is no part of a path or an address.</summary>
    private static int Separator(ReadOnlySpan<char> line)
    {
        var equals = line.IndexOf('=');
        var colon = line.IndexOf(':');
        if (colon < 0 || equals >= 0 && equals < colon) return equals;
        var after = line[(colon + 1)..];
        return colon > 1 && !after.StartsWith("//") && !after.StartsWith("\\") && PlainName().IsMatch(line[..colon]) ? colon : equals;
    }

    [GeneratedRegex(@"^[\w. -]+$", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex PlainName();

    /// <summary>Without its quotes, and without the comment behind it. That starts with ";" or "#" after a space: elsewhere those can be part of a password.</summary>
    private static string Value(string v)
    {
        if (v.Length > 1 && v[0] is '"' or '\'' && v.IndexOf(v[0], 1) is > 0 and var end && (end == v.Length - 1 || v[(end + 1)..].TrimStart() is [';' or '#', ..])) return v[1..end];
        if (v is [';' or '#', ..]) return v.Length > 1 && v[1] is ' ' or '\t' ? "" : v;
        return Comment().Match(v) is { Success: true } c && ConnectionStringParser.Parse(v) is not { Server: not null } ? v[..c.Index] : v;
    }

    [GeneratedRegex(@"\s+[;#]", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex Comment();
}
