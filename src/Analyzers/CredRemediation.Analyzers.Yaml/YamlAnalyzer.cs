using System.Text.RegularExpressions;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace CredRemediation.Analyzers;

/// <summary>
/// YAML: compose files, Kubernetes manifests (the values of a Secret are base64), pipelines, Ansible, application.yml. A real parser reads them. Files it
/// refuses, such as Helm templates, are read by names, values and indentation instead. Both name a place the same way.
/// </summary>
public sealed partial class YamlAnalyzer : IFileAnalyzer
{
    public string Name => "yaml";

    public bool CanAnalyze(string filePath) => Path.GetExtension(filePath).ToLowerInvariant() is ".yml" or ".yaml";

    public bool Recognizes(string start) => Content().IsMatch(start);

    [GeneratedRegex(@"^(?:#[^\n]*\n|---\s*\n|\s*\n)*(?:apiVersion|kind|services|version):(?:\s|$)", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex Content();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx) => SettingList.Findings(Name, ctx, Parsed(ctx.Content) ?? ByIndentation(ctx.Content));

    private sealed class Node(bool map) { public bool IsMap => map; public string? Key; public int Items; }

    /// <summary>Goes through the parser's events one by one: no objects are built, aliases aren't expanded, and depth doesn't use the stack. Null when it isn't valid YAML.</summary>
    private static List<Setting>? Parsed(string text)
    {
        var settings = new List<Setting>();
        var open = new List<Node>();
        var kind = "";
        // What the next value belongs to: its key, or its number in a list.
        string Here(Node n) => n.IsMap ? n.Key ?? "" : n.Items.ToString(System.Globalization.CultureInfo.InvariantCulture);
        void Done() { if (open.Count == 0) return; var n = open[^1]; if (n.IsMap) n.Key = null; else n.Items++; }
        try
        {
            var parser = new Parser(new Scanner(new StringReader(text), skipComments: true));
            while (parser.MoveNext())
                switch (parser.Current)
                {
                    case DocumentStart: open.Clear(); kind = ""; break;
                    case MappingStart or SequenceStart:
                        if (open is [.., { IsMap: true, Key: null } odd]) odd.Key = "?"; // a list or map as a key
                        open.Add(new(parser.Current is MappingStart));
                        break;
                    case MappingEnd or SequenceEnd: open.RemoveAt(open.Count - 1); Done(); break;
                    case AnchorAlias when open is [.., { IsMap: true, Key: null } merged]: merged.Key = "*"; break;
                    case AnchorAlias: Done(); break;
                    case Scalar s when open is [.., { IsMap: true, Key: null } map]: map.Key = s.Value; break;
                    case Scalar s:
                        // "!vault" and "!secret" stand for something else.
                        if (open.Count > 0 && (s.Tag.IsEmpty || !s.Tag.Value.StartsWith('!')))
                        {
                            var at = string.Join(':', open.Take(open.Count - 1).Select(Here));
                            if (open.Count == 1 && open[0].Key == "kind") kind = s.Value;
                            if (open[^1].IsMap) Add(settings, kind, at, Here(open[^1]), s.Value, (int)s.Start.Line);
                            else AddItem(settings, kind, at.Length == 0 ? Here(open[^1]) : $"{at}:{Here(open[^1])}", open.Count > 1 ? Here(open[^2]) : "", s.Value, (int)s.Start.Line);
                        }
                        Done();
                        break;
                }
            return settings;
        }
        catch (YamlException) { return null; }
    }

    /// <summary>An item of a list without a name of its own: "- NAME=value" in a compose file.</summary>
    private static void AddItem(List<Setting> settings, string kind, string place, string list, string value, int line)
    {
        if (value.IndexOf('=') is > 0 and var at && !value[..at].Contains(' ') && !value[..at].Contains(':')) Add(settings, kind, place, value[..at], value[(at + 1)..], line);
        else Add(settings, kind, place, list, value, line, own: false);
    }

    private static void Add(List<Setting> settings, string kind, string parent, string name, string value, int line, bool own = true)
    {
        // "inherit" and the like are words of pipelines.
        if (value.Length == 0 || value.StartsWith("$ANSIBLE_VAULT", StringComparison.Ordinal) || value is "inherit" or "write" or "read" or "required") return;
        if (kind == "Secret" && parent == "data" && SecretPatterns.DecodeBase64(value) is { } decoded) value = decoded.TrimEnd('\n');
        settings.Add(new(!own ? parent : parent.Length == 0 ? name : $"{parent}:{name}", name, value, parent, line));
    }

    private sealed class Level(int indent, string key, bool item) { public int Indent => indent; public string Key => key; public bool Item => item; private int _items; public int NextItem() => _items++; }

    private static List<Setting> ByIndentation(string content)
    {
        var settings = new List<Setting>();
        var levels = new List<Level>();
        var kind = "";
        var lines = content.Split('\n');
        for (var n = 0; n < lines.Length; n++)
        {
            var line = lines[n].TrimEnd();
            var text = line.TrimStart();
            if (text.Length == 0 || text[0] == '#') continue;
            if (line.StartsWith("---", StringComparison.Ordinal)) { levels.Clear(); kind = ""; continue; }
            var indent = line.Length - text.Length;

            // "- " starts an item. What follows it is indented by the dash.
            while (text.StartsWith("- ", StringComparison.Ordinal) || text == "-")
            {
                while (levels.Count > 0 && (levels[^1].Indent > indent || levels[^1].Indent == indent && levels[^1].Item)) levels.RemoveAt(levels.Count - 1);
                var parent = levels.Count > 0 ? levels[^1] : null;
                levels.Add(new(indent, (parent?.NextItem() ?? 0).ToString(System.Globalization.CultureInfo.InvariantCulture), true));
                var rest = text.Length == 1 ? "" : text[2..].TrimStart();
                indent += text.Length - rest.Length;
                text = rest;
            }
            if (text.Length == 0) continue;
            while (levels.Count > 0 && levels[^1].Indent >= indent && !(levels[^1].Item && levels[^1].Indent < indent)) levels.RemoveAt(levels.Count - 1);

            var (key, value) = Split(text);
            if (key is null)
            {
                // An item without a name: "- NAME=value" in a compose file.
                var item = Scalar(value);
                if (item.Length > 0 && item[0] is not ('*' or '!')) AddItem(settings, kind, string.Join(':', levels.Select(l => l.Key)), levels.Count > 1 ? levels[^2].Key : "", item, n + 1);
                continue;
            }
            if (value.Length > 0 && value[0] is '|' or '>')
            {
                var first = n + 1;
                var block = new List<string>();
                while (n + 1 < lines.Length && (string.IsNullOrWhiteSpace(lines[n + 1]) || lines[n + 1].Length - lines[n + 1].TrimStart().Length > indent)) block.Add(lines[++n].Trim());
                Put(key, string.Join(value[0] == '|' ? '\n' : ' ', block).Trim(), first);
                continue;
            }
            if (value.StartsWith('&')) value = value.IndexOf(' ') is > 0 and var s ? value[s..].TrimStart() : "";
            if (value.Length == 0) { levels.Add(new(indent, key, false)); continue; }
            if (value[0] == '{' && !value.StartsWith("{{", StringComparison.Ordinal))
            {
                levels.Add(new(indent, key, false));
                foreach (var part in value.Trim('{', '}').Split(',')) if (Split(part.Trim()) is { Key: { } k } p) Put(k, Scalar(p.Value), n + 1);
                levels.RemoveAt(levels.Count - 1);
                continue;
            }
            if (levels.Count == 0 && key == "kind") kind = Scalar(value);
            Put(key, Scalar(value), n + 1);
        }
        return settings;

        void Put(string name, string value, int line)
        {
            if (value.Length > 0 && value[0] is not ('*' or '!')) Add(settings, kind, string.Join(':', levels.Select(l => l.Key)), name, value, line);
        }
    }

    /// <summary>The name before ": " and what follows; no name when there is none.</summary>
    private static (string? Key, string Value) Split(string text)
    {
        int at;
        if (text.Length > 0 && text[0] is '"' or '\'')
        {
            var close = text.IndexOf(text[0], 1);
            if (close < 0 || close + 1 >= text.Length || text[close + 1] != ':') return (null, text);
            return (text[1..close], text[(close + 2)..].Trim());
        }
        at = text.IndexOf(": ", StringComparison.Ordinal);
        if (at < 0 && text.EndsWith(':')) at = text.Length - 1;
        return at <= 0 ? (null, text) : (text[..at].Trim(), text[(at + 1)..].Trim());
    }

    private static string Scalar(string v)
    {
        if (v.Length > 1 && v[0] == '\'' && v.LastIndexOf('\'') is > 0 and var s) return v[1..s].Replace("''", "'");
        if (v.Length > 1 && v[0] == '"' && v.LastIndexOf('"') is > 0 and var d) return v[1..d].Replace("\\\"", "\"").Replace("\\n", "\n").Replace("\\\\", "\\");
        return v.IndexOf(" #", StringComparison.Ordinal) is >= 0 and var c ? v[..c].TrimEnd() : v;
    }
}
