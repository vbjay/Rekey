using System.Text.RegularExpressions;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Analyzers;

/// <summary>
/// Collects the secrets in a text that has no settings structure, such as a script. What an analyzer adds itself comes first; the searches here
/// leave out what was already found at the same spot.
/// </summary>
public sealed partial class TextSecrets(string analyzer, FileAnalysisContext ctx)
{
    private const RegexOptions Options = RegexOptions.CultureInvariant;

    private readonly string _text = ctx.Content;
    private readonly List<Finding> _found = [];
    private readonly HashSet<int> _starts = [];
    private readonly HashSet<string> _values = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _used = new(StringComparer.Ordinal);
    private (int Position, int Lines) _lineAt;

    public IReadOnlyList<Finding> Found => _found;

    /// <summary>Adds what is at this position, unless something there was added before.</summary>
    public void Add(int position, string location, IEnumerable<Finding> findings)
    {
        var all = findings.Where(f => f.Value is null || !SecretHeuristics.IsPlaceholder(f.Value)).ToList();
        if (all.Count == 0 || !_starts.Add(position)) return;
        var place = SettingList.Unique(_used, location);
        foreach (var f in all)
        {
            if (f.Value is not null) _values.Add(f.Value);
            var at = f.Location.StartsWith(location, StringComparison.Ordinal) ? place + f.Location[location.Length..] : place;
            _found.Add(f with { Position = position, Location = at, Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.Line] = LineOf(position).ToString(System.Globalization.CultureInfo.InvariantCulture) } });
        }
    }

    /// <summary>Adds a login with its password.</summary>
    public void AddLogin(int position, string location, string name, CredentialKind kind, string value, string? login, string? server, string? service, string? note = null, int? port = null)
    {
        var endpoint = EndpointParser.FromServer(server, port, login, service, ctx.MachineName) ?? (string.IsNullOrWhiteSpace(login) ? null : EndpointParser.LoginOnly(login, service));
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(login)) meta[FindingKeys.User] = login;
        if (!string.IsNullOrWhiteSpace(server)) meta[FindingKeys.Server] = server;
        Add(position, location, [new Finding
        {
            Analyzer = analyzer, FilePath = ctx.FilePath, Location = location, Name = name, Kind = kind, Value = value, Endpoint = endpoint,
            Scope = EndpointParser.ScopeFor(endpoint), Metadata = meta, Confidence = Confidence.High, Note = note,
        }]);
    }

    /// <summary>Everything that can be recognized in any text by itself. Call it after what an analyzer finds in its own way.</summary>
    public IReadOnlyList<Finding> AddTheRest()
    {
        AddCommands();
        AddConnectionStrings();
        AddUris();
        AddKnownFormats();
        AddBase64();
        return _found;
    }

    /// <summary>name = "value", "name": "value" and the like: enough to find named secrets in any language, and in JSON or XML too large to read as such.</summary>
    public void AddAssignments()
    {
        foreach (Match m in Assignment.Matches(_text)) AddAssignment(m);
    }

    /// <summary>Adds a match with groups "name" and either "v" (may hold variables) or "literal".</summary>
    public void AddAssignment(Match m)
    {
        var name = m.Groups["name"].Value;
        var literal = m.Groups["literal"].Success;
        var g = literal ? m.Groups["literal"] : m.Groups["v"];
        if (!literal && SecretHeuristics.IsVariable(g.Value)) return;
        // Words with spaces are a message ("Enter the password"), unless they are a connection string.
        if (g.Value.Contains(' ') && !g.Value.Contains('=') && !g.Value.Contains("-----", StringComparison.Ordinal)) return;
        Add(g.Index, name, FindingFactory.FromSetting(analyzer, ctx, name, name, g.Value).Where(f => literal || f.Value is null || !SecretHeuristics.IsVariable(f.Value)));
    }

    /// <summary>
    /// Passwords and keys that are only known by the name before them, in a text of any kind: password = "x", Password: x, "the password is x". Most such words in
    /// code and manuals aren't secrets, so values that can't be one are left out, and the rest count as uncertain unless they look like a password.
    /// </summary>
    public void AddNamed()
    {
        // Quoted ones first, all through the text: they say best where a value ends.
        foreach (var (from, length) in LinesToSearch())
            for (var m = Assignment.Match(_text, from, length); m.Success; m = m.NextMatch()) Named(m, m.Groups["literal"].Success ? m.Groups["literal"] : m.Groups["v"], quoted: true);
        foreach (var (from, length) in LinesToSearch())
            for (var m = Unquoted.Match(_text, from, length); m.Success; m = m.NextMatch()) Named(m, m.Groups["v"], quoted: false);
    }

    /// <summary>The lines with a word that a secret's name has. Trying the patterns everywhere takes ten times as long.</summary>
    private IEnumerable<(int From, int Length)> LinesToSearch()
    {
        for (var at = 0; at < _text.Length;)
        {
            var hit = _text.AsSpan(at).IndexOfAny(SecretHeuristics.WordsInNames);
            if (hit < 0) yield break;
            var from = _text.LastIndexOf('\n', at + hit) + 1;
            var to = EndOfLine(at + hit);
            // password =
            //     "x"
            while (to < _text.Length && _text.AsSpan(from, to - from).TrimEnd() is [.., '=' or ':']) to = EndOfLine(to + 1);
            yield return (from, to - from);
            at = to + 1;
        }

        int EndOfLine(int i) => i < _text.Length && _text.IndexOf('\n', i) is >= 0 and var end ? end : _text.Length;
    }

    private void Named(Match m, Group g, bool quoted)
    {
        var (name, v) = (m.Groups["name"].Value, g.Value);
        if (v.Contains(' ') || !New(v) || SecretHeuristics.IsVariable(v) || !SecretHeuristics.CanBeSecret(v, quoted)) return;
        // "pw" is too short to count as a part of other names.
        var judged = name.Equals("pw", StringComparison.OrdinalIgnoreCase) ? "pw password" : name;
        Add(g.Index, name, FindingFactory.FromSetting(analyzer, ctx, name, judged, v).Where(f => f.Value is not null && !SecretHeuristics.IsVariable(f.Value))
            .Select(Weigh).OfType<Finding>().Select(f => f with { Name = f.Name == judged ? name : f.Name }));
    }

    /// <summary>For a finding that only its name speaks for, in a text that nobody said is a settings file: how sure it is, or null when it can't be a secret.</summary>
    public static Finding? Weigh(Finding f)
    {
        if (f.Confidence == Confidence.High || f.Value is null) return f;
        if (!SecretHeuristics.CanBeSecret(f.Value, quoted: true)) return null;
        if (SecretHeuristics.LooksGenerated(f.Value)) return f with { Confidence = Confidence.Medium };
        // Keys and tokens come from a generator, so a plain word after such a name is something else. People do make up passwords.
        return f.Kind is CredentialKind.Password or CredentialKind.ClientSecret ? f with { Confidence = Confidence.Low } : null;
    }

    /// <summary>The value ends at a space or the end of the line. Code is mostly ruled out by what can't be in it.</summary>
    [GeneratedRegex("""(?<![\w$/&?-])["']?(?<name>[A-Za-z_][\w.-]{1,60})["']?(?:[ \t]*[:=][ \t]*|[ \t]+is[ \t]*:?[ \t]+)(?<v>[^\s"'`<>(){}\[\],;]{6,200})(?=\s|$)""", Options, SecretPatterns.Limit)]
    private static partial Regex Unquoted { get; }

    [GeneratedRegex("""(?<![\w-])(?:-|\$(?:\w+:)?|env:)?["']?(?<name>[A-Za-z_][\w.:]{1,100})["']?(?:\s*(?:=|:=)\s*|(?<=-\w+)\s+|\s*:\s*)(?:\[\w+\]\s*)?(?:"(?<v>[^"\r\n]{1,2000})"|'(?<literal>[^'\r\n]{1,2000})')""", Options, SecretPatterns.Limit)]
    private static partial Regex Assignment { get; }

    private void AddCommands()
    {
        // A command that goes on on the next line is still one command. The characters are replaced one for one, so positions stay right.
        var text = Continuation.Replace(_text, m => new string(' ', m.Length));
        foreach (var t in CommandLines.Tools)
            foreach (Match command in t.Command.Matches(text))
            {
                var args = command.Groups["args"];
                var m = t.Password.Match(args.Value);
                if (!m.Success || SecretHeuristics.IsVariable(m.Groups["v"].Value)) continue;
                string? Of(Regex? r) => r?.Match(args.Value) is { Success: true } x && !SecretHeuristics.IsVariable(x.Groups["v"].Value) ? x.Groups["v"].Value : null;
                var (user, host) = (Of(t.User), Of(t.Host));
                if (t.Service == Services.SqlServer && host is null && command.Value.StartsWith(":connect", StringComparison.OrdinalIgnoreCase)) host = args.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries)[0];
                AddLogin(args.Index + m.Groups["v"].Index, $"{t.Name} command{(user is null ? "" : $", {user}")}{(host is null ? "" : $" on {host}")}", $"{t.Name} password",
                    t.Service is Services.SqlServer or Services.MySql ? CredentialKind.SqlLogin : CredentialKind.Password, m.Groups["v"].Value, user, host, t.Service);
            }
    }

    [GeneratedRegex(@"[\\^`][ \t]*\r?\n[ \t]*", Options, SecretPatterns.Limit)]
    private static partial Regex Continuation { get; }
    [GeneratedRegex(@"(?:password|pwd|accountkey|sharedaccesskey)[ \t]*=", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)]
    private static partial Regex PasswordInString { get; }
    [GeneratedRegex(@"^\s*[\w.$:-]+\s*[:=]\s*(?=[\w ]+=)", Options, SecretPatterns.Limit)]
    private static partial Regex Assigned { get; }

    private void AddConnectionStrings()
    {
        var end = 0;
        foreach (Match m in PasswordInString.Matches(_text))
        {
            if (m.Index < end) continue; // in the one before
            var from = m.Index;
            while (from > 0 && m.Index - from < 2000 && _text[from - 1] is not ('"' or '\'' or '`' or '<' or '>' or '\r' or '\n')) from--;
            var to = m.Index + m.Length;
            while (to < _text.Length && to - m.Index < 2000 && _text[to] is not ('"' or '\'' or '`' or '<' or '>' or '\r' or '\n')) to++;
            var text = _text[from..to];
            text = text[Assigned.Match(text).Length..].Trim();
            if (!text.Contains(';') || ConnectionStringParser.Parse(text) is not { } cs || cs.Server is null && cs.OtherSecrets.Count == 0) continue;
            end = to;
            var location = $"connection string{(cs.UserName is null ? "" : $", {cs.UserName}")}{(cs.Server is null ? "" : $" on {cs.Server}")}";
            Add(from, location, FindingFactory.FromConnectionString(analyzer, ctx, location, "connection string", text).Where(f => New(f.Value) && !SecretHeuristics.IsVariable(f.Value!)));
        }
    }

    [GeneratedRegex(@"(?<![A-Za-z0-9+.-])[a-z][a-z0-9+.-]{1,20}://[^\s""'<>/:@`]{0,128}:[^\s""'<>/@`]{1,256}@[^\s""'<>`,;)]{1,400}", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)]
    private static partial Regex UriWithPassword { get; }

    private void AddUris()
    {
        if (!_text.Contains("://", StringComparison.Ordinal) || !_text.Contains('@')) return;
        foreach (Match m in UriWithPassword.Matches(_text))
        {
            if (!UriCredentialParser.TryParse(m.Value, out var u) || !New(u.Password) || SecretHeuristics.IsVariable(u.Password)) continue;
            if (u.UserName is "user" or "username" && u.Password is "pass" or "password" or "pwd") continue; // how manuals write it
            var location = $"{u.Scheme} address, {u.UserName} on {u.Host}";
            Add(m.Index, location, FindingFactory.FromSetting(analyzer, ctx, location, $"{u.Scheme} address", m.Value));
        }
    }

    private void AddKnownFormats()
    {
        foreach (var p in SecretPatterns.FindIn(_text))
            if (New(p.Value))
                Add(p.Index, p.Label, [new Finding
                {
                    Analyzer = analyzer, FilePath = ctx.FilePath, Location = p.Label, Name = p.Label, Kind = p.Kind, Value = p.Value, Confidence = Confidence.High,
                    Metadata = new(StringComparer.OrdinalIgnoreCase) { [FindingKeys.Detector] = p.Label },
                }]);
    }

    [GeneratedRegex(@"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{24,100000}={0,2}(?![A-Za-z0-9+/=_-])", Options, SecretPatterns.Limit)]
    private static partial Regex Base64 { get; }

    private void AddBase64()
    {
        foreach (Match m in Base64.Matches(_text))
        {
            if (!New(m.Value) || SecretPatterns.DecodeBase64(m.Value) is not { } decoded) continue;
            // A script or settings text of its own, for example after powershell -EncodedCommand.
            var inner = new TextSecrets(analyzer, new FileAnalysisContext { FilePath = ctx.FilePath, Content = decoded, MachineName = ctx.MachineName, LinkDepth = ctx.LinkDepth + 1 });
            if (ctx.LinkDepth >= 8) continue;
            foreach (var f in inner.AddTheRest())
                if (New(f.Value))
                {
                    var outer = f.Metadata.TryGetValue(FindingKeys.Inside, out var i) ? $"base64, {i}" : "base64";
                    _values.Add(f.Value!);
                    _found.Add(f with { Position = m.Index, Location = SettingList.Unique(_used, f.Location + " in base64"), Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.Inside] = outer, [FindingKeys.Line] = LineOf(m.Index).ToString(System.Globalization.CultureInfo.InvariantCulture) } });
                }
        }
    }

    private bool New(string? value) => value is not null && !_values.Contains(value);

    private int LineOf(int position)
    {
        // Counts on from the finding before, or from the start when this one is earlier.
        if (position < 0) return ctx.FirstLine; // an analyzer that has no exact place
        var text = _text.AsSpan();
        if (position < _lineAt.Position) _lineAt = default;
        _lineAt = (position, _lineAt.Lines + text[_lineAt.Position..position].Count('\n'));
        return _lineAt.Lines + ctx.FirstLine;
    }
}
