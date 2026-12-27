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

    /// <summary>Everything that can be recognized in any text. Call it last.</summary>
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
