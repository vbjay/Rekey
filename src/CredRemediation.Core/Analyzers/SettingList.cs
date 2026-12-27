using System.Text.Json;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Analyzers;

/// <summary>A setting read from a file: its full place, its own name, and the place of the section it is in.</summary>
public sealed record Setting(string Location, string Name, string Value, string Parent, int Line = 0, int Position = -1);

/// <summary>Turns the settings of a file into findings. A secret gets its login and server from the settings beside it, as in DB_HOST, DB_USER and DB_PASSWORD.</summary>
public static class SettingList
{
    private static readonly string[] SecretWords = ["connectionpassword", "password", "passwd", "passphrase", "pwd", "pass", "secretkey", "secret", "apikey", "token", "key"];

    public static IEnumerable<Finding> Findings(string analyzer, FileAnalysisContext ctx, IReadOnlyCollection<Setting> settings)
    {
        var sections = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        foreach (var s in settings)
        {
            if (!sections.TryGetValue(s.Parent, out var section)) sections[s.Parent] = section = new(StringComparer.Ordinal);
            section.TryAdd(SecretHeuristics.NormalizeName(s.Name), s.Value);
        }
        var used = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var s in settings)
        {
            var beside = sections[s.Parent];
            // { name: DB_PASSWORD, value: ... } is how Kubernetes and others write it.
            var name = SecretHeuristics.NormalizeName(s.Name) is "value" && (beside.GetValueOrDefault("name") ?? beside.GetValueOrDefault("key")) is { Length: > 0 } called ? called : s.Name;
            var endpoint = SecretHeuristics.ClassifyName(name) is null ? null : Beside(ctx, s, name, beside);
            var location = Unique(used, s.Location);
            foreach (var f in FindingFactory.FromSetting(analyzer, ctx, location, name, s.Value, endpoint))
                yield return s.Line == 0 ? s.Position < 0 ? f : f with { Position = s.Position } : f with { Position = s.Position, Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.Line] = (s.Line + ctx.FirstLine - 1).ToString(System.Globalization.CultureInfo.InvariantCulture) } };
        }
    }

    /// <summary>The place itself the first time, then with a number: two secrets at one place would count as one.</summary>
    internal static string Unique(Dictionary<string, int> used, string location) => (used[location] = used.GetValueOrDefault(location) + 1) is > 1 and var n ? $"{location} ({n})" : location;

    private static CredentialEndpoint? Beside(FileAnalysisContext ctx, Setting s, string name, Dictionary<string, string> beside)
    {
        var n = SecretHeuristics.NormalizeName(name);
        var word = SecretWords.FirstOrDefault(w => n.EndsWith(w, StringComparison.Ordinal));
        var prefix = word is null ? "" : n[..^word.Length];
        if (prefix is "user" or "c") prefix = ""; // userPWD belongs to userName, and so does a group policy's cpassword
        string? Get(IEnumerable<string> keys) => keys.Select(k => beside.GetValueOrDefault(prefix + k)).FirstOrDefault(v => !SecretHeuristics.IsPlaceholder(v));
        var user = Get(EndpointParser.UserKeys);
        if (Get(["url", "connectionurl", "jdbcurl"]) is { } url && url.StartsWith("jdbc:", StringComparison.OrdinalIgnoreCase) && ConnectionStringParser.Parse(url) is { Server: not null } db)
            return EndpointParser.FromServer(db.Server, db.Port, user ?? db.UserName, db.Service, ctx.MachineName);
        return EndpointParser.FromSettings(Get(EndpointParser.HostKeys), int.TryParse(Get(["port"]), out var p) ? p : null, user, prefix.Length > 0 ? prefix : s.Parent, ctx.MachineName);
    }
}

/// <summary>Reads a JSON text as settings named Section:Sub:0:Key.</summary>
public static class JsonSettings
{
    /// <summary>Real files stay far below this. The reader needs some limit, or a made-up file could exhaust the stack.</summary>
    public const int MaxDepth = 1000;

    public static List<Setting>? Read(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true, MaxDepth = MaxDepth });
            var all = new List<Setting>();
            Walk(doc.RootElement, "", "", "", all);
            return all;
        }
        catch (JsonException) { return null; }
    }

    private static void Walk(JsonElement e, string location, string name, string parent, List<Setting> all)
    {
        string At(string key) => location.Length == 0 ? key : $"{location}:{key}";
        if (e.ValueKind == JsonValueKind.Object) foreach (var p in e.EnumerateObject()) Walk(p.Value, At(p.Name), p.Name, location, all);
        else if (e.ValueKind == JsonValueKind.Array)
        {
            var i = 0;
            foreach (var item in e.EnumerateArray()) Walk(item, At((i++).ToString(System.Globalization.CultureInfo.InvariantCulture)), name, location, all);
        }
        else if (e.ValueKind is JsonValueKind.String or JsonValueKind.Number) all.Add(new(location, name, e.ToString(), parent));
    }
}
