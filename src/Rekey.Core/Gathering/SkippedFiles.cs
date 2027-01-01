using System.Text.Json.Nodes;

namespace Rekey.Core.Gathering;

/// <summary>
/// What a scan left out, and why, so nobody takes "nothing found" for "looked at". A whole drive has hundreds of thousands of programs and pictures:
/// the bundle gets their number per kind with a few examples, and a list on this computer, if asked for, gets each one.
/// </summary>
public sealed class SkippedFiles(TextWriter? list = null)
{
    public const string NotText = "not text";
    public const string CantOpen = "a format this program can't open";
    public const string Archive = "an archive, and those aren't opened in this run";
    public const string InUse = "in use by another program";
    public const string CloudOnly = "only in the cloud, and opening it would download it";
    public const string LeftOut = "folder that is always left out";
    public const string Link = "link to another place, and those aren't followed in this run";
    public const string LinkAway = "link to another computer";
    public const string LinkBroken = "link that leads nowhere";
    public const string LinkWide = "link to a whole drive, home or system folder";
    public const string LinkLeftOut = "link to a folder that is always left out";
    public const string NoAnalyzer = "no analyzer for it in this run";

    private const int Examples = 3, MostKinds = 300;

    private sealed class Kind { public long Count, Bytes; public List<string> Examples { get; } = []; }

    private readonly Dictionary<(string Reason, string Type), Kind> _kinds = [];

    public long Count { get; private set; }

    /// <param name="type">What to count it under; its extension when null.</param>
    public void Add(string path, string reason, long bytes = 0, string? type = null)
    {
        Count++;
        list?.WriteLine($"{reason}\t{PlainText.OneLine(path)}");
        var key = (reason, type ?? TypeOf(path));
        if (!_kinds.TryGetValue(key, out var kind))
        {
            // Names made of random letters would fill the bundle.
            if (_kinds.Count >= MostKinds) key = (reason, "(other)");
            if (!_kinds.TryGetValue(key, out kind)) _kinds[key] = kind = new();
        }
        kind.Count++;
        kind.Bytes += bytes;
        if (kind.Examples.Count < Examples) kind.Examples.Add(path);
    }

    public JsonObject ToJson() => new()
    {
        ["total"] = Count,
        ["kinds"] = new JsonArray([.. _kinds.OrderByDescending(k => k.Value.Count).ThenBy(k => k.Key.Reason, StringComparer.Ordinal).ThenBy(k => k.Key.Type, StringComparer.Ordinal).Select(k => (JsonNode)new JsonObject
        {
            ["why"] = k.Key.Reason, ["what"] = k.Key.Type, ["count"] = k.Value.Count, ["bytes"] = k.Value.Bytes,
            ["examples"] = new JsonArray([.. k.Value.Examples.Select(e => (JsonNode)JsonValue.Create(e))]),
        })]),
    };

    private static string TypeOf(string path)
    {
        var e = Path.GetExtension(path).ToLowerInvariant();
        return e.Length is > 1 and <= 12 && e.Skip(1).All(char.IsAsciiLetterOrDigit) ? e : "(no known extension)";
    }
}
