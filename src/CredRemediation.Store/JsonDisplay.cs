using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace CredRemediation.Store;

/// <summary>Shared by both viewers to show a host's metadata as JSON with sections that open and close.</summary>
public static class JsonDisplay
{
    // Only ever shown as plain text, so quotes and + need no \u escapes.
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
    private static readonly JsonSerializerOptions Compact = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    public static string Text(JsonNode node) => node.ToJsonString(Indented);
    public static string Value(JsonNode? node) => node?.ToJsonString(Compact) ?? "null";

    /// <summary>What a node holds: name (null inside an array), value and path. Null when it is a single value.</summary>
    public static IReadOnlyList<(string? Name, JsonNode? Node, string Path)>? Children(JsonNode? node, string path) => node switch
    {
        JsonObject o => [.. o.Select(p => ((string?)p.Key, p.Value, $"{path}\n{p.Key}"))],
        JsonArray a => [.. a.Select((n, i) => ((string?)null, n, $"{path}\n{i}"))],
        _ => null,
    };

    /// <summary>Paths of every section below a node, for "Collapse all".</summary>
    public static IEnumerable<string> Sections(JsonNode? node, string path = "") =>
        (Children(node, path) ?? []).Where(c => Children(c.Node, c.Path) is { Count: > 0 }).SelectMany(c => Sections(c.Node, c.Path).Prepend(c.Path));

    public static string Kind(JsonNode? node) => node?.GetValueKind() switch
    {
        JsonValueKind.String => "string", JsonValueKind.Number => "number", JsonValueKind.True or JsonValueKind.False => "bool", _ => "null",
    };

    /// <summary>Shown in place of a closed section's content.</summary>
    public static string Closed(JsonNode? node) => node switch
    {
        JsonArray { Count: 1 } => "[ 1 item ]", JsonArray a => $"[ {a.Count} items ]",
        JsonObject { Count: 1 } => "{ 1 value }", JsonObject o => $"{{ {o.Count} values }}",
        _ => "", // a plain value has no section to close
    };
}
