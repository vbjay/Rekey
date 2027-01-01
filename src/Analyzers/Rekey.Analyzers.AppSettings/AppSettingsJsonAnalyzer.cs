using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using System.Text.Json;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Analyzers;

/// <summary>
/// ASP.NET Core JSON configuration: appsettings.json, appsettings.{Environment}.json, user-secrets secrets.json, launchSettings.json and Azure Functions' local.settings.json.
/// Every finding is named by its full key in configuration form (Section:Sub:Key), as "dotnet user-secrets" writes it.
/// </summary>
public sealed partial class AppSettingsJsonAnalyzer : IFileAnalyzer
{
    public string Name => "appsettings.json";

    private static readonly JsonDocumentOptions Options = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        MaxDepth = JsonSettings.MaxDepth,
    };

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return (f.StartsWith("appsettings", StringComparison.Ordinal) && f.EndsWith(".json", StringComparison.Ordinal))
               || f is "secrets.json" or "launchsettings.json" or "local.settings.json" or "connectionstrings.json";
    }

    public bool Recognizes(string start) => Content().IsMatch(start);

    [GeneratedRegex(@"^\s*\{\s*""", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex Content();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(ctx.Content.TrimStart('\uFEFF'), Options);
        }
        catch (JsonException ex)
        {
            throw new FormatException($"Invalid JSON: {ex.Message}", ex);
        }

        using (doc)
        {
            var findings = new List<Finding>();
            Walk(ctx, doc.RootElement, [], findings);
            // A connection string's extra secrets have "#part" after the key.
            var named = findings.Select(f => f with { Name = f.Metadata.ContainsKey(FindingKeys.Component) ? f.Location[..f.Location.LastIndexOf('#')] : f.Location });
            if (UserSecretsId(ctx.FilePath) is { } id)
                named = named.Select(f => f with
                {
                    Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.UserSecretsId] = id },
                    Note = f.Note ?? "From dotnet user-secrets (developer secrets stored in a user profile).",
                });
            return named.ToList();
        }
    }

    /// <summary>.../UserSecrets/(id)/secrets.json</summary>
    private static string? UserSecretsId(string path) =>
        path.Split('/', '\\') is [.., var folder, var id, var file] && folder.Equals("UserSecrets", StringComparison.OrdinalIgnoreCase) && file.Equals("secrets.json", StringComparison.OrdinalIgnoreCase) ? id : null;

    private void Walk(FileAnalysisContext ctx, JsonElement element, List<string> path, List<Finding> findings)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    // secrets.json usually has flat keys: "Smtp:Password" means the same as { "Smtp": { "Password": ... } }.
                    var segments = prop.Name.Split(':');
                    path.AddRange(segments);
                    if (prop.Value.ValueKind == JsonValueKind.String)
                        Leaf(ctx, element, prop.Name, prop.Value.GetString(), path, findings);
                    else
                        Walk(ctx, prop.Value, path, findings);
                    path.RemoveRange(path.Count - segments.Length, segments.Length);
                }
                break;
            case JsonValueKind.Array:
                var i = 0;
                foreach (var item in element.EnumerateArray())
                {
                    path.Add(i.ToString(System.Globalization.CultureInfo.InvariantCulture));
                    if (item.ValueKind == JsonValueKind.String)
                        Leaf(ctx, null, path[^2], item.GetString(), path, findings);
                    else
                        Walk(ctx, item, path, findings);
                    path.RemoveAt(path.Count - 1);
                    i++;
                }
                break;
        }
    }

    private void Leaf(FileAnalysisContext ctx, JsonElement? parent, string name, string? value, List<string> path, List<Finding> findings)
    {
        var location = string.Join(':', path);
        var underConnectionStrings = path.Count >= 2 && path[0].Equals("ConnectionStrings", StringComparison.OrdinalIgnoreCase);
        if (underConnectionStrings && value is not null)
        {
            findings.AddRange(FindingFactory.FromConnectionString(Name, ctx, location, name, value));
            return;
        }

        CredentialEndpoint? sibling = null;
        if (parent is { } p && SecretHeuristics.ClassifyName(name) is not null)
            sibling = SiblingEndpoint(ctx, p, path, name[..(name.LastIndexOf(':') + 1)]);
        // { "name": "DB_PASSWORD", "value": "..." }: the name beside it tells what the value is.
        var judged = parent is { } o && name.Equals("value", StringComparison.OrdinalIgnoreCase) && o.EnumerateObject().FirstOrDefault(x => x.Name.ToLowerInvariant() is "name" or "key") is { Value.ValueKind: JsonValueKind.String } called ? called.Value.GetString()! : name;
        findings.AddRange(FindingFactory.FromSetting(Name, ctx, location, judged, value, sibling));
    }

    /// <param name="prefix">What the key starts with when it is flat ("Smtp:"); only keys right beside it count.</param>
    /// <summary>For { "Host": "smtp.x", "Port": 587, "User": "app", "Password": "..." } builds the endpoint from the siblings.</summary>
    private static CredentialEndpoint? SiblingEndpoint(FileAnalysisContext ctx, JsonElement parent, List<string> path, string prefix)
    {
        string? user = null, host = null;
        int? port = null;
        foreach (var prop in parent.EnumerateObject())
        {
            if (!prop.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) || prop.Name.IndexOf(':', prefix.Length) >= 0) continue;
            var n = SecretHeuristics.NormalizeName(prop.Name[prefix.Length..]);
            if (prop.Value.ValueKind == JsonValueKind.String)
            {
                var s = prop.Value.GetString();
                if (user is null && EndpointParser.UserKeys.Contains(n)) user = s;
                else if (host is null && EndpointParser.HostKeys.Contains(n)) host = s;
                else if (port is null && n == "port" && int.TryParse(s, out var ps)) port = ps;
            }
            else if (n == "port" && prop.Value.TryGetInt32(out var pi)) port = pi;
        }
        return EndpointParser.FromSettings(host, port, user, path.Count >= 2 ? path[^2] : null, ctx.MachineName);
    }
}
