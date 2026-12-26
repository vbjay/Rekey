using CredRemediation.Core.Analyzers;
using System.Text.Json;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// ASP.NET Core JSON configuration: appsettings.json, appsettings.{Environment}.json and user-secrets secrets.json.
/// Every finding is named by its full key in configuration form (Section:Sub:Key), as "dotnet user-secrets" writes it.
/// </summary>
public sealed class AppSettingsJsonAnalyzer : IFileAnalyzer
{
    public string Name => "appsettings.json";

    private static readonly JsonDocumentOptions Options = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        MaxDepth = 128,
    };

    private static readonly string[] UserKeys = ["user", "username", "userid", "login", "uid", "account", "accountname", "clientid"];
    private static readonly string[] HostKeys = ["host", "hostname", "server", "address", "smtpserver", "endpoint"];

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return (f.StartsWith("appsettings", StringComparison.Ordinal) && f.EndsWith(".json", StringComparison.Ordinal))
               || f == "secrets.json";
    }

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
            return findings.Select(f => f with { Name = f.Metadata.ContainsKey("component") ? f.Location[..f.Location.LastIndexOf('#')] : f.Location }).ToList();
        }
    }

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
        findings.AddRange(FindingFactory.FromSetting(Name, ctx, location, name, value, sibling));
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
                if (user is null && UserKeys.Contains(n)) user = s;
                else if (host is null && HostKeys.Contains(n)) host = s;
                else if (port is null && n == "port" && int.TryParse(s, out var ps)) port = ps;
            }
            else if (n == "port" && prop.Value.TryGetInt32(out var pi)) port = pi;
        }
        if (host is null && user is null) return null;
        var sectionName = path.Count >= 2 ? path[^2].ToLowerInvariant() : null;
        var service = sectionName switch
        {
            not null when sectionName.Contains("smtp") || sectionName.Contains("mail") => "smtp",
            not null when sectionName.Contains("redis") => "redis",
            not null when sectionName.Contains("rabbit") => "amqp",
            not null when sectionName.Contains("ldap") => "ldap",
            not null when sectionName.Contains("ftp") => "ftp",
            _ => null,
        };
        if (host is not null && host.Contains("://")) host = new Uri(host, UriKind.Absolute) is var u ? u.Host : host;
        return host is not null
            ? EndpointParser.FromServer(host, port, user, service, ctx.MachineName)
            : new CredentialEndpoint { Host = "(unspecified)", Login = user!.ToLowerInvariant(), Service = service };
    }
}
