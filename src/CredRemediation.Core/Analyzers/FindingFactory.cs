using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Analyzers;

/// <summary>Turns a named setting into findings using the shared heuristics. New analyzers should use this so results stay consistent.</summary>
public static class FindingFactory
{
    /// <summary>Findings for a value known to be a connection string.</summary>
    public static IEnumerable<Finding> FromConnectionString(string analyzer, FileAnalysisContext ctx, string location, string name, string value,
        string? providerName = null)
    {
        if (SecretHeuristics.IsPlaceholder(value)) yield break;
        var parsed = ConnectionStringParser.Parse(value, providerName);
        if (parsed is null) yield break;

        var endpoint = EndpointParser.FromServer(parsed.Server, parsed.Port, parsed.UserName, parsed.Service, ctx.MachineName);
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (parsed.Server is not null) meta["server"] = parsed.Server;
        if (parsed.Database is not null) meta["database"] = parsed.Database;
        if (parsed.UserName is not null) meta["user"] = parsed.UserName;
        if (parsed.Service is not null) meta["service"] = parsed.Service;
        if (providerName is not null) meta["provider"] = providerName;

        if (!string.IsNullOrEmpty(parsed.Password) && !SecretHeuristics.IsPlaceholder(parsed.Password))
        {
            yield return new Finding
            {
                Analyzer = analyzer,
                FilePath = ctx.FilePath,
                Location = location,
                Name = name,
                Kind = CredentialKind.ConnectionStringPassword,
                Value = parsed.Password,
                Endpoint = endpoint,
                Scope = EndpointParser.ScopeFor(endpoint),
                Metadata = meta,
                Confidence = Confidence.High,
                Note = parsed.UserName is null ? "Password present without a user name" : null,
            };
        }

        foreach (var (key, secret, kind) in parsed.OtherSecrets)
        {
            if (SecretHeuristics.IsPlaceholder(secret)) continue;
            yield return new Finding
            {
                Analyzer = analyzer,
                FilePath = ctx.FilePath,
                Location = $"{location}#{key}",
                Name = name,
                Kind = kind,
                Value = secret,
                Endpoint = endpoint,
                Metadata = new Dictionary<string, string>(meta, StringComparer.OrdinalIgnoreCase) { ["component"] = key },
                Confidence = Confidence.High,
            };
        }
    }

    /// <summary>
    /// Findings for a general key/value setting. Checks, in order: embedded connection string, URI with credentials,
    /// well-known secret formats, then the setting name.
    /// </summary>
    public static IEnumerable<Finding> FromSetting(string analyzer, FileAnalysisContext ctx, string location, string name, string? value,
        CredentialEndpoint? siblingEndpoint = null)
    {
        if (value is null || SecretHeuristics.IsPlaceholder(value)) return [];
        var v = value.Trim();
        var nameKind = SecretHeuristics.ClassifyName(name);

        // Connection strings stored as settings.
        if (v.Contains('=') && v.Contains(';') || nameKind == CredentialKind.ConnectionStringPassword)
        {
            var cs = FromConnectionString(analyzer, ctx, location, name, v).ToList();
            if (cs.Count > 0) return cs;
        }

        if (UriCredentialParser.TryParse(v, out var uri))
        {
            var ep = EndpointParser.FromServer(uri.Host, uri.Port, uri.UserName, uri.Service, ctx.MachineName);
            return
            [
                new Finding
                {
                    Analyzer = analyzer, FilePath = ctx.FilePath, Location = location, Name = name,
                    Kind = CredentialKind.UriCredential, Value = uri.Password, Endpoint = ep, Scope = EndpointParser.ScopeFor(ep),
                    Metadata = new(StringComparer.OrdinalIgnoreCase) { ["scheme"] = uri.Scheme, ["server"] = uri.Host, ["user"] = uri.UserName ?? "" },
                    Confidence = Confidence.High,
                },
            ];
        }

        var valueKind = SecretHeuristics.ClassifyValue(v);
        if (valueKind is not null)
        {
            return
            [
                new Finding
                {
                    Analyzer = analyzer, FilePath = ctx.FilePath, Location = location, Name = name,
                    Kind = valueKind.Value.Kind, Value = v, Endpoint = siblingEndpoint, Scope = EndpointParser.ScopeFor(siblingEndpoint),
                    Metadata = new(StringComparer.OrdinalIgnoreCase) { ["detector"] = valueKind.Value.Label },
                    Confidence = Confidence.High,
                },
            ];
        }

        if (nameKind is null || nameKind == CredentialKind.ConnectionStringPassword) return [];

        // Name looks secret; skip obvious non-secrets such as URLs without credentials, numbers and booleans.
        if (v.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || v.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return [];
        if (double.TryParse(v, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _) && v.Length < 6) return [];

        return
        [
            new Finding
            {
                Analyzer = analyzer, FilePath = ctx.FilePath, Location = location, Name = name,
                Kind = nameKind.Value, Value = v, Endpoint = siblingEndpoint, Scope = EndpointParser.ScopeFor(siblingEndpoint),
                Confidence = v.Length >= 12 ? Confidence.Medium : Confidence.Low,
            },
        ];
    }
}
