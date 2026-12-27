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
        if (parsed.Server is not null) meta[FindingKeys.Server] = parsed.Server;
        if (parsed.Database is not null) meta[FindingKeys.Database] = parsed.Database;
        if (parsed.UserName is not null) meta[FindingKeys.User] = parsed.UserName;
        if (parsed.Service is not null) meta[FindingKeys.Service] = parsed.Service;
        if (providerName is not null) meta[FindingKeys.Provider] = providerName;

        if (parsed.Braced) meta[FindingKeys.Inside] = "ODBC braces";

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
                Metadata = new Dictionary<string, string>(meta, StringComparer.OrdinalIgnoreCase) { [FindingKeys.Component] = key },
                Confidence = Confidence.High,
            };
        }
    }

    /// <summary>
    /// Findings for a general key/value setting. Checks, in order: embedded connection string, URI with credentials,
    /// well-known secret formats, then the setting name.
    /// </summary>
    public static IEnumerable<Finding> FromSetting(string analyzer, FileAnalysisContext ctx, string location, string name, string? value,
        CredentialEndpoint? siblingEndpoint = null) => FromSetting(analyzer, ctx, location, name, value, siblingEndpoint, 0);

    /// <summary>How many layers of JSON and base64 inside each other are opened.</summary>
    private const int MaxLayers = 8;

    internal static IEnumerable<Finding> FromSetting(string analyzer, FileAnalysisContext ctx, string location, string name, string? value,
        CredentialEndpoint? siblingEndpoint, int layer)
    {
        if (value is null || SecretHeuristics.IsPlaceholder(value)) return [];
        var v = value.Trim();
        var nameKind = SecretHeuristics.ClassifyName(name);

        // Connection strings stored as settings.
        if (v.Contains('=') && v.Contains(';') || v.StartsWith("jdbc:", StringComparison.OrdinalIgnoreCase) || nameKind == CredentialKind.ConnectionStringPassword)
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
                    Metadata = new(StringComparer.OrdinalIgnoreCase) { [FindingKeys.Scheme] = uri.Scheme, [FindingKeys.Server] = uri.Host, [FindingKeys.User] = uri.UserName ?? "" },
                    Confidence = Confidence.High,
                },
            ];
        }

        var valueKind = SecretHeuristics.ClassifyValue(v, name);
        if (valueKind is not null)
        {
            return
            [
                new Finding
                {
                    Analyzer = analyzer, FilePath = ctx.FilePath, Location = location, Name = name,
                    Kind = valueKind.Value.Kind, Value = v, Endpoint = siblingEndpoint, Scope = EndpointParser.ScopeFor(siblingEndpoint),
                    Metadata = new(StringComparer.OrdinalIgnoreCase) { [FindingKeys.Detector] = valueKind.Value.Label },
                    Confidence = Confidence.High,
                },
            ];
        }

        // A setting can hold a whole JSON text, or base64 of something with secrets in it.
        if (layer < MaxLayers && Inside(analyzer, ctx, location, name, v, layer) is { Count: > 0 } inside) return inside;

        // "AuthHeaderSalt" and the like: the name alone isn't enough, but it is with a random value.
        var hinted = nameKind is null && SecretHeuristics.HintsAtSecret(name) && SecretPatterns.LooksRandom(v);
        if (hinted) nameKind = CredentialKind.GenericSecret;
        if (nameKind is null || nameKind == CredentialKind.ConnectionStringPassword) return [];

        // Name looks secret; skip obvious non-secrets such as URLs without credentials, numbers and booleans.
        if (v.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || v.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) return [];
        if (double.TryParse(v, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _) && v.Length < 6) return [];

        // Keys and tokens are made by a generator. Plain words under such a name are usually something else, but people do make up passwords.
        var words = nameKind is CredentialKind.ApiKey or CredentialKind.Token && v.All(c => char.IsAsciiLetter(c) || c is ' ' or '.' or '_' or '-' or ':' or '/');

        return
        [
            new Finding
            {
                Analyzer = analyzer, FilePath = ctx.FilePath, Location = location, Name = name,
                Kind = nameKind.Value, Value = v, Endpoint = siblingEndpoint, Scope = EndpointParser.ScopeFor(siblingEndpoint),
                Confidence = v.Length >= 12 && !hinted && !words ? Confidence.Medium : Confidence.Low,
            },
        ];
    }

    private static List<Finding> Inside(string analyzer, FileAnalysisContext ctx, string location, string name, string v, int layer)
    {
        List<Finding> found = [];
        var how = "JSON";
        if (v[0] is '{' or '[')
        {
            if (JsonSettings.Read(v) is { } settings) found = settings.SelectMany(s => FromSetting(analyzer, ctx, $"{location}#{s.Location}", $"{name}#{s.Location}", s.Value, null, layer + 1, s.Name)).ToList();
        }
        else if (v.Length >= 16 && SecretPatterns.DecodeBase64(v) is { } text)
        {
            how = "base64";
            // The setting's name says nothing about the decoded text, so only what is recognized in it counts.
            found = FromSetting(analyzer, ctx, location, name, text, null, layer + 1, "").ToList();
        }
        return found.Select(f => f with { Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.Inside] = f.Metadata.TryGetValue(FindingKeys.Inside, out var i) ? $"{how}, {i}" : how } }).ToList();
    }

    /// <summary>Like the others, for a finding whose name isn't the one that tells what it is.</summary>
    private static IEnumerable<Finding> FromSetting(string analyzer, FileAnalysisContext ctx, string location, string name, string? value, CredentialEndpoint? endpoint, int layer, string judgedBy) =>
        FromSetting(analyzer, ctx, location, judgedBy, value, endpoint, layer).Select(f => f with { Name = f.Name.Contains('#') ? name + f.Name[f.Name.IndexOf('#')..] : name });
}
