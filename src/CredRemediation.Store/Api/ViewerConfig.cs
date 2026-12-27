using System.Security.Cryptography;
using System.Text.Json;

namespace CredRemediation.Store;

/// <summary>What a viewer needs to use the API: its address and this viewer's own token. Made by 'credrem setup', 'credrem viewer-config' or 'credrem serve'. As private as a password.</summary>
public sealed record ViewerConfig
{
    public required string Name { get; init; }
    public required string ApiUrl { get; init; }
    /// <summary>The API's certificate, by its SHA-256: the viewer talks to that one only.</summary>
    public required string CertificateSha256 { get; init; }
    public required string Token { get; init; }

    /// <summary>In a container the API has another address than in the file.</summary>
    public const string AddressVariable = "CREDREM_API_URL";

    public static string NewToken() => "cra_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static ViewerConfig Load(string path)
    {
        ViewerConfig? c = null;
        try { c = JsonSerializer.Deserialize<ViewerConfig>(File.ReadAllText(path), IntakeConfig.Json); }
        catch (JsonException) { }
        if (c is null || string.IsNullOrWhiteSpace(c.Token) || string.IsNullOrWhiteSpace(c.ApiUrl))
            throw new InvalidDataException($"{path} isn't a viewer config. Use viewers/desktop.json of the deployment, or make one with 'credrem viewer-config'.");
        return Environment.GetEnvironmentVariable(AddressVariable) is { Length: > 0 } address ? c with { ApiUrl = address } : c;
    }

    public string ToJson() => JsonSerializer.Serialize(this, IntakeConfig.Json);
}
