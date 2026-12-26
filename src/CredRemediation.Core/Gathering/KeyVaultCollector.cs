using System.Text.Json;
using System.Text.RegularExpressions;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Gathering;

/// <summary>Reads the current version of every enabled secret in Azure Key Vaults, through the Azure CLI.</summary>
public static partial class KeyVaultCollector
{
    public const string AnalyzerName = "azure-key-vault";
    private const int Parallelism = 4;

    /// <summary>True for the paths this collector gives its findings: one vault secret is the same place whichever machine read it.</summary>
    public static bool IsVaultPath(string path) => path.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The name a setting has in a vault, or null when it can't have one. Vault names allow letters, digits and dashes only, so .NET's
    /// ':' between sections (and '__' in environment variables) is written '--' there; its Key Vault configuration provider reads that back as ':'.
    /// </summary>
    public static string? SecretNameFor(string key)
    {
        var name = key.Replace(":", "--").Replace("__", "--");
        return SecretName().IsMatch(name) ? name : null;
    }

    public static bool IsVaultName(string name) => VaultName().IsMatch(name);

    public static async Task<(List<Finding> Findings, List<GatherError> Errors)> CollectAsync(AzureCliRunner az, IEnumerable<string> vaults, bool allVaults,
        string? subscription, string machineName, Serilog.ILogger? log, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var errors = new List<GatherError>();
        string[] sub = string.IsNullOrWhiteSpace(subscription) ? [] : ["--subscription", subscription.Trim()];
        var names = vaults.ToList();

        if (allVaults)
        {
            var (json, error) = await RunAsync(az, ["keyvault", "list", "--resource-type", "vault", .. sub], ct);
            using (json)
            {
                if (json is null) errors.Add(new GatherError("Azure Key Vault", $"Could not list vaults: {error}"));
                else names.AddRange(json.RootElement.EnumerateArray().Select(v => Text(v, "name")).OfType<string>());
            }
        }

        foreach (var vault in names.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            var vaultPath = $"keyvault:{vault}";
            if (!IsVaultName(vault)) { errors.Add(new GatherError(vaultPath, "Not a valid Key Vault name.")); continue; }

            log?.Information("Reading Key Vault {Vault}", vault);
            var (list, listError) = await RunAsync(az, ["keyvault", "secret", "list", "--vault-name", vault, "--include-managed", "true", .. sub], ct);
            if (list is null) { errors.Add(new GatherError(vaultPath, $"Could not list secrets: {listError}")); continue; }

            var secrets = new List<string>();
            using (list)
            {
                foreach (var s in list.RootElement.EnumerateArray())
                {
                    var name = Text(s, "id")?.Split('/', StringSplitOptions.RemoveEmptyEntries).ElementAtOrDefault(3);
                    if (name is null || !SecretName().IsMatch(name)) { errors.Add(new GatherError(vaultPath, "Skipped a secret with an unexpected id.")); continue; }
                    // The vault refuses to return a disabled secret's value.
                    if (s.TryGetProperty("attributes", out var a) && a.TryGetProperty("enabled", out var on) && on.ValueKind == JsonValueKind.False)
                        log?.Information("  skipped {SecretName} (disabled)", name);
                    else secrets.Add(name);
                }
            }

            using var gate = new SemaphoreSlim(Parallelism);
            var read = await Task.WhenAll(secrets.Select(async name =>
            {
                await gate.WaitAsync(ct);
                try { return (Name: name, Result: await RunAsync(az, ["keyvault", "secret", "show", "--vault-name", vault, "--name", name, .. sub], ct)); }
                finally { gate.Release(); }
            }));

            var before = findings.Count;
            foreach (var (name, (json, error)) in read)
            {
                using (json)
                {
                    if (json is null) errors.Add(new GatherError($"{vaultPath}/{name}", $"Could not read the secret: {error}"));
                    else findings.AddRange(FromSecret(vault, name, json.RootElement, machineName));
                }
            }
            log?.Information("  {Findings,3} finding(s)  {Vault} ({SecretCount} secrets)", findings.Count - before, vault, secrets.Count);
        }
        return (findings, errors);
    }

    private static IEnumerable<Finding> FromSecret(string vault, string name, JsonElement s, string machineName)
    {
        var value = Text(s, "value");
        if (string.IsNullOrWhiteSpace(value)) return [];

        // https://<vault host>/secrets/<name>, without the version, so the next version of the secret is found in the same place.
        var id = Text(s, "id") ?? "";
        var parts = id.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var path = $"https://{(parts.Length > 1 ? parts[1].ToLowerInvariant() : vault.ToLowerInvariant() + ".vault.azure.net")}/secrets/{name}";

        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["keyVault"] = vault, ["source"] = "Azure CLI" };
        if (parts.Length > 4) meta["version"] = parts[4];
        var contentType = Text(s, "contentType");
        if (contentType is not null) meta["contentType"] = contentType;
        if (s.TryGetProperty("attributes", out var a))
            foreach (var key in new[] { "created", "updated", "expires" })
                if (Text(a, key) is { } v) meta[key] = v;

        var ctx = new FileAnalysisContext { FilePath = path, Content = "", MachineName = machineName };
        List<Finding> found;
        if (contentType is "application/x-pkcs12" or "application/x-pem-file")
        {
            found = [Whole(CredentialKind.PrivateKey, Confidence.High, "Private key of a Key Vault certificate.")];
        }
        else
        {
            found = FindingFactory.FromSetting(AnalyzerName, ctx, name, name, value).ToList();
            // It is in a vault, so someone called it a secret even if the name and format don't say so.
            if (found.Count == 0) found = [Whole(CredentialKind.GenericSecret, Confidence.Medium, null)];
        }
        return found.Select(f => f with { Metadata = Merge(f.Metadata, meta) });

        Finding Whole(CredentialKind kind, Confidence confidence, string? note) => new()
        {
            Analyzer = AnalyzerName, FilePath = path, Location = name, Name = name, Kind = kind, Value = value, Confidence = confidence, Note = note,
        };
    }

    private static Dictionary<string, string> Merge(Dictionary<string, string> a, Dictionary<string, string> b)
    {
        var m = new Dictionary<string, string>(a, StringComparer.OrdinalIgnoreCase);
        foreach (var (k, v) in b) m[k] = v;
        return m;
    }

    private static async Task<(JsonDocument? Json, string Error)> RunAsync(AzureCliRunner az, IReadOnlyList<string> arguments, CancellationToken ct)
    {
        try
        {
            var r = await az(arguments, ct);
            if (r.ExitCode != 0) return (null, Summarize(r.Error));
            return (JsonDocument.Parse(r.Output), "");
        }
        catch (JsonException) { return (null, "the Azure CLI did not return JSON."); } // never echo the output: it can hold a secret
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or ArgumentException or IOException) { return (null, ex.Message); }
    }

    private static string Summarize(string error)
    {
        var line = error.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "the Azure CLI failed without a message.";
        return line.Length > 400 ? line[..400] + "..." : line;
    }

    private static string? Text(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$")]
    private static partial Regex VaultName();

    [GeneratedRegex("^[A-Za-z0-9-]{1,127}$")]
    private static partial Regex SecretName();
}
