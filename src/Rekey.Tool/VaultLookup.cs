using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rekey.Core.Gathering;
using Rekey.Core.Vaults;

namespace Rekey.Tool;

/// <summary>Runs the cloud's command line tool with these arguments.</summary>
internal delegate Task<(int Code, string Output, string Error)> CloudCli(IReadOnlyList<string> arguments, CancellationToken ct);

/// <summary>
/// What the 'azure' and 'aws' containers can do. Six commands look into vaults: they list names, versions and dates. Three more tell who is signed in. None returns the value of a secret,
/// and a login that may only list is enough for them.
/// </summary>
internal sealed partial class VaultLookup(string cloud, CloudCli cli, Func<string?>? signInRegion = null) : IVaults
{
    public const string Azure = VaultServices.Azure, Aws = VaultServices.Aws;

    public static string CloudOf(string service) => VaultServices.CloudOf(service);

    internal static IReadOnlyList<string> Command(VaultPlace p) => (p.Service, p.Item) switch
    {
        (VaultServices.AzureKeyVault, null) => ["keyvault", "secret", "list", "--vault-name", p.Where, "--include-managed", "true", "--query", "[].{id:id,changed:attributes.updated}"],
        // list-versions has no --include-managed, and az refuses the whole command for an option it doesn't know.
        (VaultServices.AzureKeyVault, { } name) => ["keyvault", "secret", "list-versions", "--vault-name", p.Where, "--name", name, "--query", "[].{id:id,changed:attributes.created}"],
        (VaultServices.SecretsManager, null) => ["secretsmanager", "list-secrets", "--region", p.Where, "--query", "SecretList[].{name:Name,arn:ARN,changed:LastChangedDate}"],
        (VaultServices.SecretsManager, { } name) => ["secretsmanager", "list-secret-version-ids", "--region", p.Where, "--secret-id", p.Account is null ? name : $"arn:{Partition(p.Where)}:secretsmanager:{p.Where}:{p.Account}:secret:{name}",
            "--query", "{name:Name,arn:ARN,versions:Versions[].{id:VersionId,stages:VersionStages,changed:CreatedDate}}"],
        (VaultServices.ParameterStore, null) => ["ssm", "describe-parameters", "--region", p.Where, "--query", Parameters],
        (VaultServices.ParameterStore, { } name) => ["ssm", "describe-parameters", "--region", p.Where, "--parameter-filters", $"Key=Name,Option=Equals,Values={name}", "--query", Parameters],
        _ => throw new ArgumentException("Unknown kind of vault."),
    };

    /// <summary>
    /// Who is signed in, and whether that still counts. Azure's tool knows the name by itself, also when the sign-in is long over, so it is asked for access as well.
    /// Of that answer only the end date is let out of the tool, never the token.
    /// </summary>
    internal static IReadOnlyList<IReadOnlyList<string>> WhoCommands(string cloud, string? region) => cloud == Azure
        ? [["account", "show", "--query", "{who:user.name,where:tenantId}"], ["account", "get-access-token", "--resource", "https://vault.azure.net", "--query", "{until:expiresOn}"]]
        : [["sts", "get-caller-identity", "--region", region ?? "us-east-1", "--query", "{who:Arn,where:Account}"]];

    public async Task<VaultSignIn> SignInAsync(string which, bool again = false, CancellationToken ct = default)
    {
        if (which != cloud) throw new ArgumentException($"This is the {cloud} container.");
        string? who = null;
        foreach (var command in WhoCommands(cloud, signInRegion?.Invoke()))
        {
            var (code, output, error) = await cli(command, ct);
            if (code != 0) return NotSignedIn().IsMatch(error) ? new(VaultSignIn.SignedOut) : new(VaultSignIn.Unknown, null, NoAnswer().IsMatch(error) ? $"There is no answer from {VaultServices.CloudText(cloud)}." : Says(error));
            try
            {
                using var json = JsonDocument.Parse(output);
                // arn:aws:sts::123456789012:assumed-role/RoleName/person
                who ??= $"{Text(json.RootElement, "who")?.Split(":assumed-role/")[^1] ?? "?"} ({(cloud == Azure ? "tenant" : "account")} {Text(json.RootElement, "where") ?? "?"})";
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException) { return new(VaultSignIn.Unknown, null, $"The {cloud} command line tool gave an answer that can't be read."); }
        }
        return new(VaultSignIn.SignedIn, Core.PlainText.OneLine(who!));
    }

    /// <summary>The region that AWS's sign-in was set up with: the firewall may let through no other.</summary>
    public static string? SignInRegion()
    {
        try
        {
            return File.ReadLines(Path.Combine(Environment.GetEnvironmentVariable("HOME") ?? "/", ".aws", "config")).Select(l => l.Split('=', 2, StringSplitOptions.TrimEntries))
                .FirstOrDefault(p => p is ["sso_region", _] && Region().IsMatch(p[1]))?[1];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; } // nobody signed in yet
    }

    [GeneratedRegex(@"\A[a-z]{2}(-[a-z]+)+-[0-9]\z", RegexOptions.CultureInvariant)]
    private static partial Regex Region();

    private const string Parameters = "Parameters[].{name:Name,arn:ARN,version:Version,changed:LastModifiedDate}";

    private static string Partition(string region) => region.StartsWith("us-gov-", StringComparison.Ordinal) ? "aws-us-gov" : region.StartsWith("cn-", StringComparison.Ordinal) ? "aws-cn" : "aws";

    public async Task<IReadOnlyList<VaultItem>> LookUpAsync(VaultPlace place, CancellationToken ct = default)
    {
        if (place.Problem() is { } problem) throw new ArgumentException(problem);
        if (CloudOf(place.Service) != cloud) throw new ArgumentException($"{VaultServices.Text(place.Service)} isn't in {cloud}.");
        var (code, output, error) = await cli(Command(place), ct);
        if (code != 0) return NotThere().IsMatch(error) ? [] : throw new InvalidOperationException(Explain(place, error));
        try
        {
            using var json = JsonDocument.Parse(string.IsNullOrWhiteSpace(output) ? "[]" : output);
            return Read(place, json.RootElement);
        }
        catch (JsonException) { throw new InvalidOperationException($"The {cloud} command line tool gave an answer that can't be read."); }
    }

    private static IReadOnlyList<VaultItem> Read(VaultPlace place, JsonElement json)
    {
        if (place is { Service: VaultServices.SecretsManager, Item: not null })
        {
            CheckAccount(place, json);
            var present = json.GetProperty("versions").EnumerateArray().FirstOrDefault(v => v.TryGetProperty("stages", out var s) && s.ValueKind == JsonValueKind.Array && s.EnumerateArray().Any(x => x.GetString() == "AWSCURRENT"));
            return present.ValueKind == JsonValueKind.Undefined ? [] : [new(Text(json, "name") ?? place.Item, Text(present, "id"), Date(present))];
        }
        if (json.ValueKind != JsonValueKind.Array) return [];
        List<VaultItem> items = [];
        foreach (var e in json.EnumerateArray())
        {
            CheckAccount(place, e);
            // https://myvault.vault.azure.net/secrets/name/version
            var id = Text(e, "id")?.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if ((Text(e, "name") ?? id?.ElementAtOrDefault(3)) is { } name) items.Add(new(name, place.Item is null ? null : Text(e, "version") ?? id?.ElementAtOrDefault(4), Date(e)));
        }
        // Key Vault lists every version. The newest is the one in use.
        return place.Item is null ? [.. items.OrderBy(i => i.Name, StringComparer.OrdinalIgnoreCase)] : [.. items.OrderByDescending(i => i.Changed).Take(1)];
    }

    /// <summary>Another account can have an item of the same name.</summary>
    private static void CheckAccount(VaultPlace place, JsonElement e)
    {
        if (place.Account is { } wanted && Text(e, "arn")?.Split(':').ElementAtOrDefault(4) is { Length: > 0 } its && its != wanted)
            throw new InvalidOperationException($"The aws container is signed in to account {its}, but this is in account {wanted}. Sign in to that one. {How(Aws)}");
    }

    private static string? Text(JsonElement e, string name) =>
        !e.TryGetProperty(name, out var v) ? null : v.ValueKind == JsonValueKind.String ? v.GetString() : v.ValueKind == JsonValueKind.Number ? v.GetRawText() : null;

    private static DateTimeOffset? Date(JsonElement e) =>
        DateTimeOffset.TryParse(Text(e, "changed"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d.ToUniversalTime() : null;

    // Not the command itself: the demo's own system has another one, and the panel knows which.
    private static string How(string cloud) => $"The {VaultServices.CloudText(cloud)} panel of a viewer shows how.";

    public static string SignIn(string cloud) => $"docker compose exec {cloud} sign-in";

    private string Explain(VaultPlace place, string error)
    {
        if (NoAnswer().IsMatch(error))
            return cloud == Azure ? $"There is no answer from the vault {place.Where}. It may not exist (the ones in the demo don't), or this computer can't reach Azure." : $"There is no answer from AWS in {place.Where}. The region may not exist, or this computer can't reach AWS.";
        if (NotSignedIn().IsMatch(error)) return $"Nobody is signed in to {(cloud == Azure ? "Azure" : "AWS")}, or the sign-in is over. {How(cloud)}";
        return Says(error);
    }

    private string Says(string error)
    {
        var line = error.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault() ?? "it failed without a message.";
        return $"{(cloud == Azure ? "Azure" : "AWS")} says: {Core.PlainText.OneLine(line.Length > 400 ? line[..400] + "..." : line)}";
    }

    [GeneratedRegex(@"az login|AADSTS|Unable to locate credentials|sso login|aws login|token has expired|ExpiredToken|Error loading SSO Token|InvalidClientTokenId|UnrecognizedClient", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NotSignedIn();

    [GeneratedRegex(@"Tunnel connection failed: 50\d|Failed to resolve|NameResolutionError|Name or service not known|Could not connect to the endpoint", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NoAnswer();

    [GeneratedRegex(@"\(SecretNotFound\)|\(ResourceNotFoundException\)|\(ParameterNotFound\)", RegexOptions.CultureInvariant)]
    private static partial Regex NotThere();

    /// <summary>The tool in this container, with the sign-in it has. It is started directly, not by a shell.</summary>
    public static CloudCli Runner(string cloud)
    {
        var tool = ToolFinder.Find(cloud == Azure ? "az" : "aws") ?? throw new InvalidOperationException($"This is for the '{cloud}' container.");
        return async (arguments, ct) =>
        {
            var psi = new ProcessStartInfo(tool, [.. arguments, "--output", "json", .. cloud == Azure ? new[] { "--only-show-errors" } : []]) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            using var p = Process.Start(psi)!;
            p.StandardInput.Close(); // never wait for a prompt
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(TimeSpan.FromMinutes(2));
            try
            {
                var (output, error) = (p.StandardOutput.ReadToEndAsync(limit.Token), p.StandardError.ReadToEndAsync(limit.Token));
                await p.WaitForExitAsync(limit.Token);
                return (p.ExitCode, await output, await error);
            }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                ct.ThrowIfCancellationRequested();
                return (-1, "", "no answer within 2 minutes.");
            }
        };
    }
}
