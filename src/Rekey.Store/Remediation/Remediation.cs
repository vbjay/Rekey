using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Store;

/// <summary>One new value to enter: a credential, or linked ones that hold the same old secret. Linked ones with another old secret are items of their own, so a new secret never goes to a host that didn't have the old one.</summary>
/// <param name="Key">Names the item when passing its new value: its lowest credential id.</param>
/// <param name="Warning">Set when it is linked with another item here: which hosts would get what is entered for it.</param>
public sealed record RemediationItem(long Key, IReadOnlyList<long> CredentialIds, string Label, int Places, string? Warning = null)
{
    /// <summary>Set when it is a machine key, which can be generated.</summary>
    public RemediationMachineKey? MachineKey { get; init; }
}

/// <summary>Linked with a chosen credential, but holding another secret, so left out until a person asks for it.</summary>
public sealed record RemediationLeftOut(long CredentialId, string Label, string Hosts);

/// <summary>A setting a script can change, in a file, or in a vault when <paramref name="Vault"/> is set. <paramref name="File"/> is only text when <paramref name="UserSecretsId"/> is set; the script finds the file itself.</summary>
public sealed record RemediationEdit(string Host, bool Windows, string File, string Location, string? Component, string Kind, string? UserSecretsId, long CredentialId, long Item, string? Vault = null)
{
    /// <summary>For <paramref name="Kind"/> "line", any text file: the line the secret was on, what it is called there, how long it is, and how the file quotes things.</summary>
    public RemediationLine? At { get; init; }

    /// <summary>The setting as people know it.</summary>
    public string Label => Location + (Component is null ? "" : $" ({Component})") + (Vault is not null && Location.Contains("--", StringComparison.Ordinal) ? $" ({Location.Replace("--", ":")} to .NET programs)" : "");
}

public sealed record RemediationLine(int Number, string Name, int Length, string Syntax);

/// <summary>A place that a person has to change. The host's script lists it too, with commands to open the file.</summary>
public sealed record RemediationManual(string Host, long CredentialId, string Place, string Step, string File = "", int Line = 0);

public sealed record RemediationPlan(IReadOnlyList<RemediationItem> Items, IReadOnlyList<RemediationEdit> Edits, IReadOnlyList<RemediationManual> Manual, IReadOnlyList<RemediationLeftOut> LeftOut)
{
    public static readonly RemediationPlan None = new([], [], [], []);

    /// <summary>What no script can change, but a script can list on its host, with commands to open the files.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<RemediationItem> HandItems => [.. Items.Where(i => i.Places == 0 && Manual.Any(m => m.Host != CredentialStore.VaultHost && i.CredentialIds.Contains(m.CredentialId)))];

    /// <summary>Every host that gets a script, and how many settings it changes there.</summary>
    public IReadOnlyList<(string Host, int Places)> Hosts => Edits.GroupBy(e => (e.Host, e.Windows)).Select(g => (g.Key.Host, g.Count())).ToList();
}

/// <summary>An item with the new value entered for it, ready for the scripts. Without a value, the script asks for it.</summary>
public sealed record RemediationEntry(IReadOnlyList<long> CredentialIds, string Label, string? Value)
{
    /// <summary>No script can change it: the script says where it is.</summary>
    public bool ByHand { get; init; }

    /// <summary>The algorithms to set beside a machine key. Null leaves them as they are.</summary>
    public MachineKeyChoice? MachineKey { get; init; }

    /// <summary>What the viewers say about it in the collection.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string State => ByHand ? "(by hand, the script says where)" : Value is null ? "(asks when it runs)" : "(new value entered)";

    public override string ToString() => Label; // not the value
}

/// <summary>Items collected from different rows, to make the scripts of all of them at once. Only in memory: it holds new secrets.</summary>
public sealed class RemediationCollection
{
    private readonly List<RemediationEntry> _entries = [];

    public IReadOnlyList<RemediationEntry> Entries => _entries;

    /// <summary>Adds an item. A credential is collected once: what was entered for it before is replaced.</summary>
    public void Add(RemediationEntry entry)
    {
        for (var i = _entries.Count - 1; i >= 0; i--)
        {
            var left = _entries[i].CredentialIds.Except(entry.CredentialIds).ToList();
            if (left.Count == _entries[i].CredentialIds.Count) continue;
            if (left.Count == 0) _entries.RemoveAt(i);
            else _entries[i] = _entries[i] with { CredentialIds = left, Label = string.Join(", ", left.Select(id => "#" + id)) };
        }
        _entries.Add(entry);
    }

    public void Remove(RemediationEntry entry) => _entries.Remove(entry);
    public void Clear() => _entries.Clear();
}

/// <summary>A finished script. It holds the new secrets, unless it asks for them.</summary>
public sealed record RemediationScript(string Host, string FileName, string Content, int Places)
{
    // Records print every property, and this one must not end up in a log.
    public override string ToString() => FileName;

    /// <summary>Writes it to a folder, readable by this account only where the system has file modes. Replaces a script with the same name.</summary>
    public async Task<string> SaveAsync(string folder)
    {
        var path = Path.Combine(folder, FileName);
        File.Delete(path); // so the mode below applies
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        await using var w = new StreamWriter(path, new UTF8Encoding(false), options);
        await w.WriteAsync(Content);
        return path;
    }
}

/// <summary>What both viewers say before anyone runs a script.</summary>
public static class RemediationAdvice
{
    public const string Title = "Warning: these scripts change live settings";
    public const string Text = "Never apply one you haven't checked. A wrong value or a stale file can take an application down.";
    public static readonly IReadOnlyList<string> Steps =
    [
        "Back up the files listed below on each host. The scripts keep copies too, but don't rely on those alone. Key Vault keeps its old versions.",
        "Run the script without options first. That is a dry run: it changes a copy in memory, checks it, and shows the difference. No file is touched.",
        "Read the difference. Only when it is right, run it again with -Apply (Windows) or --apply (Linux).",
        "Change the secret where it is issued too (database login, mail account, key page), then test the application.",
    ];
    public const string LeftOut = "Linked, but with a different secret, so left out: the new secret would reach a host that never had the old one. A server can lie about its settings to get it. Include one only if you know that host uses this login; it then gets a value of its own.";
    public const string Bound = "Each script runs only on the host it was made for, and stops anywhere else, even for a dry run.";
    public const string Holds = "A generated script holds the new secrets. Keep it private, and delete it when you are done.";
}

public sealed partial class CredentialStore
{
    /// <summary>
    /// Where the given credentials are now, and which of those places a script can change.
    /// </summary>
    /// <param name="wholeGroup">Also the credentials linked with them, except false positives and accepted risks. Those with another secret are not included, but listed in <see cref="RemediationPlan.LeftOut"/>.</param>
    public RemediationPlan PlanRemediation(IReadOnlyCollection<long> ids, bool wholeGroup) => Remediation(ids, wholeGroup).Plan;

    private (RemediationPlan Plan, Dictionary<long, string?> Old) Remediation(IReadOnlyCollection<long> ids, bool wholeGroup)
    {
        var all = ListCredentials(new() { Replacements = true });
        var picked = all.Where(c => ids.Contains(c.Id)).ToList();
        if (picked.Count == 0) return (RemediationPlan.None, []);
        List<RemediationLeftOut> leftOut = [];
        if (wholeGroup)
        {
            var secrets = picked.Where(c => c.GroupId is not null).Select(c => (c.GroupId, c.ValueFingerprint)).ToHashSet();
            var groups = secrets.Select(s => s.GroupId).ToHashSet();
            var linked = all.Where(c => c.GroupId is not null && groups.Contains(c.GroupId) && !ids.Contains(c.Id) && c.Status is not (CredentialStatus.FalsePositive or CredentialStatus.AcceptedRisk)).ToList();
            var found = ListCredentials().Select(c => c.Id).ToHashSet(); // the new value of a rotated one isn't another login
            // The same key in another file brings the other key of that file's machineKey, and that one can be in more files again.
            for (var before = 0; before != picked.Count;)
            {
                before = picked.Count;
                var partners = MachineKeyPartners(picked);
                picked.AddRange(linked.Where(c => secrets.Contains((c.GroupId, c.ValueFingerprint)) || partners.Contains(c.Id) && found.Contains(c.Id)));
                linked.RemoveAll(picked.Contains);
                secrets.UnionWith(picked.Where(c => c.GroupId is not null).Select(c => (c.GroupId, c.ValueFingerprint)));
            }
            leftOut = linked.Where(c => !secrets.Contains((c.GroupId, c.ValueFingerprint)) && found.Contains(c.Id)).Select(c => new RemediationLeftOut(c.Id, $"#{c.Id} {c.DisplayName}", c.Hosts)).ToList();
        }
        var (plan, old) = Build(picked.GroupBy(c => c.GroupId is { } g ? $"g{g} {c.ValueFingerprint}" : "c" + c.Id).Select(g => g.OrderBy(c => c.Id).ToList()).OrderBy(g => g[0].Id).ToList());
        return (plan with { LeftOut = leftOut }, old);
    }

    private (RemediationPlan Plan, Dictionary<long, string?> Old) Build(List<List<CredentialRow>> items)
    {
        var picked = items.SelectMany(g => g).ToList();
        var itemOf = items.SelectMany(g => g.Select(c => (c.Id, Key: g[0].Id))).ToDictionary(x => x.Id, x => x.Key);

        // Only where the latest scan of a place still found the old value. One scan can find several in one place (a repeated element).
        var now = Timelines(s => itemOf.ContainsKey(s.CredentialId)).SelectMany(p => p.Where(s => s.BundleId == p[^1].BundleId))
            .Where(s => itemOf.ContainsKey(s.CredentialId)).Select(s => s.Id).ToHashSet();
        var hosts = ListHosts();
        List<RemediationEdit> edits = [];
        Dictionary<RemediationEdit, string> algorithms = [];
        List<RemediationManual> manual = [];
        foreach (var c in picked)
            foreach (var f in FindingsFor(c.Id).Where(f => now.Contains(f.Id)))
            {
                var meta = JsonSerializer.Deserialize<Dictionary<string, string>>(f.Metadata) ?? [];
                var component = meta.GetValueOrDefault(FindingKeys.Component);
                var location = component is not null && f.Location.EndsWith("#" + component, StringComparison.Ordinal) ? f.Location[..^(component.Length + 1)] : f.Location;
                var userSecrets = f.FilePath.StartsWith("dotnet user-secrets ", StringComparison.Ordinal) ? meta.GetValueOrDefault(FindingKeys.UserSecretsId) : null;
                var vault = KeyVaultCollector.IsVaultPath(f.FilePath);
                var line = int.TryParse(meta.GetValueOrDefault(FindingKeys.Line), out var n) ? n : 0;
                if (ByHand(c, f, userSecrets, meta.GetValueOrDefault(FindingKeys.Inside), line) is { } step)
                {
                    manual.Add(new(vault ? VaultHost : f.Host, c.Id, $"{f.FilePath}  {f.Location}", step, f.FilePath, line));
                    continue;
                }
                var windows = userSecrets is null && !vault ? WindowsPath().IsMatch(f.FilePath) : hosts.First(h => h.MachineName == f.Host).Os?.Contains("Windows", StringComparison.OrdinalIgnoreCase) == true;
                if (vault)
                {
                    edits.Add(new(VaultHost, windows, f.FilePath, VaultPlace(f.FilePath)!.Value.Secret, component, "text", null, c.Id, itemOf[c.Id], VaultPlace(f.FilePath)!.Value.Vault));
                    continue;
                }
                if (f.Analyzer is not ("web.config" or "appsettings.json"))
                    edits.Add(new(f.Host, windows, f.FilePath, f.Location, null, "line", null, c.Id, itemOf[c.Id]) { At = new(line, NameOnLine(f), LengthOf(c), SyntaxOf(f)) });
                else edits.Add(new(f.Host, windows, f.FilePath, location, component, f.Analyzer == "web.config" ? "xml" : "json", userSecrets, c.Id, itemOf[c.Id]));
                if (MachineKeyKinds.Contains(f.Kind)) algorithms[edits[^1]] = meta.GetValueOrDefault(f.Kind == MachineKeyKinds[0] ? "validation" : "decryption") ?? "";
            }
        // One script for all vaults, for the kind of computer that could read them.
        var vaultWindows = edits.Any(e => e.Vault is not null && e.Windows);
        edits = edits.Select(e => e.Vault is null ? e : e with { Windows = vaultWindows }).Distinct().OrderBy(e => e.Host, StringComparer.OrdinalIgnoreCase).ThenBy(e => e.File, StringComparer.OrdinalIgnoreCase).ThenBy(e => e.Location, StringComparer.Ordinal).ToList();
        string? Warning(List<CredentialRow> g) => g[0].GroupId is { } id && items.Any(o => o != g && o[0].GroupId == id)
            ? $"Linked with another one here, but its old secret is different. What you enter for it goes to: {string.Join(", ", edits.Where(e => e.Item == g[0].Id).Select(e => e.Host).Distinct())}." : null;
        return (new RemediationPlan(
            WithMachineKeys(items.Select(g => new RemediationItem(g[0].Id, g.Select(c => c.Id).ToList(), string.Join(", ", g.Select(c => $"#{c.Id} {c.DisplayName}")), edits.Count(e => e.Item == g[0].Id), edits.Any(e => e.Item == g[0].Id) ? Warning(g) : null)).ToList(), picked, edits, algorithms),
            edits, manual.Distinct().ToList(), []), picked.ToDictionary(c => c.Id, c => c.SecretHash));
    }

    /// <summary>What a person has to do at a place no script can change; null when one can.</summary>
    private static string? ByHand(CredentialRow c, FindingRow f, string? userSecrets, string? inside, int line)
    {
        if (f.Kind == nameof(CredentialKind.ProtectedConfigSection)) return "It is encrypted. Decrypt the section on the host (aspnet_regiis -pdf; appcmd or IIS Manager for IIS's own files), change the secret in it, and encrypt it again.";
        if (c.SecretHash is null) return "The old value couldn't be read, so a script couldn't tell whether the setting still holds it. Change it by hand.";
        if (KeyVaultCollector.IsVaultPath(f.FilePath))
            return c.Kind == nameof(CredentialKind.PrivateKey) ? "It belongs to a certificate. Renew the certificate in the vault; its secret changes with it."
                : VaultPlace(f.FilePath) is null ? "The vault or secret has a name that isn't valid in Azure. Change it by hand." : null;
        if (inside?.StartsWith("archive", StringComparison.Ordinal) == true) return "It is in an archive. Delete the archive if nobody needs it. Otherwise unpack it, change the secret, and pack it again. The new value alone doesn't help here: changing the login or key itself does.";
        var structured = f.Analyzer is "web.config" or "appsettings.json";
        if (inside is not null && (structured || inside != "base64")) return $"It is inside another text ({inside}) in this setting. Decode that, change the secret in it, and put it back.";
        if (f.Kind == nameof(CredentialKind.PrivateKey)) return SshKeys.StepFor(f.FilePath) ?? "It is a private key. Make a new pair, put the new public key where the old one is trusted, and then replace this file.";
        if (!structured && (line == 0 || LengthOf(c) == 0)) return "The scan didn't record where in the file it is. Change it by hand.";
        if (PrivateNetworkPath(f.FilePath)) return "It is on another computer's share. Change it there.";
        return null;
    }

    private static int LengthOf(CredentialRow c) => LengthInMask().Match(c.Masked) is { Success: true } m ? int.Parse(m.Groups[1].ValueSpan, System.Globalization.CultureInfo.InvariantCulture) : 0;

    [GeneratedRegex(@"\((\d{1,9}) chars\)$")]
    private static partial Regex LengthInMask();

    /// <summary>The word that finds the setting again when lines were added above it. Empty when the finding is named after something else, such as a command.</summary>
    private static string NameOnLine(FindingRow f) => f.Name.Contains(' ') ? "" : f.Name;

    /// <summary>How the file quotes a value. The scripts know what to do for each of these.</summary>
    internal static string SyntaxOf(FindingRow f)
    {
        var file = f.FilePath[(f.FilePath.LastIndexOfAny(['/', '\\']) + 1)..].ToLowerInvariant();
        return file.Contains(".env", StringComparison.Ordinal) ? "env" : Path.GetExtension(file) switch
        {
            ".yml" or ".yaml" => "yaml",
            ".json" or ".jsonc" or ".dockercfg" => "json",
            ".sh" or ".bash" or ".zsh" or ".ksh" or ".bashrc" or ".zshrc" or ".profile" or ".bash_profile" or ".bash_history" or ".zsh_history" => "shell",
            ".ps1" or ".psm1" or ".psd1" => "powershell",
            ".bat" or ".cmd" => "batch",
            ".sql" or ".tsql" or ".psql" or ".pgsql" or ".mysql" or ".ddl" or ".pks" or ".pkb" or ".plsql" => "sql",
            ".php" or ".phtml" => "php",
            ".netrc" or ".pgpass" or ".htpasswd" or ".git-credentials" => "words",
            _ when f.Analyzer is "xml" or "web.config" || Path.GetExtension(file) is ".xml" or ".config" => "xml",
            _ when f.Analyzer == "yaml" => "yaml",
            _ when f.Analyzer == "key-value" => "ini",
            _ when f.Analyzer == "login-file" => "words",
            _ when f.Analyzer is "script" or "web-code" => "code",
            ".txt" or ".md" or ".log" or "" => "text",
            _ => "code",
        };
    }

    /// <summary>Where vault secrets are grouped: they are on no host.</summary>
    public const string VaultHost = "Azure Key Vault";

    /// <summary>Vault and secret name from https://{vault}.vault.azure.net/secrets/{name}. Both go on a command line, so only valid names pass.</summary>
    private static (string Vault, string Secret)? VaultPlace(string url)
    {
        var parts = url.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 4 || KeyVaultCollector.SecretNameFor(parts[3]) is not { } secret) return null;
        var vault = parts[1].Split('.')[0];
        return KeyVaultCollector.IsVaultName(vault) ? (vault, secret) : null;
    }

    private static bool PrivateNetworkPath(string path) => path.StartsWith(@"\\", StringComparison.Ordinal) || path.StartsWith("//", StringComparison.Ordinal);

    /// <summary>Makes shell scripts for Windows paths too, so tests can run both kinds against the same files.</summary>
    internal bool? WindowsScriptForTest { get; set; }

    /// <summary>Throws, in words for the person entering it, when a new value can't be used.</summary>
    public void CheckRemediation(IReadOnlyList<RemediationEntry> entries) => Checked(entries);

    private (RemediationPlan Plan, Dictionary<long, string?> Old, Dictionary<long, string?> Values) Checked(IReadOnlyList<RemediationEntry> entries)
    {
        if (entries.Count == 0) throw new ArgumentException("Enter at least one new value.");
        var all = ListCredentials(new() { Replacements = true }).ToDictionary(c => c.Id);
        var rows = entries.Select(e => (Entry: e, Rows: e.CredentialIds.Where(all.ContainsKey).Order().Select(id => all[id]).ToList())).Where(x => x.Rows.Count > 0).OrderBy(x => x.Rows[0].Id).ToList();
        if (rows.FirstOrDefault(x => x.Rows.Select(c => c.ValueFingerprint).Distinct().Count() > 1) is { Entry: { } mixed })
            throw new ArgumentException($"{mixed.Label}: these don't hold the same old secret, so they can't share a new one. Enter a value for each.");
        var (plan, old) = Build(rows.Select(x => x.Rows).ToList());
        var values = rows.ToDictionary(x => x.Rows[0].Id, x => x.Entry.Value);
        if (plan.Edits.Count + plan.Manual.Count == 0) throw new InvalidOperationException("There is no place here that a script can change.");
        foreach (var e in entries) e.MachineKey?.Check();
        foreach (var i in plan.Items)
        {
            if (i.Places == 0 || values[i.Key] is not { } value) continue;
            var same = new Dictionary<string, bool>(); // linked ones share a hash, and each check is slow
            bool Same(string? hash) => hash is not null && (same.TryGetValue(hash, out var s) ? s : same[hash] = SecretHash.Matches(hash, value));
            if (value.Length == 0) throw new ArgumentException($"Enter a new value for {i.Label}.");
            if (value.Any(char.IsControl)) throw new ArgumentException($"The new value for {i.Label} has a line break or another control character in it.");
            if (value != value.Trim()) throw new ArgumentException($"The new value for {i.Label} starts or ends with a space. Many programs drop that, so it isn't accepted.");
            if (i.MachineKey is { } key) MachineKeyChoice.CheckKey(i.Label, key, value, entries.First(e => e.CredentialIds.Contains(i.Key)).MachineKey);
            if (i.Places > 0 && plan.Edits.Where(e => e.Item == i.Key).All(e => Same(old[e.CredentialId]))) throw new ArgumentException($"The new value for {i.Label} is the one it already has.");
        }
        CheckSets(plan.Items.Where(i => i.Places > 0).Select(i => (i, values[i.Key])));
        return (plan, old, values);
    }

    /// <summary>One script for each host, for all the given items.</summary>
    public IReadOnlyList<RemediationScript> MakeRemediation(IReadOnlyList<RemediationEntry> entries)
    {
        var (plan, old, values) = Checked(entries);
        var items = plan.Items.Where(i => i.Places > 0).ToList();

        // The scripts know the old secrets only by a slow, salted hash.
        var hashes = items.SelectMany(i => i.CredentialIds).ToDictionary(id => id, id => old[id] is { } o ? SecretHash.Parse(o) : default);
        var included = items.Select(i => i.Key).ToHashSet();
        var attributes = items.Where(i => i.MachineKey is not null).ToDictionary(i => i.Key, i => entries.First(e => e.CredentialIds.Contains(i.Key)).MachineKey?.Attributes(i.MachineKey!.Validation));
        var scripts = new List<RemediationScript>();
        // Also for hosts where all is by hand: their script lists it. There is none for a vault then, since it has no files to open.
        var groups = plan.Edits.Where(e => included.Contains(e.Item)).GroupBy(e => (e.Host, Windows: WindowsScriptForTest ?? e.Windows)).Select(g => (g.Key, Edits: g.ToList())).ToList();
        groups.AddRange(plan.Manual.Where(m => m.Host != VaultHost && groups.All(g => g.Key.Host != m.Host)).GroupBy(m => (m.Host, Windows: WindowsScriptForTest ?? WindowsPath().IsMatch(m.File))).Select(g => (g.Key, Edits: new List<RemediationEdit>())));
        foreach (var (hostKey, host) in groups)
        {
            var left = plan.Manual.Where(m => m.Host == hostKey.Host).ToList();
            // Only what this host needs: its script must not carry another host's secrets.
            var here = items.Where(i => host.Any(e => e.Item == i.Key)).ToList();
            var at = here.Select((i, n) => (i.Key, n)).ToDictionary(x => x.Key, x => x.n);
            var json = JsonSerializer.Serialize(new
            {
                host = hostKey.Host == VaultHost ? "" : hostKey.Host, machine = Remembered(hostKey.Host)?.Values.FirstOrDefault(v => v.StartsWith("os:", StringComparison.Ordinal))?[3..], items = here.Select(i => i.Label), manual = left.Where(_ => hostKey.Host != VaultHost).Select(m => new { file = m.File, line = m.Line, step = m.Step, how = SshKeys.Commands(m.Step, hostKey.Windows, SshKeyUseOf(m.CredentialId)) }),
                edits = host.Select(e => new { file = e.File, location = e.Location, label = e.Label, vault = e.Vault, component = e.Component, kind = e.Kind, line = e.At?.Number, name = e.At?.Name, length = e.At?.Length, syntax = e.At?.Syntax, set = attributes.GetValueOrDefault(e.Item) is { Count: > 0 } a && IsMachineKey(e.Location) ? a : null, userSecrets = e.UserSecretsId, item = at[e.Item], rounds = hashes[e.CredentialId].Rounds, salt = hashes[e.CredentialId].Salt, old = hashes[e.CredentialId].Hash }),
            });
            var name = FileName(hostKey.Host, here.Count > 0 ? here : plan.Items.Where(i => i.CredentialIds.Any(id => left.Any(m => m.CredentialId == id))).ToList(), hostKey.Windows);
            var secret = string.Join(',', here.Select(i => Convert.ToBase64String(Encoding.UTF8.GetBytes(values[i.Key] ?? ""))));
            var (holds, asks) = (here.Any(i => values[i.Key] is not null), here.Any(i => values[i.Key] is null));
            var summary = new List<string>
            {
                host.Count == 0 ? $"Says what to change by hand on {hostKey.Host}. Made by rekey on {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC."
                    : $"Changes secrets {(hostKey.Host == VaultHost ? "in Azure Key Vault. Run it on any computer with the Azure CLI (az)" : "in config files on " + hostKey.Host)}. Made by rekey on {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC.",
                (holds ? "IT HOLDS NEW SECRETS. Keep it private, and delete it after use." : "") + (holds && asks ? " " : "") + (asks ? "It asks for the new values it doesn't hold when it runs." : ""),
                hostKey.Host == VaultHost ? "" : "It runs only on the computer it was made for: the name must match, and the system's own id when the scan recorded one.",
                "It changes only where the secret is kept. Also change the secret where it is issued (the database login, mail account, key page...).", "",
            };
            summary.AddRange(here.Select(i => $"{i.Label}: {host.Count(e => e.Item == i.Key)} place(s)"));
            if (here.Any(i => i.MachineKey is not null)) summary.AddRange(["", MachineKeyChoice.Advice]);
            if (left.Count > 0) summary.Add("");
            summary.AddRange(left.Select(m => $"BY HAND: #{m.CredentialId} in {m.Place}: {m.Step}"));
            var text = Template(hostKey.Windows ? "remediate.ps1" : "remediate.sh").Replace("\r\n", "\n")
                .Replace("@@SUMMARY@@", string.Join('\n', summary.Select(Comment))).Replace("@@NAME@@", name)
                .Replace("@@PLAN@@", Convert.ToBase64String(Encoding.UTF8.GetBytes(json))).Replace("@@SECRET@@", secret);
            scripts.Add(new(hostKey.Host, name, hostKey.Windows ? text.Replace("\n", "\r\n") : text, host.Count));
        }
        return scripts;
    }

    // Names from scanned computers stay inside the comment: no line breaks, plain ASCII (Windows PowerShell reads other characters wrong).
    private static string Comment(string line) => ("# " + string.Concat(line.Select(c => c is >= ' ' and <= '~' ? c : '?')).Replace("@@", "@ @")).TrimEnd();

    private static string FileName(string host, List<RemediationItem> items, bool windows)
    {
        var safe = string.Concat(host.Take(80).Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '-')).Trim('-');
        var ids = items.Count <= 4 ? string.Join('-', items.Select(i => i.Key)) : $"{items[0].Key}-and-{items.Count - 1}-more";
        return $"remediate-{(safe.Length == 0 ? "host" : safe)}-{ids}.{(windows ? "ps1" : "sh")}";
    }

    private static string Template(string name)
    {
        using var r = new StreamReader(typeof(CredentialStore).Assembly.GetManifestResourceStream(name)!);
        return r.ReadToEnd();
    }

    [GeneratedRegex(@"^[A-Za-z]:[\\/]")]
    private static partial Regex WindowsPath();
}
