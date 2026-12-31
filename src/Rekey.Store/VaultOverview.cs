using System.Globalization;
using Rekey.Core.Models;
using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>A credential that is kept in a vault: a config file names the place there, or a person said so.</summary>
/// <param name="Hosts">Where the name, or the secret, was found.</param>
/// <param name="ToRotate">It still needs another value.</param>
public sealed record VaultRow(long Id, string Name, bool Reference, string Status, bool ToRotate, IReadOnlyList<string> Hosts, VaultView Vault)
{
    /// <summary>The file says enough to look it up.</summary>
    public bool CanCheck => Vault is { Item: not null, Where.Length: > 0 };

    /// <summary>Nobody has looked yet when it was changed.</summary>
    public bool Unknown => Vault.CheckedAt is null;

    /// <summary>Where it is kept, and where that was found.</summary>
    public string Subtitle => $"{VaultServices.Text(Vault.Service)}{(Vault.Item is null ? "" : Vault.Where.Length == 0 ? ", region not known" : " " + Vault.Where)} · {(Reference ? "named on" : "secret found on")} {string.Join(", ", Hosts)}{(Reference ? "" : $" as {Name}")}";

    /// <summary>What to do next, for a short line in a list.</summary>
    public string Next =>
        Vault.Item is null ? "The file names the whole vault. Get its list below, and link the secret that is meant."
        : Vault.Where.Length == 0 ? "The file doesn't say in which region. Enter that below, and look it up there."
        : Unknown ? "Not looked up yet."
        : Vault.Changed is null ? "The vault doesn't have it, or your sign-in may not see it."
        : Status == CredentialStatus.Rotated ? "Rotated."
        : Vault.Newer ? "Changed since it was found. The file may still have the old secret, so you set the status."
        : ToRotate ? "Not changed since it was found. Change it in the vault, then check again."
        : "Doesn't need another value.";

    // A list compares by reference.
    public bool Equals(VaultRow? o) => o is not null && (Id, Name, Reference, Status, ToRotate, Vault) == (o.Id, o.Name, o.Reference, o.Status, o.ToRotate, o.Vault) && Hosts.SequenceEqual(o.Hosts);
    public override int GetHashCode() => HashCode.Combine(Id, Status, Vault);
}

/// <summary>A credential that goes with a secret in a vault.</summary>
public sealed record VaultMatch(long Id, string Name);

/// <summary>A secret in the list of a vault. Never its value.</summary>
/// <param name="Known">The credentials that are kept there.</param>
/// <param name="Maybe">Credentials with the same name, which may well be this secret. Only a person can tell.</param>
public sealed record VaultSecret(string Name, string? Changed, IReadOnlyList<VaultMatch> Known, IReadOnlyList<VaultMatch> Maybe);

/// <summary>Config files name secrets in a cloud's vaults that have to be changed there. Gone when all of them were, by what the vault says.</summary>
/// <param name="Cloud">One of <see cref="VaultServices.Clouds"/>: also which panel shows them.</param>
/// <param name="Services">How many there are in each kind of vault.</param>
/// <param name="Unknown">How many of <paramref name="Total"/> nobody has looked up yet.</param>
public sealed record VaultWarning(string Cloud, IReadOnlyList<string> Services, int Total, int Unknown, IReadOnlyList<string> Hosts, DateTime AtUtc) : ViewerWarning("vault:" + Cloud, AtUtc)
{
    public override (string, string) Label => ("cloud with secrets to change", "clouds with secrets to change");
    public override bool Urgent => true; // between the notes about scans nobody would see it
    public override bool IsAbout(string host) => Hosts.Any(h => Same(h, host));
    public string Title => VaultServices.CloudText(Cloud);
    public string Text => $"Secrets to change that are kept in {string.Join(" and ", Services)}. Found on {string.Join(", ", Hosts.Take(5))}{(Hosts.Count > 5 ? $" and {Hosts.Count - 5} more" : "")}.";
    public string Next =>
        (Unknown > 0 ? $"{(Unknown == Total ? "Nobody has" : $"For {Unknown} of them nobody has")} looked yet when they were last changed. Look that up first. Then change them" : "None has a newer version yet. Change them")
        + " in the vault, and check again: Rekey then sees whether each one was changed.";

    public bool Equals(VaultWarning? o) => o is not null && (Key, AtUtc, Total, Unknown) == (o.Key, o.AtUtc, o.Total, o.Unknown) && Services.SequenceEqual(o.Services) && Hosts.SequenceEqual(o.Hosts);
    public override int GetHashCode() => HashCode.Combine(Key, AtUtc, Total, Unknown);
}

public sealed partial class CredentialStore
{
    /// <summary>All credentials that are kept in a vault, those that need something first.</summary>
    public IReadOnlyList<VaultRow> VaultRows()
    {
        var found = Query<(long Id, string Kind, string Name, string Status)>(
            "SELECT id, kind, display_name, status FROM credentials WHERE kind = @kind OR id IN (SELECT credential_id FROM vault_links) ORDER BY id", new { kind = nameof(CredentialKind.VaultReference) }).ToList();
        var rows = new List<VaultRow>();
        foreach (var c in found)
        {
            if (VaultOf(c.Id) is not { IsAccess: false } vault) continue; // those are in VaultAccess
            var hosts = FindingsFor(c.Id).Select(f => f.Host).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
            rows.Add(new(c.Id, c.Name, c.Kind == nameof(CredentialKind.VaultReference), c.Status, c.Status is CredentialStatus.NeedsRotation or CredentialStatus.InProgress, hosts, vault));
        }
        return [.. rows.OrderByDescending(r => r.ToRotate).ThenByDescending(r => r.Unknown).ThenBy(r => r.Vault.Place, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>What a list from a vault has to do with the findings.</summary>
    public IReadOnlyList<VaultSecret> VaultSecrets(string service, string where, IReadOnlyList<VaultItem> items)
    {
        var rows = VaultRows();
        var known = rows.Where(r => r.Vault.Item is not null && r.Vault.Service == service && r.Vault.Where.Equals(where, StringComparison.OrdinalIgnoreCase)).ToLookup(r => r.Vault.Item!, StringComparer.OrdinalIgnoreCase);
        // Those that somebody linked are settled, and so are names in another vault.
        var settled = rows.Where(r => r.Vault.Linked || r.Vault.Item is null || r.Vault.Service != service || r.Vault.Where.Length > 0).Select(r => r.Id).ToHashSet();
        var open = Query<(long Id, string Shown, string Name, string? Found)>("""
            SELECT DISTINCT c.id, c.display_name, c.name, f.name FROM credentials c LEFT JOIN findings f ON f.credential_id = c.id WHERE c.status IN (@a, @b)
            """, new { a = CredentialStatus.NeedsRotation, b = CredentialStatus.InProgress }).Where(x => !settled.Contains(x.Id))
            .SelectMany(x => new[] { x.Name, x.Found ?? x.Name }.Distinct().Select(n => (x.Id, x.Shown, Name: n))).ToList();
        // Same names end the same, so only those are compared.
        var byEnd = open.ToLookup(x => VaultPlace.LastPart(x.Name), StringComparer.OrdinalIgnoreCase);
        var byName = open.ToLookup(x => x.Name, StringComparer.OrdinalIgnoreCase);
        // Secrets Manager ends an ARN with '-' and six characters of its own; a list has the name without them.
        var byArn = open.Where(x => x.Name.Length > 7 && x.Name[^7] == '-').ToLookup(x => x.Name[..^7], StringComparer.OrdinalIgnoreCase);
        var arns = known.Where(g => service == VaultServices.SecretsManager && g.Key.Length > 7 && g.Key[^7] == '-').SelectMany(g => g).ToLookup(r => r.Vault.Item![..^7], StringComparer.OrdinalIgnoreCase);
        return [.. items.Select(i =>
        {
            var its = known[i.Name].Concat(arns[i.Name]).Select(r => new VaultMatch(r.Id, r.Name)).Distinct().ToList();
            var maybe = byEnd[VaultPlace.LastPart(i.Name)].Where(x => VaultPlace.SameName(service, i.Name, x.Name)).Concat(byName[i.Name]);
            if (service == VaultServices.SecretsManager) maybe = maybe.Concat(byArn[i.Name]);
            return new VaultSecret(i.Name, i.Changed is { } c ? Iso(c) : null, its, [.. maybe.Select(x => new VaultMatch(x.Id, x.Shown)).Distinct().Where(m => its.All(k => k.Id != m.Id)).OrderBy(m => m.Id)]);
        }).OrderByDescending(s => s.Known.Count > 0).ThenByDescending(s => s.Maybe.Count > 0).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase)];
    }

    private IEnumerable<VaultWarning> VaultWarnings()
    {
        var todo = VaultRows().Where(r => r.ToRotate && !r.Vault.Newer).ToList();
        foreach (var cloud in VaultServices.Clouds)
        {
            var its = todo.Where(r => VaultServices.CloudOf(r.Vault.Service) == cloud).ToList();
            if (its.Count == 0) continue;
            // Closed, it comes back when another one is found.
            var latest = its.Max(r => DateTimeOffset.Parse(Scalar<string>("SELECT first_seen FROM credentials WHERE id = @id", new { id = r.Id })!, CultureInfo.InvariantCulture).UtcDateTime);
            yield return new(cloud, [.. its.GroupBy(r => r.Vault.Service).OrderBy(g => g.Key, StringComparer.Ordinal).Select(g => $"{VaultServices.Text(g.Key)} ({g.Count()})")], its.Count, its.Count(r => r.Unknown),
                [.. its.SelectMany(r => r.Hosts).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)], latest);
        }
    }
}

/// <summary>Looks several credentials up, one after the other, for both viewers.</summary>
public static class VaultChecks
{
    public const string FollowedTitle = "Secrets to follow";
    public static string ListTitle(string cloud) => cloud == VaultServices.Azure ? "List of a Key Vault" : "List of a region";
    public static string WhereLabel(string cloud) => cloud == VaultServices.Azure ? "Vault name" : "AWS region, such as eu-west-1";

    /// <summary>What can be filled in for the vault or region: what the settings name, and what the findings do.</summary>
    public static IReadOnlyList<string> Places(IReadOnlyCollection<VaultRow> rows, VaultSignIn? s) =>
        [.. (s?.Places ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Concat(rows.Select(r => r.Vault.Where).Where(w => w.Length > 0)).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>Those that "all" is about: what still needs another value and can be looked up.</summary>
    public static List<VaultRow> Open(IReadOnlyList<VaultRow> rows) => [.. rows.Where(r => r is { ToRotate: true, CanCheck: true })];
    public static string AllLabel(IReadOnlyCollection<VaultRow> open) => open.All(r => r.Unknown) ? $"Look up all {open.Count}" : $"Check all {open.Count} again";

    public static string Summary(IReadOnlyCollection<VaultRow> rows, string cloud)
    {
        if (rows.Count == 0)
            return $"No finding is known to be kept in {VaultServices.CloudText(cloud)}. A gatherer with the analyzer {(cloud == VaultServices.Azure ? "AzureVaults" : "AwsVaults")} finds the names in config files (Get gatherer > Extra analyzers). For a secret that was found in a file: get the list below, and link it.";
        var (todo, unknown) = (rows.Count(r => r.ToRotate && !r.Vault.Newer), rows.Count(r => r.ToRotate && r.Unknown));
        return todo == 0 ? "All of these were changed, or don't have to be."
            : $"{todo} of {rows.Count} still to change in the vault. {(unknown > 0 ? "Look up first when they were last changed. After" : "After")} you change them, check again: a newer version means it was changed.";
    }

    public const string SignInTitle = "Sign-in", CheckSignIn = "Check the sign-in now";

    /// <summary>The sign-in in one line. Null: not asked yet.</summary>
    public static string SignInText(string cloud, VaultSignIn? s)
    {
        var name = VaultServices.CloudText(cloud);
        return s?.State switch
        {
            null => $"Checking whether you are signed in to {name}...",
            VaultSignIn.SignedIn => $"Signed in to {name} as {s.Who}.",
            VaultSignIn.SignedOut => $"Not signed in to {name}. Nothing can be looked up until you are.",
            VaultSignIn.NotRunning => $"The container that looks into {name} isn't running. It needs Rekey in Docker.",
            _ => $"Can't tell whether you are signed in to {name}. {s.Problem}",
        };
    }

    /// <summary>What to do, in order, until something can be looked up. The commands are for a terminal in Rekey's source folder, on the computer with Docker.</summary>
    public static IReadOnlyList<(string Text, string? Command)> SignInSteps(string cloud, bool demo, VaultSignIn? s)
    {
        var compose = $"docker compose{(demo ? " --env-file .env.demo" : "")} exec {cloud}";
        if (s is null) return [];
        if (s.State == VaultSignIn.SignedIn) return [("To end it, or to use another account:", $"{compose} sign-out")];
        List<(string, string?)> steps = [];
        if (s.State == VaultSignIn.NotRunning) steps.Add(("Start the container. In a terminal in Rekey's source folder:", $"scripts/docker-up.sh{(demo ? " --demo" : "")} --{cloud}"));
        steps.Add((steps.Count == 0 ? "In a terminal in Rekey's source folder, run:" : "Then sign in:", $"{compose} sign-in"));
        if (cloud == VaultServices.Aws) steps.Add(("It uses REKEY_AWS_START_URL and REKEY_AWS_SSO_REGION from .env, or asks the first time: the start URL of your organization's AWS access portal, and its region. Whoever manages your AWS accounts knows them. Take the defaults for the rest.", null));
        steps.Add(("It shows an address and a code. Open the address in your own browser, enter the code, and approve. Rekey never sees your password.", null));
        steps.Add((cloud == VaultServices.Azure ? "Use an account that may only list: the role 'Key Vault Reader'." : "Use an account that may only list: ListSecrets, ListSecretVersionIds and DescribeParameters.", null));
        steps.Add(("This panel notices it by itself within half a minute.", null));
        return steps;
    }

    /// <param name="progress">Told before each one.</param>
    /// <returns>What came out, and whether a vault couldn't be asked.</returns>
    public static async Task<(string Text, bool Failed)> RunAsync(IFindings viewer, IReadOnlyList<VaultRow> rows, Action<string> progress)
    {
        var problems = new List<string>();
        var done = new List<long>();
        foreach (var r in rows)
        {
            progress($"Looking up {done.Count + problems.Count + 1} of {rows.Count}...");
            try { await viewer.CheckVaultAsync(r.Id); done.Add(r.Id); }
            catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException)
            {
                problems.Add(ex.Message);
                // Nobody signed in, or no container: the others would say the same.
                if (problems.Count(p => p == ex.Message) == 2 || rows.Count == 1) break;
            }
        }
        var now = (await viewer.VaultsAsync()).Where(r => done.Contains(r.Id)).ToList();
        var parts = new List<string>();
        void Count(int n, string text) { if (n > 0) parts.Add($"{n} {text}"); }
        Count(now.Count(r => r.Vault.Newer), "changed since found");
        Count(now.Count(r => r.Vault is { Newer: false, Changed: not null }), "not changed since found");
        Count(now.Count(r => r.Vault.Changed is null), "not in the vault");
        var text = done.Count == 0 ? "" : $"Looked up {done.Count}: {string.Join(", ", parts)}.";
        return (string.Join(" ", problems.Distinct().Prepend(text).Where(t => t.Length > 0)), problems.Count > 0);
    }
}
