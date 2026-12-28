using System.Text.Json;

namespace CredRemediation.Store;

/// <param name="Machine">The computer that reported under it, or null while it is waited for.</param>
public sealed record AllowedHost(string Name, string? Machine, string? LastSeen);

/// <summary>The computers bundles may come from. A bundle from another one is held, so with an empty list every bundle is.</summary>
/// <param name="NotListed">Computers that have reported but aren't on the list.</param>
public sealed record AllowedHosts(IReadOnlyList<AllowedHost> Hosts, IReadOnlyList<string> NotListed)
{
    public static readonly AllowedHosts None = new([], []);
    private const int MostNamed = 20;

    public IReadOnlyList<string> Waiting => Hosts.Where(h => h.Machine is null).Select(h => h.Name).ToList();

    public string Text => (Hosts.Count == 0 ? "No hosts are allowed yet, so every bundle is held. Add the computers you expect results from."
        : $"{Hosts.Count - Waiting.Count} of {Hosts.Count} allowed {(Hosts.Count == 1 ? "host has" : "hosts have")} reported.")
          + (Waiting.Count > 0 ? $" Waiting for {Named(Waiting)}." : "") + (NotListed.Count > 0 ? $" Not on the list, so held next time: {Named(NotListed)}." : "");

    private static string Named(IReadOnlyList<string> names) => string.Join(", ", names.Take(MostNamed)) + (names.Count > MostNamed ? $" and {names.Count - MostNamed} more" : "");

    /// <summary>Names from what was typed, pasted or in a file: separated by lines, spaces, commas or semicolons. The rest of a line after # is a comment.</summary>
    public static IReadOnlyList<string> Parse(string text)
    {
        var names = text.TrimStart('\uFEFF').Split('\n').SelectMany(line => line.Split('#')[0].Split([' ', '\t', '\r', ',', ';'], StringSplitOptions.RemoveEmptyEntries))
            .Select(n => n.TrimEnd('.')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var wrong = names.Where(n => n.Length is 0 or > 253 || !n.All(c => char.IsLetterOrDigit(c) || c is '-' or '_' or '.') || n.StartsWith('.') || n.Contains("..")).ToList();
        if (wrong.Count > 0) throw new ArgumentException($"Not a host name: {string.Join(", ", wrong.Take(5).Select(w => $"'{Core.PlainText.OneLine(w.Length > 60 ? w[..60] : w)}'"))}{(wrong.Count > 5 ? $" and {wrong.Count - 5} more" : "")}. Nothing was changed.");
        return names;
    }

    /// <summary>What a viewer adds after changing the list.</summary>
    public static string Retried(int bundles) => bundles == 0 ? "" : $" {bundles} held bundle{(bundles == 1 ? " is" : "s are")} being checked again.";

    private static string Label(string name) => name.Split('.')[0];
    private static bool Eq(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>Windows cuts a computer's name off after 15 characters.</summary>
    private static bool SameLabel(string machine, string label) => Eq(machine, label) || machine.Length == 15 && label.StartsWith(machine, StringComparison.OrdinalIgnoreCase);

    /// <summary>A short name fits that computer in any domain; a full one only that full name.</summary>
    public static bool Fits(string allowed, string machine, string? fqdn)
    {
        // The full name only counts when it is about the same computer: the findings are kept under the machine name.
        var full = string.IsNullOrWhiteSpace(fqdn) || !SameLabel(Label(machine), Label(fqdn)) ? null : fqdn.TrimEnd('.');
        if (allowed.Contains('.')) return Eq(allowed, machine) || Eq(allowed, full);
        return Eq(allowed, Label(machine)) || (full is not null ? Eq(allowed, Label(full)) : SameLabel(Label(machine), allowed));
    }

    /// <summary>Whether a bundle whose header names <paramref name="machine"/> can be this one. The intake decides when it has read the bundle.</summary>
    internal static bool CanBe(string allowed, string machine) => SameLabel(Label(machine), Label(allowed));
}

/// <summary>Kept with the database rather than the project, like the computers behind the names, so a new project keeps the list.</summary>
public sealed partial class CredentialStore
{
    private const string AllowedKey = "allowed_hosts";

    public IReadOnlyList<string> AllowedNames() => Meta(AllowedKey) is { } json ? JsonSerializer.Deserialize<List<string>>(json) ?? [] : [];

    public bool IsAllowed(string machine, string? fqdn) => AllowedNames().Any(n => AllowedHosts.Fits(n, machine, fqdn));

    public AllowedHosts HostsAllowed()
    {
        var names = AllowedNames();
        var reported = Reported();
        return new(names.Select(n => reported.Where(h => AllowedHosts.Fits(n, h.MachineName, h.Fqdn)).OrderByDescending(h => h.LastSeen, StringComparer.Ordinal)
                .Select(h => new AllowedHost(n, h.MachineName, h.LastSeen)).FirstOrDefault() ?? new AllowedHost(n, null, null)).ToList(),
            reported.Where(h => !names.Any(n => AllowedHosts.Fits(n, h.MachineName, h.Fqdn))).Select(h => h.MachineName).ToList());

        List<(string MachineName, string? Fqdn, string LastSeen)> Reported() => Query<(string MachineName, string? Fqdn, string LastSeen)>("SELECT machine_name, fqdn, last_seen FROM hosts ORDER BY machine_key").ToList();
    }

    /// <summary>Returns how many are new.</summary>
    public int AddAllowedHosts(IEnumerable<string> names)
    {
        var add = AllowedHosts.Parse(string.Join('\n', names));
        if (add.Count == 0) throw new ArgumentException("Enter at least one host name.");
        using var scope = Begin();
        var before = AllowedNames();
        var after = before.Concat(add).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        SetMeta(AllowedKey, JsonSerializer.Serialize(after));
        scope.Commit();
        return after.Count - before.Count;
    }

    public bool RemoveAllowedHost(string name)
    {
        using var scope = Begin();
        var before = AllowedNames();
        var after = before.Where(n => !n.Equals(name.Trim().TrimEnd('.'), StringComparison.OrdinalIgnoreCase)).ToList();
        SetMeta(AllowedKey, JsonSerializer.Serialize(after));
        scope.Commit();
        return after.Count < before.Count;
    }
}
