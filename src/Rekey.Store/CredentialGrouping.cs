namespace Rekey.Store;

/// <summary>What the viewers' credential list can be grouped by.</summary>
public enum CredentialGroupBy { None, Type, Host, Server, Status, MachineKey }

/// <summary>One heading in a grouped credential list. The label is unique within the list.</summary>
public sealed record CredentialGroup(string Label, IReadOnlyList<CredentialView> Credentials);

/// <summary>Groups the credential list the same way for the web and desktop viewers.</summary>
public static class CredentialGrouping
{
    public static IReadOnlyList<(CredentialGroupBy Value, string Label)> Options { get; } =
    [
        (CredentialGroupBy.None, "No grouping"),
        (CredentialGroupBy.Type, "Group by credential type"),
        (CredentialGroupBy.Host, "Group by host found on"),
        (CredentialGroupBy.Server, "Group by server it logs in to"),
        (CredentialGroupBy.Status, "Group by status"),
        (CredentialGroupBy.MachineKey, "Group by what a machine key is for"),
    ];

    /// <summary>
    /// Groups credentials, keeping their order inside each group. By host, a credential found on several hosts is listed under each of them
    /// (only under <paramref name="hostFilter"/> when the list is filtered to one host). Credentials without a value for the grouping come last.
    /// </summary>
    public static IReadOnlyList<CredentialGroup> Group(IReadOnlyList<CredentialView> credentials, CredentialGroupBy by, string? hostFilter = null) => by switch
    {
        CredentialGroupBy.None => credentials.Count == 0 ? [] : [new CredentialGroup("", credentials)],
        CredentialGroupBy.Type => ByText(credentials.Select(c => (c.Kind, c)), "(no type)"),
        CredentialGroupBy.Host => ByText(credentials.SelectMany(c => HostsOf(c, hostFilter).Select(h => (h, c))), "(no host)"),
        CredentialGroupBy.Server => ByText(credentials.Select(c => (c.EndpointHost ?? "", c)), "(no server)"),
        CredentialGroupBy.Status => credentials.GroupBy(c => c.Status).OrderBy(g => StatusOrder(g.Key)).Select(g => new CredentialGroup(g.Key, g.ToList())).ToList(),
        CredentialGroupBy.MachineKey => ByText(credentials.Select(c => (PlaceOf(c), c)), "(not a machine key)"),
        _ => throw new ArgumentOutOfRangeException(nameof(by)),
    };

    private static List<CredentialGroup> ByText(IEnumerable<(string Key, CredentialView Credential)> rows, string emptyLabel) =>
        rows.GroupBy(r => r.Key, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key.Length == 0).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => new CredentialGroup(g.Key.Length == 0 ? emptyLabel : g.Key, g.Select(r => r.Credential).ToList())).ToList();

    /// <summary>The store names a machine key after its site or computer: "validationKey, Shop on web farm shops".</summary>
    private static string PlaceOf(CredentialView c) =>
        c.Kind.StartsWith("MachineKey", StringComparison.Ordinal) && c.DisplayName.StartsWith(c.Name + ", ", StringComparison.Ordinal) ? c.DisplayName[(c.Name.Length + 2)..] : "";

    private static string[] HostsOf(CredentialView c, string? hostFilter)
    {
        var hosts = c.Hosts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (hostFilter is not null) hosts = hosts.Where(h => h.Equals(hostFilter, StringComparison.OrdinalIgnoreCase)).ToArray();
        return hosts.Length == 0 ? [""] : hosts;
    }

    private static int StatusOrder(string status) => Array.IndexOf(CredentialStatus.All, status) is var i and >= 0 ? i : int.MaxValue;
}
