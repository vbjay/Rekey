using System.Globalization;
using System.Text.Json.Serialization;

namespace Rekey.Store;

/// <summary>
/// Something a person should look at. To add a kind: derive from this, return it from <see cref="FindingsViewer.WarningsAsync"/>, and give it
/// a name for the API below and a card in both viewers (Components/Warnings and WarningCards.cs). A test fails for a kind without cards.
/// </summary>
/// <param name="Key">Stays the same between refreshes.</param>
[JsonDerivedType(typeof(HeldUploadWarning), "held"), JsonDerivedType(typeof(StillInUseWarning), "stillInUse"), JsonDerivedType(typeof(ScanErrorsWarning), "scanErrors"), JsonDerivedType(typeof(LimitedScanWarning), "limitedScan"), JsonDerivedType(typeof(AddressWarning), "address"), JsonDerivedType(typeof(CloudAccessWarning), "cloudAccess"), JsonDerivedType(typeof(WithinReachWarning), "withinReach"), JsonDerivedType(typeof(VaultWarning), "vault")]
public abstract record ViewerWarning(string Key, DateTime AtUtc)
{
    /// <summary>What to call one and several of them in the panel's heading.</summary>
    public abstract (string One, string Many) Label { get; }

    /// <summary>False when it can't be closed, only solved.</summary>
    public virtual bool CanClose => true;

    /// <summary>What closing it destroys, as a question to ask first; null when closing only hides it.</summary>
    public virtual string? AskBeforeClosing => null;

    /// <summary>True when it is about this host.</summary>
    public abstract bool IsAbout(string host);
    protected static bool Same(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>Urgent ones come first, whatever their age.</summary>
    public virtual bool Urgent => false;
}

/// <summary>A bundle arrived but was not loaded.</summary>
public sealed record HeldUploadWarning(HeldUpload Upload) : ViewerWarning("held:" + Upload.File, Upload.ArrivedUtc)
{
    public override (string, string) Label => ("upload not loaded", "uploads not loaded");
    public override bool IsAbout(string host) => Same(Upload.Host, host);
    public override bool CanClose => HeldUploads.IsBundle(Upload.File);
    public override string AskBeforeClosing => Upload.CheckIn ? "Turn this computer away? A rekey-scan that is still waiting there stops, and nothing is gathered."
        : "Delete this bundle? It can't be undone. To get its findings after all, gather again on that computer.";
}

/// <summary>A credential was marked rotated, but a later scan still found it. Gone once its status is changed.</summary>
public sealed record StillInUseWarning(long CredentialId, string Name, string Where, DateTime AtUtc) : ViewerWarning("still:" + CredentialId, AtUtc)
{
    public override bool Urgent => true;
    public override (string, string) Label => ("rotated secret still in use", "rotated secrets still in use");
    public override bool IsAbout(string host) => Where.StartsWith($"{CredentialStore.StillPresent}{host} in ", StringComparison.OrdinalIgnoreCase);
}

/// <summary>The latest scan of a host couldn't read everything. Gone after a scan without errors.</summary>
public sealed record ScanErrorsWarning(string Host, int Count, IReadOnlyList<string> First, DateTime AtUtc) : ViewerWarning("scan:" + Host, AtUtc)
{
    public override (string, string) Label => ("scan with errors", "scans with errors");
    public override bool IsAbout(string host) => Same(Host, host);

    // A list compares by reference, which would make every refresh look like a change.
    public bool Equals(ScanErrorsWarning? o) => o is not null && (Key, AtUtc, Count) == (o.Key, o.AtUtc, o.Count) && First.SequenceEqual(o.First);
    public override int GetHashCode() => HashCode.Combine(Key, AtUtc, Count);
}

/// <summary>The latest scan of a host ran without administrator or root rights. Gone after a scan with them.</summary>
public sealed record LimitedScanWarning(string Host, DateTime AtUtc) : ViewerWarning("rights:" + Host, AtUtc)
{
    public override (string, string) Label => ("scan without admin rights", "scans without admin rights");
    public override bool IsAbout(string host) => Same(Host, host);
    public string Text => "Its latest scan did not run as administrator or root, so secrets may be missing: files of other accounts and websites found by their port can be out of reach. Run the gatherer there again with those rights.";
}

/// <summary>The latest bundle of a host came from an address, or its name leads to one, that isn't the computer's own. Gone after a bundle where it fits.</summary>
public sealed record AddressWarning(string Host, string Problem, DateTime AtUtc) : ViewerWarning("address:" + Host, AtUtc)
{
    /// <summary>Where the intake notes it, under "arrival" in the bundle's metadata.</summary>
    public const string Section = "arrival", Field = "problem";
    public const string Advice = "The bundle was loaded. Address translation, a VPN or an old DNS entry can explain this. If none does, find out who sent it.";
    public override (string, string) Label => ("address that doesn't fit", "addresses that don't fit");
    public override bool IsAbout(string host) => Same(Host, host);
}

/// <summary>A host that isn't marked as compromised lets in an SSH key that was on one that is. Gone once the key no longer gets in, or this host is marked as compromised too.</summary>
/// <param name="Ways">The accounts, keys and compromised hosts.</param>
public sealed record WithinReachWarning(string Host, IReadOnlyList<string> Ways, DateTime AtUtc) : ViewerWarning("reach:" + Host, AtUtc)
{
    public const string Text = "SSH keys that were on a compromised host get in here, so whoever has them can have been here too. Look at the logins there. If it was entered, mark it as compromised. Take these keys out of its authorized_keys files:";
    public override (string, string) Label => ("host within reach of a compromised one", "hosts within reach of a compromised one");
    public override bool IsAbout(string host) => Same(Host, host);
    public override bool Urgent => true;

    public bool Equals(WithinReachWarning? o) => o is not null && (Key, AtUtc) == (o.Key, o.AtUtc) && Ways.SequenceEqual(o.Ways);
    public override int GetHashCode() => HashCode.Combine(Key, AtUtc);
}

/// <param name="Newest">Urgent ones first, then newest first, at most <see cref="Most"/>.</param>
public sealed record WarningList(int Total, string Heading, IReadOnlyList<ViewerWarning> Newest)
{
    public const int Most = 50;
    public static readonly WarningList None = new(0, "", []);

    /// <param name="notListed">Held uploads beyond the ones in <paramref name="all"/>.</param>
    internal static WarningList From(IReadOnlyCollection<ViewerWarning> all, int notListed = 0)
    {
        var total = all.Count + notListed;
        if (total == 0) return None;
        var parts = all.OrderByDescending(w => w.Urgent).GroupBy(w => w.Label).Select(g => (g.Key, Count: g.Count() + (g.First() is HeldUploadWarning ? notListed : 0)))
            .Select(x => $"{x.Count} {(x.Count == 1 ? x.Key.One : x.Key.Many)}").ToList();
        return new(total, string.Join(" · ", parts), all.OrderByDescending(w => w.Urgent).ThenByDescending(w => w.AtUtc).Take(Most).ToList());
    }

    public bool Same(WarningList o) => Total == o.Total && Newest.SequenceEqual(o.Newest);
}

public sealed partial class CredentialStore
{
    internal const string StillPresent = "Still present on ";

    private const string ClosedWarnings = "closed_warnings";

    // Key and time of each closed warning. The same kind of trouble at a later time is a new warning.
    private Dictionary<string, DateTime> Closed() => Meta(ClosedWarnings) is { } json ? System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, DateTime>>(json) ?? [] : [];

    /// <summary>Hides a warning until it happens again. What it is about doesn't change.</summary>
    internal void CloseWarning(ViewerWarning w)
    {
        using var scope = Begin();
        var closed = Closed();
        // Forgets the ones that are gone by themselves.
        var keep = AllWarnings().Where(x => closed.TryGetValue(x.Key, out var at) && at == x.AtUtc).ToDictionary(x => x.Key, x => x.AtUtc);
        keep[w.Key] = w.AtUtc;
        SetMeta(ClosedWarnings, System.Text.Json.JsonSerializer.Serialize(keep));
        scope.Commit();
    }

    /// <param name="mostErrors">How many errors of a scan to list.</param>
    internal IReadOnlyList<ViewerWarning> Warnings(int mostErrors = 5)
    {
        var closed = Closed();
        return AllWarnings(mostErrors).Where(w => !closed.TryGetValue(w.Key, out var at) || at != w.AtUtc).ToList();
    }

    private List<ViewerWarning> AllWarnings(int mostErrors = 5)
    {
        static DateTime Time(string iso) => DateTime.Parse(iso, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
        var found = new List<ViewerWarning>();
        // Only while that is the last thing that happened to its status.
        found.AddRange(Query<(long Id, string Name, string Note, string ChangedAt)>($"""
            SELECT c.id, c.display_name, s.note, s.changed_at FROM credentials c JOIN status_history s ON s.credential_id = c.id
            WHERE c.status = '{CredentialStatus.NeedsRotation}' AND s.old_status = '{CredentialStatus.Rotated}' AND s.note LIKE '{StillPresent}%'
              AND s.id = (SELECT max(x.id) FROM status_history x WHERE x.credential_id = c.id)
            """).Select(x => new StillInUseWarning(x.Id, x.Name, x.Note, Time(x.ChangedAt))));
        foreach (var b in Query<(string Id, string Host, string GatheredAt, long Errors)>("""
            SELECT b.id, h.machine_name, b.gathered_at, b.error_count FROM bundles b JOIN hosts h ON h.id = b.host_id
            WHERE b.error_count > 0 AND NOT EXISTS (SELECT 1 FROM bundles n WHERE n.host_id = b.host_id AND n.gathered_at > b.gathered_at)
            """).ToList())
            found.Add(new ScanErrorsWarning(b.Host, (int)b.Errors, Query<(string? Path, string? Message)>("SELECT path, message FROM gather_errors WHERE bundle_id = @id ORDER BY id", new { id = b.Id })
                .Take(mostErrors).Select(e => $"{e.Path}: {e.Message}").ToList(), Time(b.GatheredAt)));
        // Only a bundle that says so: older gatherers don't need these rights or don't tell.
        foreach (var b in Query<(string Host, string GatheredAt, string? Roots, string? Metadata)>("""
            SELECT h.machine_name, b.gathered_at, b.roots, b.metadata FROM bundles b JOIN hosts h ON h.id = b.host_id
            WHERE NOT EXISTS (SELECT 1 FROM bundles n WHERE n.host_id = b.host_id AND n.gathered_at > b.gathered_at)
            """).ToList())
        {
            if (b.Roots is not (null or "" or "[]") && Said(b.Metadata, "system", "elevated")?.GetValueKind() == System.Text.Json.JsonValueKind.False) found.Add(new LimitedScanWarning(b.Host, Time(b.GatheredAt)));
            if (Said(b.Metadata, AddressWarning.Section, AddressWarning.Field) is { } p && p.GetValueKind() == System.Text.Json.JsonValueKind.String)
                found.Add(new AddressWarning(b.Host, Core.PlainText.OneLine(p.GetValue<string>()), Time(b.GatheredAt)));
        }
        found.AddRange(WithinReach());
        found.AddRange(CloudAccessWarnings());
        found.AddRange(VaultWarnings());
        return found;
    }

    /// <summary>One value from a section of the bundle's metadata; null when it isn't there. The text comes from another computer.</summary>
    private static System.Text.Json.Nodes.JsonNode? Said(string? metadata, string section, string field)
    {
        if (string.IsNullOrEmpty(metadata)) return null;
        try { return (System.Text.Json.Nodes.JsonNode.Parse(metadata) as System.Text.Json.Nodes.JsonObject)?[section] is System.Text.Json.Nodes.JsonObject o ? o[field] : null; }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or ArgumentException) { return null; } // the latter: a name twice
    }
}
