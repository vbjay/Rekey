using System.Globalization;
using System.Text.Json.Serialization;

namespace CredRemediation.Store;

/// <summary>
/// Something a person should look at. To add a kind: derive from this, return it from <see cref="FindingsViewer.WarningsAsync"/>, and give it
/// a name for the API below and a card in both viewers (Components/Warnings and WarningCards.cs). A test fails for a kind without cards.
/// </summary>
/// <param name="Key">Stays the same between refreshes.</param>
[JsonDerivedType(typeof(HeldUploadWarning), "held"), JsonDerivedType(typeof(StillInUseWarning), "stillInUse"), JsonDerivedType(typeof(ScanErrorsWarning), "scanErrors"), JsonDerivedType(typeof(LimitedScanWarning), "limitedScan")]
public abstract record ViewerWarning(string Key, DateTime AtUtc)
{
    /// <summary>What to call one and several of them in the panel's heading.</summary>
    public abstract (string One, string Many) Label { get; }

    /// <summary>False when it can't be closed, only solved.</summary>
    public virtual bool CanClose => true;

    /// <summary>What closing it destroys, as a question to ask first; null when closing only hides it.</summary>
    public virtual string? AskBeforeClosing => null;

    /// <summary>Urgent ones come first, whatever their age.</summary>
    public virtual bool Urgent => false;
}

/// <summary>A bundle arrived but was not loaded.</summary>
public sealed record HeldUploadWarning(HeldUpload Upload) : ViewerWarning("held:" + Upload.File, Upload.ArrivedUtc)
{
    public override (string, string) Label => ("upload not loaded", "uploads not loaded");
    public override bool CanClose => HeldUploads.IsBundle(Upload.File);
    public override string AskBeforeClosing => "Delete this bundle? It can't be undone. To get its findings after all, gather again on that computer.";
}

/// <summary>A credential was marked rotated, but a later scan still found it. Gone once its status is changed.</summary>
public sealed record StillInUseWarning(long CredentialId, string Name, string Where, DateTime AtUtc) : ViewerWarning("still:" + CredentialId, AtUtc)
{
    public override bool Urgent => true;
    public override (string, string) Label => ("rotated secret still in use", "rotated secrets still in use");
}

/// <summary>The latest scan of a host couldn't read everything. Gone after a scan without errors.</summary>
public sealed record ScanErrorsWarning(string Host, int Count, IReadOnlyList<string> First, DateTime AtUtc) : ViewerWarning("scan:" + Host, AtUtc)
{
    public override (string, string) Label => ("scan with errors", "scans with errors");

    // A list compares by reference, which would make every refresh look like a change.
    public bool Equals(ScanErrorsWarning? o) => o is not null && (Key, AtUtc, Count) == (o.Key, o.AtUtc, o.Count) && First.SequenceEqual(o.First);
    public override int GetHashCode() => HashCode.Combine(Key, AtUtc, Count);
}

/// <summary>The latest scan of a host ran without administrator or root rights. Gone after a scan with them.</summary>
public sealed record LimitedScanWarning(string Host, DateTime AtUtc) : ViewerWarning("rights:" + Host, AtUtc)
{
    public override (string, string) Label => ("scan without admin rights", "scans without admin rights");
    public string Text => "Its latest scan did not run as administrator or root, so secrets may be missing: files of other accounts and websites found by their port can be out of reach. Run the gatherer there again with those rights.";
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
    private const string StillPresent = "Still present on ";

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

    internal IReadOnlyList<ViewerWarning> Warnings()
    {
        var closed = Closed();
        return AllWarnings().Where(w => !closed.TryGetValue(w.Key, out var at) || at != w.AtUtc).ToList();
    }

    private List<ViewerWarning> AllWarnings()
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
                .Take(5).Select(e => $"{e.Path}: {e.Message}").ToList(), Time(b.GatheredAt)));
        // Only a bundle that says so: older gatherers and Key Vault runs don't need these rights or don't tell.
        foreach (var b in Query<(string Host, string GatheredAt, string? Roots, string? Metadata)>("""
            SELECT h.machine_name, b.gathered_at, b.roots, b.metadata FROM bundles b JOIN hosts h ON h.id = b.host_id
            WHERE NOT EXISTS (SELECT 1 FROM bundles n WHERE n.host_id = b.host_id AND n.gathered_at > b.gathered_at)
            """).ToList())
            if (b.Roots is not (null or "" or "[]") && RanElevated(b.Metadata) == false) found.Add(new LimitedScanWarning(b.Host, Time(b.GatheredAt)));
        return found;
    }

    /// <summary>What the bundle says about its rights; null when it says nothing usable. The text comes from another computer.</summary>
    private static bool? RanElevated(string? metadata)
    {
        if (string.IsNullOrEmpty(metadata)) return null;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(metadata);
            return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object && doc.RootElement.TryGetProperty("system", out var system)
                && system.ValueKind == System.Text.Json.JsonValueKind.Object && system.TryGetProperty("elevated", out var e)
                ? e.ValueKind switch { System.Text.Json.JsonValueKind.True => true, System.Text.Json.JsonValueKind.False => false, _ => null } : null;
        }
        catch (System.Text.Json.JsonException) { return null; }
    }
}
