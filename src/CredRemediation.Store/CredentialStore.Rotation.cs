using CredRemediation.Core.Detection;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Store;

/// <summary>A place whose secret changed between two gathers: it held one credential and now holds another.</summary>
public sealed record ValueChange(string GatheredAt, string Host, string FilePath, string Location, long OldCredentialId, long NewCredentialId);

/// <summary>
/// Rotation detection. Gatherers remember nothing (no secrets or hashes stay on the target), so changes are found here, by comparing
/// each place in a new bundle with what earlier bundles found in the same place.
/// </summary>
public sealed partial class CredentialStore
{
    private sealed record Sighting(long Id, long CredentialId, string BundleId, string Host, string FilePath, string Location, string Kind, string GatheredAt)
    {
        /// <summary>
        /// Where it was seen. A Key Vault secret is one place whichever machine read it. The kind isn't part of it: that is judged by the value, so a new value can be of another one.
        /// </summary>
        public (string, string, string) Place => (KeyVaultCollector.IsVaultPath(FilePath) ? "" : Host.ToLowerInvariant(), PathKey.Of(FilePath), Location);
    }

    private const string Replaced = "Replaced #";

    /// <summary>
    /// A value that took the place of a known one, for a query on credentials c. It is kept to notice the next change, but it isn't a finding of its own: the old value's entry
    /// says that it was rotated. It becomes one when it turns up after it was replaced itself, and when somebody links it.
    /// </summary>
    private const string IsReplacement = $"""
        (c.group_id IS NULL AND c.status IN ('{CredentialStatus.Current}', '{CredentialStatus.Rotated}', '{CredentialStatus.FalsePositive}')
         AND EXISTS (SELECT 1 FROM status_history r WHERE r.credential_id = c.id AND r.note LIKE '{Replaced}%'))
        """;

    private sealed record Identity(string Scope, string ValueFingerprint, string FirstSeen, string Status);

    private List<List<Sighting>> Timelines(Func<Sighting, bool>? bundleFilter = null)
    {
        var places = Query<(long Id, long CredentialId, string BundleId, string Host, string FilePath, string Location, string Kind, string GatheredAt)>(
                "SELECT f.id, f.credential_id, f.bundle_id, h.machine_name, f.file_path, f.location, f.kind, f.gathered_at FROM findings f JOIN hosts h ON h.id = f.host_id")
            .Select(x => new Sighting(x.Id, x.CredentialId, x.BundleId, x.Host, x.FilePath, x.Location, x.Kind, x.GatheredAt))
            .GroupBy(s => s.Place)
            // One scan can find several secrets of different kinds in one place. Those are then followed one by one.
            .SelectMany(g => g.GroupBy(s => s.BundleId).All(b => b.Count() == 1) ? [g] : g.GroupBy(s => s.Kind).Select(IEnumerable<Sighting> (k) => k))
            .Select(g => g.OrderBy(s => s.GatheredAt, StringComparer.Ordinal).ThenBy(s => s.Id).ToList());
        return (bundleFilter is null ? places : places.Where(p => p.Any(bundleFilter))).ToList();
    }

    private Identity IdentityOf(long id)
    {
        var r = QueryFirstOrDefault<(string Scope, string ValueFingerprint, string FirstSeen, string Status)>(
            "SELECT scope, value_fingerprint, first_seen, status FROM credentials WHERE id = @id", new { id });
        return new Identity(r.Scope, r.ValueFingerprint, r.FirstSeen, r.Status);
    }

    /// <summary>Same account (scope), different value. A changed server or login means the setting was repointed, which says nothing about the old secret.</summary>
    private static bool IsNewValue(Identity from, Identity to) => from.Scope == to.Scope && from.ValueFingerprint != to.ValueFingerprint;

    /// <summary>
    /// Compares the places in a just-ingested bundle with earlier (and, for bundles loaded out of order, later) gathers.
    /// An old value found nowhere any more becomes rotated; one still in use elsewhere becomes in_progress. So does one whose linked credentials, or the same setting on the
    /// other hosts of its web farm, haven't changed yet: it becomes rotated once they all have. Returns how many of each, and the values that took their place.
    /// </summary>
    private (int Rotated, int Partly, HashSet<long> Replacements) DetectRotations(string bundleId, string now)
    {
        var all = Timelines();
        var changes = new Dictionary<long, (Sighting Old, Sighting New)>();
        foreach (var place in all.Where(p => p.Any(s => s.BundleId == bundleId)))
        {
            for (var i = 1; i < place.Count; i++)
            {
                var (old, @new) = (place[i - 1], place[i]);
                if (old.BundleId != bundleId && @new.BundleId != bundleId || old.CredentialId == @new.CredentialId) continue;
                if (!IsNewValue(IdentityOf(old.CredentialId), IdentityOf(@new.CredentialId))) continue;
                if (!changes.TryGetValue(old.CredentialId, out var latest) || string.CompareOrdinal(@new.GatheredAt, latest.New.GatheredAt) > 0)
                    changes[old.CredentialId] = (old, @new);
            }
        }

        var state = Query<(long Id, long? GroupId, string Fingerprint, string Status, string? Login)>("SELECT id, group_id, value_fingerprint, status, endpoint_login FROM credentials").ToDictionary(c => c.Id);
        var latestOf = all.Select(p => p[^1]).ToList();
        var farmOf = Farms().SelectMany((f, i) => f.Hosts.Select(h => (Host: h.ToLowerInvariant(), Farm: i))).DistinctBy(x => x.Host).ToDictionary(x => x.Host, x => x.Farm);
        int rotated = 0, partly = 0;
        HashSet<long> replacements = [];
        foreach (var (id, (old, @new)) in changes)
        {
            var current = latestOf.Where(s => s.CredentialId == id).ToList();
            // The value only moved, e.g. entries in a JSON array changed order.
            if (current.Any(s => s.BundleId == @new.BundleId && s.Host == @new.Host && PathKey.Of(s.FilePath) == PathKey.Of(@new.FilePath))) continue;

            // A vault secret is one place for every machine, so this machine may be speaking for a secret only another one has read. A person confirms that.
            var otherReader = !string.Equals(old.Host, @new.Host, StringComparison.OrdinalIgnoreCase);
            if (!otherReader && Replace(@new.CredentialId, old, now)) replacements.Add(@new.CredentialId);
            var status = IdentityOf(id).Status;
            if (status is not (CredentialStatus.NeedsRotation or CredentialStatus.InProgress or CredentialStatus.Current)) continue;
            var where = $"{@new.FilePath} on {@new.Host} (gathered {@new.GatheredAt})";
            if (otherReader)
            {
                SetStatusCore(id, CredentialStatus.InProgress, $"{@new.Host} reports a new value, #{@new.CredentialId}, in {@new.FilePath} (gathered {@new.GatheredAt}), but the old value was read by {old.Host}. Check the vault, then set both statuses.", now);
                partly++;
            }
            else if (current.Count == 0 && NotChangedYet(id, @new) is { Count: > 0 } waiting)
            {
                SetStatusCore(id, CredentialStatus.InProgress, $"{ChangedIn}{where}, now #{@new.CredentialId}. Not changed yet in {waiting.Count} linked place(s): {HostsOf(waiting)}.", now);
                partly++;
            }
            else if (current.Count == 0)
            {
                SetStatusCore(id, CredentialStatus.Rotated, $"{ChangedIn}{where}, now #{@new.CredentialId}. Old value no longer found anywhere.", now);
                // Date it from the gather, so a later gather that still finds the old value reopens it.
                Exec("UPDATE credentials SET rotated_at = @at WHERE id = @id", new { at = @new.GatheredAt, id });
                rotated++;
            }
            else
            {
                SetStatusCore(id, CredentialStatus.InProgress, $"{ChangedIn}{where}, now #{@new.CredentialId}. Old value was last found in {current.Count} other place(s): {HostsOf(current)}.", now);
                partly++;
            }
        }
        // Those that only waited for others. When a person or another rule set the status, the note is a different one.
        foreach (var id in Query<long>("SELECT id FROM credentials WHERE status = @status AND status_note LIKE @note", new { status = CredentialStatus.InProgress, note = ChangedIn + "%" }))
        {
            if (latestOf.Any(s => s.CredentialId == id)) continue;
            var left = all.SelectMany(p => p.Zip(p.Skip(1))).Where(x => x.First.CredentialId == id && x.Second.CredentialId != id).Select(x => x.Second).MaxBy(s => s.GatheredAt, StringComparer.Ordinal);
            if (left is null || NotChangedYet(id, left).Count > 0) continue;
            SetStatusCore(id, CredentialStatus.Rotated, $"{ChangedIn}{left.FilePath} on {left.Host} (gathered {left.GatheredAt}), now #{left.CredentialId}. The linked places have changed too.", now);
            Exec("UPDATE credentials SET rotated_at = @at WHERE id = @id", new { at = left.GatheredAt, id });
            rotated++;
        }
        return (rotated, partly, replacements);

        static string HostsOf(IEnumerable<Sighting> places) => string.Join(", ", places.Select(s => s.Host).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase));

        // Where something linked to the credential still has another value than the new one, going by the latest bundle of each host.
        List<Sighting> NotChangedYet(long id, Sighting to) => latestOf.Where(s => s.CredentialId != id && state[s.CredentialId].Fingerprint != state[to.CredentialId].Fingerprint
            && state[s.CredentialId].Status is CredentialStatus.NeedsRotation or CredentialStatus.InProgress or CredentialStatus.Current
            && (state[id].GroupId is { } g && state[s.CredentialId].GroupId == g || SameOnFarm(id, s, to))).ToList();

        bool SameOnFarm(long id, Sighting s, Sighting to)
        {
            if (KeyVaultCollector.IsVaultPath(s.FilePath) || s.Location != to.Location || s.Location == "file" || PathKey.FileName(s.FilePath) != PathKey.FileName(to.FilePath)) return false;
            if (s.Host.Equals(to.Host, StringComparison.OrdinalIgnoreCase) || !farmOf.TryGetValue(s.Host.ToLowerInvariant(), out var farm) || !farmOf.TryGetValue(to.Host.ToLowerInvariant(), out var its) || farm != its) return false;
            if (state[id].Login is { } a && state[s.CredentialId].Login is { } b && a != b) return false; // another account
            return PathKey.Of(s.FilePath) == PathKey.Of(to.FilePath) || OnlyOne(s) && OnlyOne(to);
        }

        // The site can be in another folder on each host, unless a host has several files of that name.
        bool OnlyOne(Sighting s) => latestOf.Where(o => o.Host.Equals(s.Host, StringComparison.OrdinalIgnoreCase) && o.Location == s.Location && PathKey.FileName(o.FilePath) == PathKey.FileName(s.FilePath))
            .Select(o => PathKey.Of(o.FilePath)).Distinct().Count() == 1;
    }

    /// <summary>How the note of a status set here starts.</summary>
    private const string ChangedIn = "Value changed in ";

    /// <summary>
    /// Marks the new value as current. Only when it is really new: not a value that was already known before the change
    /// (for example another exposed secret being reused), and nobody has set its status.
    /// </summary>
    private bool Replace(long newId, Sighting old, string now)
    {
        var (n, o) = (IdentityOf(newId), IdentityOf(old.CredentialId));
        if (n.Status != CredentialStatus.NeedsRotation || string.CompareOrdinal(n.FirstSeen, old.GatheredAt) <= 0) return false;
        if (Scalar<long>("SELECT count(*) FROM status_history WHERE credential_id = @newId", new { newId }) > 1) return false;
        SetStatusCore(newId, o.Status == CredentialStatus.FalsePositive ? CredentialStatus.FalsePositive : CredentialStatus.Current,
            $"{Replaced}{old.CredentialId} in {old.FilePath} on {old.Host}", now);
        return true;
    }

    /// <summary>Turns a credential into the value-only form older versions stored, so tests can cover the upgrade.</summary>
    internal void MakeValueOnlyForTest(long id, string value)
    {
        var fingerprint = Fingerprint("", value);
        Exec("UPDATE credentials SET fingerprint = @fingerprint, secret_value = @secret WHERE id = @id", new { fingerprint, secret = _vault.EncryptValue(value, fingerprint), id });
    }

    /// <summary>Every change of value that involved a credential, as the old or the new value; newest first.</summary>
    public IReadOnlyList<ValueChange> ValueChangesFor(long credentialId)
    {
        var self = IdentityOf(credentialId);
        var result = new List<ValueChange>();
        foreach (var place in Timelines(s => s.CredentialId == credentialId))
            for (var i = 1; i < place.Count; i++)
            {
                var (old, @new) = (place[i - 1], place[i]);
                if (old.CredentialId == @new.CredentialId || old.CredentialId != credentialId && @new.CredentialId != credentialId) continue;
                var other = IdentityOf(old.CredentialId == credentialId ? @new.CredentialId : old.CredentialId);
                if (IsNewValue(self, other)) result.Add(new ValueChange(@new.GatheredAt, @new.Host, @new.FilePath, @new.Location, old.CredentialId, @new.CredentialId));
            }
        return result.OrderByDescending(c => c.GatheredAt, StringComparer.Ordinal).ToList();
    }
}
