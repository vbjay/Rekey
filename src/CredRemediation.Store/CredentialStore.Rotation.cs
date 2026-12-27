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
        public (string, string, string) Place => (KeyVaultCollector.IsVaultPath(FilePath) ? "" : Host.ToLowerInvariant(), FilePath.ToLowerInvariant(), Location);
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
    /// An old value found nowhere any more becomes rotated; one still in use elsewhere becomes in_progress. Returns how many of each, and the values that took their place.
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

        int rotated = 0, partly = 0;
        HashSet<long> replacements = [];
        foreach (var (id, (old, @new)) in changes)
        {
            var current = all.Select(p => p[^1]).Where(s => s.CredentialId == id).ToList();
            // The value only moved, e.g. entries in a JSON array changed order.
            if (current.Any(s => s.BundleId == @new.BundleId && s.Host == @new.Host && s.FilePath == @new.FilePath)) continue;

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
            else if (current.Count == 0)
            {
                SetStatusCore(id, CredentialStatus.Rotated, $"Value changed in {where}, now #{@new.CredentialId}. Old value no longer found anywhere.", now);
                // Date it from the gather, so a later gather that still finds the old value reopens it.
                Exec("UPDATE credentials SET rotated_at = @at WHERE id = @id", new { at = @new.GatheredAt, id });
                rotated++;
            }
            else
            {
                var hosts = string.Join(", ", current.Select(s => s.Host).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase));
                SetStatusCore(id, CredentialStatus.InProgress, $"Value changed in {where}, now #{@new.CredentialId}. Old value was last found in {current.Count} other place(s): {hosts}.", now);
                partly++;
            }
        }
        return (rotated, partly, replacements);
    }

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
