using System.Text.Json;
using Rekey.Core.Models;

namespace Rekey.Store;

/// <summary>What a person found out about a host. A host that nobody judged has none of these.</summary>
public static class HostVerdict
{
    public const string Compromised = "compromised";
    public const string NotCompromised = "not_compromised";

    /// <summary>For the viewers. Null and empty are "not judged yet".</summary>
    public static string Text(string? verdict) => verdict switch { Compromised => "yes", NotCompromised => "no", _ => "not judged" };

    /// <summary>What the list of affected hosts is called.</summary>
    public static string AffectedHeading(string? verdict, int count) => $"{(verdict == Compromised ? "Causes changes in" : "If compromised, would cause changes in")} {count} other host(s)";

    public const string Help = "Credentials that were on a compromised host need rotation, also where else they are used. Those found only on hosts that aren't compromised don't. Until a host is judged, its credentials count as needing rotation.";
}

/// <summary>What judging hosts did.</summary>
/// <param name="ToRotate">Credentials that need rotation now, and didn't before.</param>
/// <param name="NotExposed">Credentials that no longer need it.</param>
/// <param name="NotJudged">Hosts that nobody has judged yet.</param>
public sealed record VerdictResult(IReadOnlyList<string> Hosts, int ToRotate, int NotExposed, int NotJudged)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string Text => $"{string.Join(", ", Hosts)}: saved. "
        + (ToRotate == 0 && NotExposed == 0 ? "No status changed." : string.Join(" ", new[] { ToRotate > 0 ? $"{ToRotate} more to rotate." : "", NotExposed > 0 ? $"{NotExposed} no longer to rotate." : "" }.Where(t => t.Length > 0)))
        + (NotJudged > 0 ? $" {NotJudged} host(s) not judged yet: their credentials still count as to rotate." : "");
}

/// <summary>Another host that has to change something because of one that is compromised, or would.</summary>
/// <param name="Reasons">What it is that ties them together.</param>
public sealed record AffectedHost(string Host, string? Verdict, IReadOnlyList<AffectedReason> Reasons);

/// <param name="Text">What it is, in words.</param>
/// <param name="Credentials">Those of the affected host. For an SSH key it is that key.</param>
public sealed record AffectedReason(string Text, IReadOnlyList<long> Credentials);

/// <summary>Which credentials need rotation, going by the hosts they were on.</summary>
public sealed partial class CredentialStore
{
    private const string VerdictsKey = "host_verdicts";
    /// <summary>How the note of a status starts that was set here. Only those are changed again.</summary>
    private const string ByHost = "By host: ";
    private const string FirstSeenOn = "First seen on ";

    private sealed record Verdict(string Host, string State, string At);

    private Dictionary<string, Verdict> Verdicts() =>
        (Meta(VerdictsKey) is { } json ? JsonSerializer.Deserialize<List<Verdict>>(json) ?? [] : []).ToDictionary(v => v.Host, StringComparer.OrdinalIgnoreCase);

    /// <summary>Notes whether hosts are compromised, and sets the status of their credentials by it.</summary>
    /// <param name="verdict">One of <see cref="HostVerdict"/>, or null for not judged.</param>
    public VerdictResult JudgeHosts(IReadOnlyCollection<string> hosts, string? verdict)
    {
        if (string.IsNullOrWhiteSpace(verdict)) verdict = null;
        if (verdict is not (null or HostVerdict.Compromised or HostVerdict.NotCompromised)) throw new ArgumentException($"Unknown verdict '{Core.PlainText.OneLine(verdict)}'. Use {HostVerdict.Compromised}, {HostVerdict.NotCompromised}, or nothing.");
        using var scope = Begin();
        var known = Query<string>("SELECT machine_name FROM hosts").ToDictionary(h => h, StringComparer.OrdinalIgnoreCase);
        if (hosts.FirstOrDefault(h => !known.ContainsKey(h.Trim())) is { } unknown) throw new ArgumentException($"No host '{Core.PlainText.OneLine(unknown)}' has been scanned yet.");
        var picked = hosts.Select(h => known[h.Trim()]).Distinct().Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (picked.Count == 0) throw new ArgumentException("Pick at least one host.");
        var all = Verdicts();
        var now = Now();
        HashSet<string> newly = new(StringComparer.OrdinalIgnoreCase);
        foreach (var h in picked.Where(h => all.GetValueOrDefault(h)?.State != verdict))
        {
            if (verdict is null) all.Remove(h); else all[h] = new(h, verdict, now);
            if (verdict == HostVerdict.Compromised) newly.Add(h);
        }
        SetMeta(VerdictsKey, JsonSerializer.Serialize(all.Values.OrderBy(v => v.Host, StringComparer.OrdinalIgnoreCase)));
        var (toRotate, notExposed) = ApplyVerdicts(newly);
        scope.Commit();
        return new(picked, toRotate, notExposed, known.Keys.Count(h => !all.ContainsKey(h)));
    }

    /// <summary>
    /// Sets needs_rotation and not_exposed. What a person decided stays, and so do statuses that say more: in progress, rotated and current.
    /// </summary>
    /// <param name="newly">
    /// Hosts just found to be compromised. The present values there are known to someone else now, so those need rotation again. Later new values
    /// there are the answer to that, and stay current.
    /// </param>
    private (int ToRotate, int NotExposed) ApplyVerdicts(IReadOnlySet<string>? newly = null)
    {
        var verdicts = Verdicts();
        // Nobody judged anything: there is nothing to go by.
        if (verdicts.Count == 0 && Scalar<long>("SELECT count(*) FROM credentials WHERE status = @s", new { s = CredentialStatus.NotExposed }) == 0) return (0, 0);

        var credentials = Exposures(verdicts);
        var lastNote = Query<(long Id, string? Note)>("SELECT s.credential_id, s.note FROM status_history s WHERE s.id = (SELECT max(x.id) FROM status_history x WHERE x.credential_id = s.credential_id)").ToDictionary(x => x.Id, x => x.Note ?? "");
        var now = Now();
        int toRotate = 0, notExposed = 0;
        foreach (var c in credentials)
        {
            var byRekey = lastNote.GetValueOrDefault(c.Id, "") is var note && (note.StartsWith(ByHost, StringComparison.Ordinal) || note.StartsWith(FirstSeenOn, StringComparison.Ordinal));
            var known = c.Reason is not null || c.NotJudged.Count > 0;
            if (c.Status == CredentialStatus.NotExposed && known
                || c.Status == CredentialStatus.Current && newly is { Count: > 0 } && c.Stolen.Any(newly.Contains))
            {
                SetStatusCore(c.Id, CredentialStatus.NeedsRotation, ByHost + (c.Reason ?? $"{string.Join(", ", c.NotJudged)} not judged yet, so this may be exposed."), now);
                toRotate++;
            }
            else if (c.Status == CredentialStatus.NeedsRotation && byRekey && !known && c.Hosts.Count > 0)
            {
                SetStatusCore(c.Id, CredentialStatus.NotExposed, $"{ByHost}found only on hosts that aren't compromised: {string.Join(", ", c.Hosts)}.", now);
                notExposed++;
            }
        }
        return (toRotate, notExposed);
    }

    /// <param name="Stolen">Compromised hosts that had this secret, under this or another name.</param>
    /// <param name="Reason">Why it is exposed. Null when it isn't, as far as hosts were judged.</param>
    private sealed record Exposure(long Id, string Status, IReadOnlyList<string> Hosts, IReadOnlyList<string> NotJudged, IReadOnlyList<string> Stolen, string? Reason);

    /// <summary>Every credential with what the hosts it was ever on say about it: a secret that was removed there can have been taken before.</summary>
    private List<Exposure> Exposures(Dictionary<string, Verdict> verdicts)
    {
        var none = ValueFingerprint(null); // unreadable ones have no secret to compare
        var hostsOf = Query<(long Id, string Host)>("SELECT DISTINCT f.credential_id, h.machine_name FROM findings f JOIN hosts h ON h.id = f.host_id")
            .GroupBy(x => x.Id).ToDictionary(g => g.Key, g => g.Select(x => x.Host).Order(StringComparer.OrdinalIgnoreCase).ToList());
        var all = Query<(long Id, long? GroupId, string Value, string Status)>("SELECT id, group_id, value_fingerprint, status FROM credentials").ToList();
        bool Bad(string host) => verdicts.GetValueOrDefault(host)?.State == HostVerdict.Compromised;

        var taken = all.Where(c => c.Status != CredentialStatus.FalsePositive).Select(c => (c, Hosts: hostsOf.GetValueOrDefault(c.Id, []).Where(Bad).ToList())).Where(x => x.Hosts.Count > 0).ToList();
        var byId = taken.ToDictionary(x => x.c.Id, x => x.Hosts);
        // Someone who has a secret can use it wherever it works, whatever it is called there.
        var byValue = taken.Where(x => x.c.Value != none).GroupBy(x => x.c.Value).ToDictionary(g => g.Key, g => (First: g.First().c.Id, Hosts: g.SelectMany(x => x.Hosts).Distinct().ToList()));
        // And change the password of the login it is for. An old one that was replaced no longer can.
        var byGroup = all.Where(c => c.GroupId is not null && c.Status is not (CredentialStatus.Rotated or CredentialStatus.FalsePositive) && (byId.ContainsKey(c.Id) || byValue.ContainsKey(c.Value)))
            .GroupBy(c => c.GroupId!.Value).ToDictionary(g => g.Key, g => g.First());

        return [.. all.Select(c =>
        {
            var hosts = hostsOf.GetValueOrDefault(c.Id, []);
            IReadOnlyList<string> stolen = [];
            string? reason = null;
            if (byId.TryGetValue(c.Id, out var here)) (stolen, reason) = (here, $"was on compromised host {string.Join(", ", here)}.");
            else if (byValue.TryGetValue(c.Value, out var same)) (stolen, reason) = (same.Hosts, $"has the same secret as #{same.First}, which was on compromised host {string.Join(", ", same.Hosts)}.");
            else if (c.GroupId is { } g && byGroup.TryGetValue(g, out var login)) reason = $"is linked with #{login.Id}, whose secret was on a compromised host.";
            return new Exposure(c.Id, c.Status, hosts, [.. hosts.Where(h => !verdicts.ContainsKey(h))], stolen, reason);
        })];
    }

    /// <summary>What the hosts say about a credential, for its details. Null when nobody judged any.</summary>
    public string? ExposureOf(long credentialId)
    {
        var verdicts = Verdicts();
        if (verdicts.Count == 0 || Exposures(verdicts).FirstOrDefault(e => e.Id == credentialId) is not { } e) return null;
        return e.Reason is { } r ? "⚠ It " + r : e.NotJudged.Count > 0 ? $"Not known yet: {string.Join(", ", e.NotJudged)} not judged." : "It was only on hosts that aren't compromised.";
    }

    /// <summary>
    /// The other hosts where something has to change when this one is compromised: they use a secret that was on it, or another secret for a login that is linked with
    /// one of them, or they let in one of its SSH keys. For a host that isn't marked as compromised it is what would follow.
    /// </summary>
    public IReadOnlyList<AffectedHost> AffectedBy(string machine)
    {
        var verdicts = Verdicts();
        var compromised = verdicts.GetValueOrDefault(machine)?.State == HostVerdict.Compromised;
        // What was replaced is done, and new values on a host that is known to be compromised came after that.
        bool Open(string status) => status is not (CredentialStatus.Rotated or CredentialStatus.FalsePositive or CredentialStatus.AcceptedRisk) && !(compromised && status == CredentialStatus.Current);
        var none = ValueFingerprint(null);
        var all = Query<(long Id, long? GroupId, string Value, string Status, string Host)>("""
                SELECT DISTINCT c.id, c.group_id, c.value_fingerprint, c.status, h.machine_name FROM credentials c JOIN findings f ON f.credential_id = c.id JOIN hosts h ON h.id = f.host_id
                """).Where(c => Open(c.Status)).ToList();
        bool Here(string host) => host.Equals(machine, StringComparison.OrdinalIgnoreCase);
        var mine = all.Where(c => Here(c.Host)).ToList();
        var values = mine.Where(c => c.Value != none).Select(c => c.Value).ToHashSet(StringComparer.Ordinal);
        var logins = all.Where(c => c.GroupId is not null && (Here(c.Host) || values.Contains(c.Value))).Select(c => c.GroupId!.Value).ToHashSet();

        var found = new Dictionary<string, List<AffectedReason>>(StringComparer.OrdinalIgnoreCase);
        void Add(string host, string text, IEnumerable<long> ids) { if (!found.TryGetValue(host, out var why)) found[host] = why = []; why.Add(new(text, [.. ids.Distinct().Order()])); }
        foreach (var h in all.Where(c => !Here(c.Host)).GroupBy(c => c.Host))
        {
            var same = h.Where(c => values.Contains(c.Value)).Select(c => c.Id).Distinct().ToList();
            if (same.Count > 0) Add(h.Key, $"uses {same.Count} of the same secret(s)", same);
            var linked = h.Where(c => c.GroupId is { } g && logins.Contains(g)).Select(c => c.Id).Except(same).ToList();
            if (linked.Count > 0) Add(h.Key, $"has {linked.Count} other secret(s) linked with one there", linked);
        }
        var keys = mine.Select(c => c.Id).Distinct().SelectMany(id => FindingsFor(id).Where(f => f.Kind == nameof(CredentialKind.PrivateKey)).Select(f => (Id: id, Print: SshKeyOf(f.Metadata)))).Where(k => k.Print is not null).Distinct().ToList();
        if (keys.Count > 0)
            foreach (var (host, files) in TrustedSshKeys().Where(h => !Here(h.Key)))
            {
                var ways = files.SelectMany(f => f.Keys.SelectMany(k => keys.Where(x => x.Print == k.Fingerprint).Select(x => (x.Id, f.Account)))).ToList();
                if (ways.Count > 0) Add(host, $"lets in {ways.Select(w => w.Id).Distinct().Count()} SSH key(s) from there{(ways.Select(w => w.Account).OfType<string>().Distinct().ToList() is { Count: > 0 } a ? " as " + string.Join(", ", a) : "")}", ways.Select(w => w.Id));
            }
        return [.. found.Select(f => new AffectedHost(f.Key, verdicts.GetValueOrDefault(f.Key)?.State, f.Value)).OrderBy(h => h.Host, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Hosts that let in an SSH key which was on a compromised one. Whoever has that key can have been there too.</summary>
    public IEnumerable<WithinReachWarning> WithinReach()
    {
        var verdicts = Verdicts();
        var bad = verdicts.Values.Where(v => v.State == HostVerdict.Compromised).ToDictionary(v => v.Host, StringComparer.OrdinalIgnoreCase);
        if (bad.Count == 0) return [];
        var keys = Query<(long Id, string Host, string Metadata)>($"""
                SELECT DISTINCT f.credential_id, h.machine_name, f.metadata FROM findings f JOIN hosts h ON h.id = f.host_id JOIN credentials c ON c.id = f.credential_id
                WHERE f.kind = '{nameof(CredentialKind.PrivateKey)}' AND c.status NOT IN ('{CredentialStatus.FalsePositive}', '{CredentialStatus.Current}') AND f.metadata LIKE '%"{FindingKeys.SshKey}"%'
                """)
            .Where(k => bad.ContainsKey(k.Host)).Select(k => (k.Id, k.Host, Print: SshKeyOf(k.Metadata))).Where(k => k.Print is not null).ToLookup(k => k.Print!);
        return TrustedSshKeys().Where(h => !bad.ContainsKey(h.Key))
            .Select(h => (Host: h.Key, Ways: h.Value.SelectMany(f => f.Keys.SelectMany(k => keys[k.Fingerprint].Select(from => (from.Id, from.Host, Way: $"{(f.Account is null ? "" : f.Account + ", ")}with key #{from.Id} from {from.Host} ({f.File})")))).DistinctBy(w => w.Way).ToList()))
            .Where(h => h.Ways.Count > 0)
            .Select(h => new WithinReachWarning(h.Host, [.. h.Ways.Take(10).Select(w => w.Way)], DateTime.Parse(h.Ways.Max(w => bad[w.Host].At)!, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal)));
    }
}
