using Rekey.Core.Detection;
using Rekey.Core.Gathering;

namespace Rekey.Store;

/// <summary>What a machine key is for, and which sites use it.</summary>
/// <param name="Place">The site or machine level, and the web farm or host.</param>
/// <param name="UsedBy">Sites that get their key from the place it was found in, with their host. Null when no scan said which sites there are.</param>
/// <param name="Others">Credentials with another value for the same place: on another host of the farm, or for the other of 32-bit and 64-bit.</param>
public sealed record MachineKeyUse(string Place, IReadOnlyList<string>? UsedBy, IReadOnlyList<long> Others)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string Text => $"For {Place}. " + (UsedBy is null ? "" : UsedBy.Count == 0 ? "Not used by any ASP.NET site that was scanned: each has a key of its own, or gets another one. "
        : $"Used by {UsedBy.Count} site(s): {string.Join(", ", UsedBy.Take(20))}{(UsedBy.Count > 20 ? ", ..." : "")}. ")
        + (Others.Count == 0 ? "" : $"⚠ It isn't the same everywhere there: {string.Join(", ", Others.Select(o => "#" + o))} has another value.");
}

public sealed partial class CredentialStore
{
    private sealed record HostSite(string Host, SiteMachineKeys Keys);

    internal static bool IsMachineKey(string location) => location.EndsWith("machineKey/@validationKey", StringComparison.Ordinal) || location.EndsWith("machineKey/@decryptionKey", StringComparison.Ordinal);

    /// <summary>The sites of these hosts, going by the latest scan of each.</summary>
    private List<HostSite> SiteKeys(IReadOnlySet<string> hosts) =>
        Query<(string Host, string Metadata, string At)>("""
                SELECT h.machine_name, b.metadata, b.gathered_at FROM bundles b JOIN hosts h ON h.id = b.host_id WHERE b.metadata LIKE '%"machineKeys"%'
                """)
            .Where(b => hosts.Contains(b.Host)).OrderByDescending(b => b.At, StringComparer.Ordinal)
            .SelectMany(b => SiteMachineKeys.Read(b.Metadata).Select(k => new HostSite(b.Host, k)))
            .DistinctBy(s => (s.Host.ToLowerInvariant(), PathKey.Of(s.Keys.File))).ToList();

    /// <summary>Null for anything but a machine key that a host has now.</summary>
    public MachineKeyUse? MachineKeyUseOf(long credentialId)
    {
        if (!FindingsFor(credentialId).Any(f => IsMachineKey(f.Location))) return null;
        var now = MachineKeysNow();
        var mine = now.Where(k => k.Found.CredentialId == credentialId).ToList();
        if (mine.Count == 0) return null;
        var places = mine.Select(k => k.Place.Key).ToHashSet();
        var sites = SiteKeys(mine.Select(k => k.Found.Host).ToHashSet(StringComparer.OrdinalIgnoreCase));
        return new(mine[0].Place.Label, sites.Count == 0 ? null : [.. sites.Where(s => mine.Any(p => p.Found.Host.Equals(s.Host, StringComparison.OrdinalIgnoreCase)
                    && (p.Found.Name == "validationKey" ? s.Keys.ValidationKey : s.Keys.DecryptionKey) is { State: SiteKey.Set, From: { } from } && PathKey.Of(from) == PathKey.Of(p.Found.FilePath)))
                .Select(s => $"{NameOf(s)} on {s.Host}").Distinct().Order(StringComparer.OrdinalIgnoreCase)],
            [.. now.Where(k => places.Contains(k.Place.Key) && k.Found.Name == mine[0].Found.Name && k.Found.Fingerprint != mine[0].Found.Fingerprint).Select(k => k.Found.CredentialId).Distinct().Order()]);
    }

    private static string NameOf(HostSite s) => s.Keys.Site ?? s.Keys.File;

    /// <summary>
    /// Sites whose hosts don't have the same machine keys. Keys that ASP.NET makes itself are never the same on two computers, so those are a problem for any site that uses them on several.
    /// </summary>
    private static List<FarmDifference> MachineKeyDifferences(Farm farm, List<HostSite> sites, List<FarmSighting> sightings)
    {
        // A site that only one host has is compared with nothing.
        var groups = SiteGroups(sites);

        List<FarmDifference> found = [];
        foreach (var group in groups)
        {
            var hosts = group.Select(s => (Site: s, Validation: Of(s, s.Keys.ValidationKey, "validationKey"), Decryption: Of(s, s.Keys.DecryptionKey, "decryptionKey")))
                .Where(h => h.Validation is not null && h.Decryption is not null).ToList(); // encrypted, or not read: nothing can be said about it
            // AES is what ASP.NET picks for every key length that isn't DES's.
            string Rules(SiteMachineKeys k) => $"{k.Validation}|{(k.Decryption.Equals("AES", StringComparison.OrdinalIgnoreCase) ? "Auto" : k.Decryption)}|{k.CompatibilityMode}".ToUpperInvariant();
            var values = hosts.GroupBy(h => $"{h.Validation!.Fingerprint}|{h.Decryption!.Fingerprint}|{Rules(h.Site.Keys)}")
                .OrderByDescending(v => v.Count()).ThenBy(v => v.Select(h => h.Site.Host).Min(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase).ToList();
            if (values.Count < 2) continue;
            var auto = hosts.Any(h => h.Validation!.CredentialId == 0 || h.Decryption!.CredentialId == 0);
            found.Add(new(farm.Name, $"The machineKey of {NameOf(group[0])}", "configuration/system.web/machineKey",
                [.. values.SelectMany((v, i) => v.SelectMany(h => new[] { Row(i, h.Site, h.Validation!, $"validationKey, {h.Site.Keys.Validation}"), Row(i, h.Site, h.Decryption!, $"decryptionKey, {h.Site.Keys.Decryption}") }))
                    .OrderBy(v => v.Host, StringComparer.OrdinalIgnoreCase)])
            {
                Advice = "All hosts of a web farm need the same machine keys and algorithms for a site. Otherwise a login or form from one host fails on another. "
                    + (auto ? "Where a site has no key, ASP.NET makes one, and that is different on every host: put the same machineKey in the site's web.config on each." : "Put the same new keys on each: they are linked, so the Remediation panel makes one pair for all hosts."),
            });
        }
        return found;

        FarmValue Row(int number, HostSite s, FarmSighting key, string setting) => new(number + 1, s.Host, key.FilePath, key.CredentialId, key.Masked, key.Status, key.GatheredAt) { Setting = setting };

        FarmSighting? Of(HostSite s, SiteKey key, string attribute) => key.State switch
        {
            SiteKey.Auto => new(s.Host, key.From ?? s.Keys.File, "", attribute, 0, "", "auto " + s.Host.ToLowerInvariant(), key.From is null ? "made by ASP.NET, as no file sets it" : "made by ASP.NET (AutoGenerate)", ""),
            SiteKey.Set when key.From is { } from => sightings.Where(x => x.Host.Equals(s.Host, StringComparison.OrdinalIgnoreCase) && PathKey.Of(x.FilePath) == PathKey.Of(from) && x.Location.EndsWith("machineKey/@" + attribute, StringComparison.Ordinal))
                .MinBy(x => x.Location.Length),
            _ => null,
        };
    }
}
