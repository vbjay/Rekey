using System.Text.RegularExpressions;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;

namespace Rekey.Store;

/// <summary>
/// What a machine key is for: a site, or a computer's own level that sites fall back to. In a web farm that is one thing for all its hosts, else one for each host.
/// </summary>
/// <param name="Key">Equal for what belongs together. Only good within one reading.</param>
internal sealed record MachineKeyPlace(string Key, string Label);

public sealed partial class CredentialStore
{
    private static readonly string[] MachineKeyKinds = [nameof(Core.Models.CredentialKind.MachineKeyValidationKey), nameof(Core.Models.CredentialKind.MachineKeyDecryptionKey)];
    private const string MachineKeyMethod = "machine-key", MachineKeyLabel = "Machine key: ";

    /// <summary>The .NET Framework's own configuration. The 32-bit and 64-bit folders are one level: sites of either kind should get the same keys.</summary>
    [GeneratedRegex(@"[\\/]Microsoft\.NET[\\/]Framework(?:64)?[\\/](v[^\\/]+)[\\/]Config[\\/][^\\/]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex MachineLevel();

    /// <summary>
    /// What a machine key is identified by, next to its value. The same key on another host or for another site is a credential of its own, because it is changed on its own.
    /// </summary>
    private static string MachineKeyIdentity(string host, string name, string path) =>
        $"machineKey|{host.ToLowerInvariant()}|{(MachineLevel().Match(path) is { Success: true } m ? "level|" + m.Groups[1].Value.ToLowerInvariant() : PathKey.Of(path))}|{name}";

    /// <summary>Every machine key that hosts have now, with what it is for.</summary>
    private List<(FarmSighting Found, MachineKeyPlace Place)> MachineKeysNow()
    {
        var found = CurrentSightings().Where(s => IsMachineKey(s.Location)).ToList();
        if (found.Count == 0) return [];
        var sites = SiteKeys(found.Select(s => s.Host).ToHashSet(StringComparer.OrdinalIgnoreCase)).ToLookup(s => s.Host, StringComparer.OrdinalIgnoreCase);
        var farms = Farms();
        List<(FarmSighting, MachineKeyPlace)> all = [];
        foreach (var owner in found.GroupBy(s => farms.FirstOrDefault(f => f.Hosts.Contains(s.Host, StringComparer.OrdinalIgnoreCase))?.Name is { } farm ? (Key: "farm|" + farm, Label: "web farm " + farm) : (Key: "host|" + s.Host.ToLowerInvariant(), Label: s.Host)))
        {
            var groups = SiteGroups([.. owner.Select(s => s.Host).Distinct(StringComparer.OrdinalIgnoreCase).SelectMany(h => sites[h])]);
            foreach (var s in owner)
            {
                var (id, label) = PlaceOf(s, groups);
                if (s.Location.Contains("/location/", StringComparison.Ordinal)) (id, label) = (id + "|location", label + ", a location in it"); // a part of the site with keys of its own
                all.Add((s, new($"{owner.Key.Key}|{id}", $"{label} on {owner.Key.Label}")));
            }
        }
        return all;

        static (string Id, string Label) PlaceOf(FarmSighting s, List<List<HostSite>> groups)
        {
            if (MachineLevel().Match(s.FilePath) is { Success: true } m) return ("level|" + m.Groups[1].Value.ToLowerInvariant(), $"machine level .NET {m.Groups[1].Value}");
            var file = PathKey.Of(s.FilePath);
            bool On(HostSite h) => h.Host.Equals(s.Host, StringComparison.OrdinalIgnoreCase);
            var site = groups.FirstOrDefault(g => g.Any(h => On(h) && PathKey.Of(h.Keys.File) == file))
                // Its machineKey is in a file of its own. The topmost site that uses it, since those below it inherit.
                ?? groups.Where(g => g.Any(h => On(h) && new[] { h.Keys.ValidationKey, h.Keys.DecryptionKey }.Any(k => k.From is { } from && PathKey.Of(from) == file))).MinBy(g => g[0].Keys.File.Length);
            return site is null ? ("file|" + file, s.FilePath) : ("site|" + PathKey.Of(site[0].Keys.File), NameOf(site[0]));
        }
    }

    /// <summary>
    /// The same site on several hosts: by the folder it is hosted from, and by name when the folders differ. Never by IIS's site number: one more site on one host shifts those.
    /// </summary>
    private static List<List<HostSite>> SiteGroups(List<HostSite> sites)
    {
        List<List<HostSite>> groups = [];
        foreach (var folder in sites.GroupBy(s => PathKey.Of(s.Keys.File)).OrderByDescending(g => g.Count()).Select(g => g.ToList()))
        {
            var group = groups.FirstOrDefault(g => !g.Any(o => folder.Any(s => s.Host.Equals(o.Host, StringComparison.OrdinalIgnoreCase)))
                && g.Any(o => o.Keys.Site is { } n && folder.Any(s => n.Equals(s.Keys.Site, StringComparison.OrdinalIgnoreCase))));
            if (group is null) groups.Add(folder);
            else group.AddRange(folder);
        }
        return groups;
    }

    /// <summary>
    /// Links all keys of a site, or of the machine level: the validationKey and decryptionKey, and those of every host of its web farm even when they differ, because one new pair has to go everywhere.
    /// Runs when a bundle is loaded and when a farm changes. What a person linked or unlinked stays.
    /// </summary>
    private void LinkMachineKeys()
    {
        var now = MachineKeysNow();
        if (now.Count == 0) return;
        foreach (var c in now.GroupBy(k => k.Found.CredentialId))
            Exec("UPDATE credentials SET display_name = @name WHERE id = @id AND display_name <> @name", new { id = c.Key, name = $"{c.First().Found.Name}, {c.First().Place.Label}" });

        var keys = Query<(long Id, long? GroupId)>($"""
                SELECT c.id, c.group_id FROM credentials c
                WHERE c.kind IN ('{MachineKeyKinds[0]}', '{MachineKeyKinds[1]}') AND c.status <> '{CredentialStatus.FalsePositive}' AND NOT {IsReplacement}
                  AND NOT EXISTS (SELECT 1 FROM credential_links l WHERE l.credential_id = c.id AND l.method = 'unlink')
                """).ToDictionary(k => k.Id, k => k.GroupId);
        var parent = keys.Keys.ToDictionary(id => id, id => id);
        long Find(long x) { while (parent[x] != x) x = parent[x]; return x; }
        foreach (var place in now.Where(k => keys.ContainsKey(k.Found.CredentialId)).GroupBy(k => k.Place.Key))
            foreach (var id in place.Select(k => k.Found.CredentialId)) parent[Find(id)] = Find(place.First().Found.CredentialId);

        // Groups made here that no longer fit, as after a host left its farm, start again. One that a person had a hand in is left alone.
        foreach (var g in keys.Where(k => k.Value is not null && now.Any(n => n.Found.CredentialId == k.Key)).GroupBy(k => k.Value!.Value).Where(g => g.Select(k => Find(k.Key)).Distinct().Count() > 1).ToList())
        {
            if (Scalar<long>("SELECT count(*) FROM credential_links WHERE group_id = @id AND method <> @method", new { id = g.Key, method = MachineKeyMethod }) > 0) continue;
            Exec("UPDATE credentials SET group_id = NULL WHERE group_id = @id", new { id = g.Key });
            foreach (var k in g) keys[k.Key] = null;
        }

        var labels = now.GroupBy(k => k.Found.CredentialId).ToDictionary(g => g.Key, g => MachineKeyLabel + g.First().Place.Label);
        foreach (var g in keys.Keys.GroupBy(Find).Where(g => g.Count() > 1).ToList())
        {
            var groups = g.Select(id => keys[id]).Distinct().ToList();
            var target = groups is [{ } one] ? one : LinkCore(g.Order().ToList(), MachineKeyMethod, "machine keys for the same site or computer");
            var label = labels[g.First(labels.ContainsKey)] is { Length: > MaxGroupNameLength } l ? l[..MaxGroupNameLength] : labels[g.First(labels.ContainsKey)];
            // Not when a person named it.
            if (groups.All(x => x is null)) Exec("UPDATE link_groups SET label = @label WHERE id = @target", new { target, label });
            else Exec($"UPDATE link_groups SET label = @label WHERE id = @target AND label LIKE '{MachineKeyLabel}%' AND label <> @label", new { target, label });
        }
    }
}
