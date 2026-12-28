using System.Text.Json;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;

namespace Rekey.Store;

/// <summary>Computers that run the same sites, so the same settings should have the same values on all of them. A computer is in one farm at most.</summary>
public sealed record Farm(string Name, IReadOnlyList<string> Hosts);

/// <param name="Differences">Settings that don't have the same value on all of its hosts.</param>
public sealed record FarmView(string Name, IReadOnlyList<string> Hosts, IReadOnlyList<FarmDifference> Differences);

/// <summary>One setting that several hosts of a farm have, with different secrets.</summary>
/// <param name="Name">The setting's own name.</param>
/// <param name="Location">Where in the file it is.</param>
public sealed record FarmDifference(string Farm, string Name, string Location, IReadOnlyList<FarmValue> Values)
{
    /// <summary>What it means and what to do about it, when there is more to say than that they differ.</summary>
    public string? Advice { get; init; }

    /// <summary>What a list of these is called.</summary>
    public static string Heading(int count) => $"{count} {(count == 1 ? "setting has" : "settings have")} different values";

    /// <summary>The hosts that agree, for each value in turn.</summary>
    public IReadOnlyList<(string Title, IReadOnlyList<FarmValue> Found)> ByValue() =>
        Values.GroupBy(v => v.Value).OrderBy(g => g.Key).Select(g => ($"Value {g.Key} on {string.Join(", ", g.Select(v => v.Host).Distinct())}", (IReadOnlyList<FarmValue>)g.ToList())).ToList();

    /// <summary>Which hosts agree with each other. Never the values themselves.</summary>
    public string Text => $"{Name} has {Values.Select(v => v.Value).Distinct().Count()} different values on web farm {Farm}: "
        + string.Join("; ", Values.GroupBy(v => v.Value).OrderBy(g => g.Key).Select(g => $"value {g.Key} on {string.Join(", ", g.Select(v => v.Host).Distinct())}")) + ".";
}

/// <param name="Value">Hosts with the same number have the same secret. 1 is what most of them have. Masked secrets can look alike when they aren't.</param>
public sealed record FarmValue(int Value, string Host, string FilePath, long CredentialId, string Masked, string Status, string GatheredAt)
{
    /// <summary>Which setting it is, when the difference is about several together.</summary>
    public string? Setting { get; init; }

    /// <summary>False for a key that ASP.NET makes itself: there is no credential to open then.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool HasCredential => CredentialId != 0;
}

/// <summary>Farms belong to the project: a new one starts without, and an exported one takes them along.</summary>
public sealed partial class CredentialStore
{
    private const string FarmsKey = "farms";

    public IReadOnlyList<Farm> Farms() => Meta(FarmsKey) is { } json ? JsonSerializer.Deserialize<List<Farm>>(json) ?? [] : [];

    private void SaveFarms(IEnumerable<Farm> farms) =>
        SetMeta(FarmsKey, JsonSerializer.Serialize(farms.Where(f => f.Hosts.Count > 1).OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)));

    private static List<Farm> Without(IEnumerable<Farm> farms, IReadOnlyCollection<string> hosts) =>
        farms.Select(f => f with { Hosts = f.Hosts.Except(hosts, StringComparer.OrdinalIgnoreCase).ToList() }).ToList();

    /// <summary>
    /// Puts hosts in one web farm, and returns its name. They leave the farm they were in. A farm of that name gets them added.
    /// Without a name they join the farm that some of them are already in, or a new one.
    /// </summary>
    public string LinkHosts(IReadOnlyCollection<string> hosts, string? name = null)
    {
        using var scope = Begin();
        var known = Query<string>("SELECT machine_name FROM hosts").ToDictionary(h => h, StringComparer.OrdinalIgnoreCase);
        if (hosts.FirstOrDefault(h => !known.ContainsKey(h.Trim())) is { } unknown) throw new ArgumentException($"No host '{Core.PlainText.OneLine(unknown)}' has been scanned yet.");
        var picked = hosts.Select(h => known[h.Trim()]).Distinct().ToList();
        var farms = Farms();
        name = CleanName(name);
        if (name.Length == 0)
        {
            var theirs = farms.Where(f => f.Hosts.Any(h => picked.Contains(h, StringComparer.OrdinalIgnoreCase))).ToList();
            name = theirs.Count == 1 ? theirs[0].Name : Enumerable.Range(1, farms.Count + 1).Select(n => $"Web farm {n}").First(n => !farms.Any(f => Same(f, n)));
        }
        var farm = farms.FirstOrDefault(f => Same(f, name)) ?? new Farm(name, []);
        var members = farm.Hosts.Concat(picked).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (members.Count < 2) throw new ArgumentException("A web farm needs at least two hosts.");
        SaveFarms([.. Without(farms, picked).Where(f => !Same(f, name)), farm with { Hosts = members }]);
        LinkMachineKeys(); // for all its hosts together now
        ApplyVerdicts();
        scope.Commit();
        return farm.Name;

        static bool Same(Farm f, string n) => f.Name.Equals(n, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Returns the name as it was saved.</summary>
    public string RenameFarm(string name, string? newName)
    {
        using var scope = Begin();
        var farms = Farms();
        var farm = farms.FirstOrDefault(f => f.Name.Equals(name.Trim(), StringComparison.OrdinalIgnoreCase)) ?? throw new KeyNotFoundException($"There is no web farm '{Core.PlainText.OneLine(name)}'.");
        var clean = CleanName(newName);
        if (clean.Length == 0) throw new ArgumentException("Enter a name for the web farm.");
        if (farms.Any(f => f != farm && f.Name.Equals(clean, StringComparison.OrdinalIgnoreCase))) throw new ArgumentException($"There already is a web farm '{clean}'.");
        SaveFarms(farms.Select(f => f == farm ? f with { Name = clean } : f));
        LinkMachineKeys(); // the name is in theirs
        scope.Commit();
        return clean;
    }

    /// <summary>Takes hosts out of their farms, and returns how many were in one. A farm with one host left is gone.</summary>
    public int UnlinkHosts(IReadOnlyCollection<string> hosts)
    {
        using var scope = Begin();
        var farms = Farms();
        var after = Without(farms, hosts.Select(h => h.Trim()).ToList());
        SaveFarms(after);
        LinkMachineKeys(); // for each host by itself again
        ApplyVerdicts();
        scope.Commit();
        return farms.Sum(f => f.Hosts.Count) - after.Sum(f => f.Hosts.Count);
    }

    private sealed record FarmSighting(string Host, string FilePath, string Location, string Name, long CredentialId, string GatheredAt, string Fingerprint, string Masked, string Status);

    /// <summary>The settings that hosts have now, going by the latest scan of each file.</summary>
    /// <param name="hosts">Null for all.</param>
    private List<FarmSighting> CurrentSightings(IReadOnlySet<string>? hosts = null)
    {
        // When a file was last read. A setting that wasn't there any more is gone.
        var read = Query<(string Host, string Path, string At)>("SELECT DISTINCT h.machine_name, f.path, b.gathered_at FROM files f JOIN bundles b ON b.id = f.bundle_id JOIN hosts h ON h.id = f.host_id")
            .Where(r => hosts?.Contains(r.Host) != false).GroupBy(r => (r.Host.ToLowerInvariant(), PathKey.Of(r.Path))).ToDictionary(g => g.Key, g => g.Select(r => r.At).Max(StringComparer.Ordinal)!);
        var none = ValueFingerprint(null); // found, but not readable
        return Query<(string Host, string FilePath, string Location, string Name, string Kind, long CredentialId, string GatheredAt, string Fingerprint, string Masked, string Status)>("""
                SELECT h.machine_name, f.file_path, f.location, f.name, f.kind, f.credential_id, f.gathered_at, c.value_fingerprint, c.masked, c.status
                FROM findings f JOIN hosts h ON h.id = f.host_id JOIN credentials c ON c.id = f.credential_id
                """)
            // A vault has one value for everyone, a whole login file isn't a setting, and each host and account should have an SSH key of its own.
            .Where(x => hosts?.Contains(x.Host) != false && x.Location != "file" && !IsSshKey(x.Kind, x.FilePath) && !KeyVaultCollector.IsVaultPath(x.FilePath))
            .Select(x => new FarmSighting(x.Host, x.FilePath, x.Location, x.Name, x.CredentialId, x.GatheredAt, x.Fingerprint, x.Masked, x.Status))
            .GroupBy(s => (Host: s.Host.ToLowerInvariant(), Path: PathKey.Of(s.FilePath), s.Location))
            .SelectMany(g =>
            {
                var latest = g.Select(s => s.GatheredAt).Max(StringComparer.Ordinal)!;
                return read.TryGetValue((g.Key.Host, g.Key.Path), out var at) && string.CompareOrdinal(at, latest) > 0 ? [] : g.Where(s => s.GatheredAt == latest).DistinctBy(s => s.CredentialId);
            })
            .Where(s => s.Fingerprint != none).ToList();
    }

    /// <summary>Every farm, with the settings whose secret isn't the same on all hosts that have it. A setting that a host doesn't have is no difference.</summary>
    public IReadOnlyList<FarmView> FarmViews()
    {
        var farms = Farms();
        if (farms.Count == 0) return [];
        var sightings = CurrentSightings(farms.SelectMany(f => f.Hosts).ToHashSet(StringComparer.OrdinalIgnoreCase));
        var sites = SiteKeys(farms.SelectMany(f => f.Hosts).ToHashSet(StringComparer.OrdinalIgnoreCase));
        return farms.Select(f => new FarmView(f.Name, f.Hosts, Differences(f, sightings, sites))).ToList();
    }

    private static List<FarmDifference> Differences(Farm farm, List<FarmSighting> all, List<HostSite> allSites)
    {
        var sightings = all.Where(s => farm.Hosts.Contains(s.Host, StringComparer.OrdinalIgnoreCase)).ToList();
        var sites = allSites.Where(s => farm.Hosts.Contains(s.Host, StringComparer.OrdinalIgnoreCase)).ToList();
        // Machine keys are compared by site, wherever the site gets them from. A key that no site uses doesn't matter.
        var known = sites.Select(s => s.Host).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. MachineKeyDifferences(farm, sites, sightings), .. SettingDifferences(farm, sightings.Where(s => !(known.Contains(s.Host) && IsMachineKey(s.Location))))];
    }

    private static List<FarmDifference> SettingDifferences(Farm farm, IEnumerable<FarmSighting> sightings) =>
        sightings.GroupBy(s => (File: PathKey.FileName(s.FilePath), s.Location))
            // The site can be in another folder on each host. When a host has several files of that name, only the same path is the same setting.
            .SelectMany(g => g.GroupBy(s => s.Host, StringComparer.OrdinalIgnoreCase).Any(h => h.Select(s => PathKey.Of(s.FilePath)).Distinct().Count() > 1)
                ? g.GroupBy(s => PathKey.Of(s.FilePath)).Select(p => p.ToList()) : [g.ToList()])
            .Where(setting => !setting.All(s => s.Status == CredentialStatus.FalsePositive))
            .Select(setting => (Setting: setting, Values: setting.GroupBy(s => s.Host, StringComparer.OrdinalIgnoreCase)
                .GroupBy(h => string.Join('|', h.Select(s => s.Fingerprint).Distinct().Order(StringComparer.Ordinal)))
                .OrderByDescending(v => v.Count()).ThenBy(v => v.Select(h => h.Key).Min(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase).ToList()))
            .Where(x => x.Values.Count > 1)
            .Select(x => new FarmDifference(farm.Name, x.Setting[0].Name, x.Setting[0].Location, x.Values
                .SelectMany((v, i) => v.SelectMany(h => h).Select(s => new FarmValue(i + 1, s.Host, s.FilePath, s.CredentialId, s.Masked, s.Status, s.GatheredAt)))
                .OrderBy(v => v.Host, StringComparer.OrdinalIgnoreCase).ThenBy(v => v.CredentialId).ToList()))
            .OrderBy(d => d.Name, StringComparer.OrdinalIgnoreCase).ThenBy(d => d.Values[0].FilePath, StringComparer.OrdinalIgnoreCase).ThenBy(d => d.Location, StringComparer.Ordinal).ToList();
}
