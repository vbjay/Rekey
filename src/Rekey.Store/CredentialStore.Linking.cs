using Rekey.Core.Logging;
using System.Net;
using System.Text.Json;
using Rekey.Core.Detection;
using Rekey.Core.Models;
using Dapper;

namespace Rekey.Store;

/// <summary>
/// Linking: grouping credentials that are really the same account (for example "sa" on 10.0.0.5,1433 and on sql01.corp.local).
/// A credential belongs to at most one link group; status changes apply to the whole group by default.
/// </summary>
public sealed partial class CredentialStore
{
    /// <summary>Links credentials into one group (merging any groups they are already in). Returns the group id.</summary>
    public long Link(IReadOnlyCollection<long> credentialIds, string method, string? reason)
    {
        if (credentialIds.Count < 2) throw new ArgumentException("Give at least two credentials to link.");
        using var scope = Begin();
        var groupId = LinkCore(credentialIds, method, reason);
        ApplyVerdicts();
        scope.Commit();
        return groupId;
    }

    private long LinkCore(IReadOnlyCollection<long> credentialIds, string method, string? reason)
    {
        var now = Now();
        var existingGroups = new SortedSet<long>();
        foreach (var id in credentialIds)
        {
            StatusOf(id);
            if (Scalar<long?>("SELECT group_id FROM credentials WHERE id = @id", new { id }) is { } g) existingGroups.Add(g);
        }

        long target;
        if (existingGroups.Count == 0)
        {
            target = Scalar<long>(_dialect.InsertReturningId("link_groups", "label, created_at", "NULL, @now"), new { now });
        }
        else
        {
            target = existingGroups.Min;
            foreach (var other in existingGroups.Where(g => g != target)) // the emptied group's row stays, so a merge can be undone
            {
                Exec("UPDATE credentials SET group_id = @target WHERE group_id = @other", new { target, other });
                Exec("UPDATE credential_links SET group_id = @target WHERE group_id = @other", new { target, other });
            }
        }

        foreach (var id in credentialIds)
        {
            Exec("UPDATE credentials SET group_id = @target WHERE id = @id", new { target, id });
            Exec("INSERT INTO credential_links (group_id, credential_id, method, reason, created_at) VALUES (@target, @id, @method, @reason, @now)",
                new { target, id, method, reason, now });
        }

        if (Scalar<string?>("SELECT label FROM link_groups WHERE id = @target", new { target }) is null)
        {
            var label = Query<string>("SELECT display_name FROM credentials WHERE group_id = @target ORDER BY id", new { target }).FirstOrDefault();
            Exec("UPDATE link_groups SET label = @label WHERE id = @target", new { label, target });
        }
        return target;
    }

    /// <summary>Takes a credential out of its link group. A group left with one member is dissolved.</summary>
    public void Unlink(long credentialId) => Unlink([credentialId]);

    /// <summary>Takes credentials out of their link groups, all or nothing.</summary>
    public void Unlink(IReadOnlyCollection<long> credentialIds)
    {
        using var scope = Begin();
        foreach (var id in credentialIds) UnlinkCore(id);
        ApplyVerdicts();
        scope.Commit();
    }

    private void UnlinkCore(long credentialId)
    {
        StatusOf(credentialId);
        var group = Scalar<long?>("SELECT group_id FROM credentials WHERE id = @credentialId", new { credentialId });
        if (group is null) return;
        Exec("UPDATE credentials SET group_id = NULL WHERE id = @credentialId", new { credentialId });
        Exec("INSERT INTO credential_links (group_id, credential_id, method, reason, created_at) VALUES (@group, @credentialId, 'unlink', 'removed from group', @now)",
            new { group, credentialId, now = Now() });
        if (Scalar<long>("SELECT count(*) FROM credentials WHERE group_id = @group", new { group }) <= 1)
            Exec("UPDATE credentials SET group_id = NULL WHERE group_id = @group", new { group });
    }

    public IReadOnlyList<LinkRow> LinksFor(long groupId) =>
        Query<(long GroupId, long CredentialId, string Method, string? Reason, string CreatedAt)>(
                "SELECT group_id, credential_id, method, reason, created_at FROM credential_links WHERE group_id = @groupId ORDER BY id", new { groupId })
            .Select(x => new LinkRow(x.GroupId, x.CredentialId, x.Method, x.Reason, x.CreatedAt)).ToList();

    public IReadOnlyList<(long GroupId, string? Label, int Members, string Statuses)> ListGroups()
    {
        var labels = Query<(long Id, string? Label)>("SELECT id, label FROM link_groups").ToDictionary(x => x.Id, x => x.Label);
        return Query<(long GroupId, string Status)>("SELECT group_id, status FROM credentials WHERE group_id IS NOT NULL")
            .GroupBy(x => x.GroupId)
            .Where(g => g.Count() > 1)
            .OrderBy(g => g.Key)
            .Select(g => (g.Key, labels.GetValueOrDefault(g.Key), g.Count(), string.Join(",", g.Select(x => x.Status).Distinct().OrderBy(x => x))))
            .ToList();
    }

    // ---------------------------------------------------------------- DNS suffixes and aliases

    public void AddDnsSuffix(string suffix)
    {
        var s = NormalizeName(suffix);
        if (s.Length == 0) throw new ArgumentException("Suffix is empty.");
        if (Scalar<long>("SELECT count(*) FROM dns_suffixes WHERE suffix = @s", new { s }) == 0)
            Exec("INSERT INTO dns_suffixes (suffix, added_at) VALUES (@s, @t)", new { s, t = Now() });
    }

    public bool RemoveDnsSuffix(string suffix) => Exec("DELETE FROM dns_suffixes WHERE suffix = @s", new { s = NormalizeName(suffix) }) > 0;

    public IReadOnlyList<string> ListDnsSuffixes() => Query<string>("SELECT suffix FROM dns_suffixes ORDER BY suffix").ToList();

    /// <summary>Records that a name points at an address, or at another name (for names DNS cannot answer, old records, hosts files...).</summary>
    public void AddAlias(string name, string target)
    {
        var n = NormalizeName(name);
        if (n.Length == 0) throw new ArgumentException("Enter the alias's name.");
        if (NormalizeName(target).Length == 0) throw new ArgumentException("Enter the IP address or other name the alias stands for.");
        var address = IPAddress.TryParse(target.Trim(), out var ip) ? ip.ToString() : "name:" + NormalizeName(target);
        Exec("INSERT INTO dns_resolutions (name, address, source, resolved_at) VALUES (@n, @address, 'manual', @t)", new { n, address, t = Now() });
    }

    public bool RemoveAlias(string name) => Exec("DELETE FROM dns_resolutions WHERE name = @n AND source = 'manual'", new { n = NormalizeName(name) }) > 0;

    public IReadOnlyList<(string Name, string? Address, string? Error, string Source, string? Host)> ListResolutions() =>
        Query<(string Name, string? Address, string? Error, string Source, string? Host)>("""
            SELECT DISTINCT d.name, d.address, d.error, d.source, h.machine_name
            FROM dns_resolutions d LEFT JOIN hosts h ON h.id = d.host_id
            """)
            .OrderBy(x => x.Name).ThenBy(x => x.Source).ThenBy(x => x.Address)
            .ToList();

    private static string NormalizeName(string s) => s.Trim().Trim('.').ToLowerInvariant();

    // ---------------------------------------------------------------- link by DNS

    private sealed record EndpointCred(long Id, string Host, int? Port, string? Instance, string Login, bool IsLocal, IReadOnlyList<long> SeenOnHosts, long? GroupId, string ValueFingerprint);

    /// <summary>
    /// Links credentials that reach the same login on the same server, however the server was written:
    /// IP vs DNS name, short name vs FQDN (using DNS suffixes), "." / localhost vs the machine's own name.
    /// Addresses come from (1) manual aliases, (2) lookups the gatherer made on each machine, (3) the gathered machines'
    /// own names and IPs, and optionally (4) live lookups from where rekey runs.
    /// </summary>
    public async Task<IReadOnlyList<LinkProposal>> LinkByDnsAsync(DnsLinkOptions options, CancellationToken ct = default) =>
        await Spans.RunAsync("link by DNS", async span =>
        {
            var found = await LinkByDnsCoreAsync(options, ct);
            span.With("DryRun", options.DryRun).With("Proposals", found.Count);
            return found;
        });

    private async Task<IReadOnlyList<LinkProposal>> LinkByDnsCoreAsync(DnsLinkOptions options, CancellationToken ct)
    {
        var creds = LoadEndpointCredentials();
        if (creds.Count < 2) return [];

        var suffixes = ListDnsSuffixes().Concat(options.ExtraSuffixes.Select(NormalizeName)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hostSuffixes = new Dictionary<long, List<string>>();
        var hostAddresses = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in ListHosts())
        {
            var sfx = JsonSerializer.Deserialize<List<string>>(h.DnsSuffixes) ?? [];
            hostSuffixes[h.Id] = sfx;
            foreach (var s in sfx) suffixes.Add(s);
            var ips = (JsonSerializer.Deserialize<List<string>>(h.IpAddresses) ?? []).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var name in new[] { h.MachineName, h.Fqdn }.Where(n => !string.IsNullOrEmpty(n)))
                Add(hostAddresses, NormalizeName(name!), ips);
        }

        // name -> addresses, from manual aliases and gatherer lookups.
        var resolved = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var nameAliases = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, address, _, _, _) in ListResolutions())
        {
            if (address is null) continue;
            if (address.StartsWith("name:", StringComparison.Ordinal)) Add(nameAliases, name, [address[5..]]);
            else Add(resolved, name, [address]);
        }
        foreach (var (name, ips) in hostAddresses) Add(resolved, name, ips);

        // Every spelling of each name: short <-> FQDN via the known suffixes, plus manual name aliases.
        IEnumerable<string> Spellings(string host)
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { host };
            if (!host.Contains('.')) foreach (var s in suffixes) set.Add($"{host}.{s}");
            foreach (var s in suffixes)
                if (host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase)) set.Add(host[..^(s.Length + 1)]);
            foreach (var n in set.ToList())
                if (nameAliases.TryGetValue(n, out var targets))
                    foreach (var t in targets) { set.Add(t); if (!t.Contains('.')) foreach (var s in suffixes) set.Add($"{t}.{s}"); }
            return set;
        }

        if (options.LiveResolver is not null)
        {
            var names = creds.Where(c => !IPAddress.TryParse(c.Host, out _)).SelectMany(c => Spellings(c.Host))
                .Where(n => n.Contains('.') || !resolved.ContainsKey(n)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var name in names)
            {
                ct.ThrowIfCancellationRequested();
                IReadOnlyList<string> addrs;
                try { addrs = await options.LiveResolver(name, ct); }
                catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OperationCanceledException) { addrs = []; }
                if (addrs.Count == 0) continue;
                Add(resolved, name, addrs);
                if (!options.DryRun)
                    foreach (var a in addrs)
                        Exec("INSERT INTO dns_resolutions (name, address, source, resolved_at) VALUES (@name, @a, 'live', @t)", new { name, a, t = Now() });
            }
        }

        // Identity keys: "name|fqdn|port|login" for each spelling and "ip|addr|port|login" for each address.
        var keyToCreds = new Dictionary<string, List<long>>();
        var keyReason = new Dictionary<string, string>();
        foreach (var c in creds)
        {
            var target = c.Instance is not null ? $"inst:{c.Instance}" : $"port:{c.Port?.ToString() ?? "?"}";
            var keys = new Dictionary<string, string>();
            var spellings = IPAddress.TryParse(c.Host, out var hostIp) ? [hostIp.ToString()] : Spellings(c.Host).ToList();
            foreach (var s in spellings)
            {
                keys[$"name|{s}|{target}|{c.Login}"] = $"{s} is the same name";
                if (IPAddress.TryParse(s, out var ip)) keys[$"ip|{ip}|{target}|{c.Login}"] = $"address {ip}";
                if (resolved.TryGetValue(s, out var addrs))
                    foreach (var a in addrs) keys[$"ip|{a}|{target}|{c.Login}"] = $"{s} resolves to {a}";
            }
            foreach (var (k, why) in keys)
            {
                if (!keyToCreds.TryGetValue(k, out var list)) keyToCreds[k] = list = [];
                list.Add(c.Id);
                keyReason.TryAdd(k, why);
            }
        }

        // Union-find over shared keys.
        var parent = creds.ToDictionary(c => c.Id, c => c.Id);
        long Find(long x) { while (parent[x] != x) x = parent[x] = parent[parent[x]]; return x; }
        var reasons = new Dictionary<(long, long), string>();
        foreach (var (k, ids) in keyToCreds.Where(kv => kv.Value.Distinct().Count() > 1))
        {
            var distinct = ids.Distinct().ToList();
            for (var i = 1; i < distinct.Count; i++)
            {
                var a = Find(distinct[0]); var b = Find(distinct[i]);
                if (a != b) parent[b] = a;
            }
            var parts = k.Split('|');
            reasons.TryAdd((distinct.Min(), distinct.Max()), $"{keyReason[k]}, {parts[2].Replace("port:", "port ").Replace("inst:", "instance ")}, login {parts[3]}");
        }

        var byId = creds.ToDictionary(c => c.Id);
        var proposals = new List<LinkProposal>();
        foreach (var component in creds.GroupBy(c => Find(c.Id)).Where(g => g.Count() > 1))
        {
            var ids = component.Select(c => c.Id).OrderBy(x => x).ToList();
            var groups = ids.Select(id => byId[id].GroupId).Distinct().ToList();
            var already = groups.Count == 1 && groups[0] is not null;
            var why = string.Join("; ", reasons.Where(r => ids.Contains(r.Key.Item1) && ids.Contains(r.Key.Item2)).Select(r => r.Value).Distinct().Take(4));
            proposals.Add(new LinkProposal(ids, "dns", why, already, ids.Select(id => byId[id].ValueFingerprint).Distinct().Count() > 1));
        }

        if (!options.DryRun)
        {
            using var scope = Begin();
            foreach (var p in proposals.Where(p => !p.AlreadyLinked && (options.LinkDifferentSecrets || !p.SecretsDiffer))) LinkCore(p.CredentialIds.ToList(), p.Method, p.Reason);
            ApplyVerdicts();
            scope.Commit();
        }
        return proposals;
    }

    /// <summary>
    /// Links credentials that hold the same secret and also share some context: the same login, the same server, or the same setting name.
    /// An equal value alone is only reported, as possible reuse. Different logins are never linked.
    /// </summary>
    public IReadOnlyList<LinkProposal> LinkBySecret(bool dryRun) =>
        Spans.Run("link by same secret", span =>
        {
            var found = LinkBySecretCore(dryRun);
            span.With("DryRun", dryRun).With("Proposals", found.Count);
            return found;
        });

    private IReadOnlyList<LinkProposal> LinkBySecretCore(bool dryRun)
    {
        var rows = ListCredentials().Where(c => c.Kind is not (nameof(CredentialKind.ProtectedConfigSection) or nameof(CredentialKind.VaultReference))).ToList();
        var names = Query<(long CredentialId, string Name, string Location)>("SELECT DISTINCT credential_id, name, location FROM findings")
            .GroupBy(x => x.CredentialId).ToDictionary(g => g.Key, g => g.Select(x => SettingIdentity.Parts(x.Name, x.Location)).ToList());
        string? SameName(CredentialRow a, CredentialRow b) =>
            names.GetValueOrDefault(a.Id, []).Any(x => names.GetValueOrDefault(b.Id, []).Any(y => SettingIdentity.SameName(x, y))) ? $"setting name {a.Name}" : null;
        var proposals = new List<LinkProposal>();
        foreach (var g in rows.GroupBy(r => r.ValueFingerprint).Where(g => g.Count() > 1))
        {
            var clusters = g.OrderBy(r => r.Id).Select(r => (Members: new List<CredentialRow> { r }, Why: new SortedSet<string>(StringComparer.Ordinal))).ToList();
            // Strongest evidence first, so a row without a login joins the right account.
            foreach (var evidence in new Func<CredentialRow, CredentialRow, string?>[] { SameLogin, SameServer, SameName })
                for (var a = 0; a < clusters.Count; a++)
                    for (var b = a + 1; b < clusters.Count; b++)
                    {
                        var (x, y) = (clusters[a], clusters[b]);
                        if (x.Members.Concat(y.Members).Select(m => m.EndpointLogin).Where(l => !string.IsNullOrEmpty(l)).Distinct().Count() > 1) continue;
                        if (x.Members.SelectMany(m => y.Members.Select(n => evidence(m, n))).FirstOrDefault(w => w is not null) is not { } why) continue;
                        x.Members.AddRange(y.Members);
                        x.Why.UnionWith(y.Why);
                        x.Why.Add(why);
                        clusters.RemoveAt(b);
                        b = a; // the bigger cluster may now match one it didn't before
                    }

            foreach (var (members, why) in clusters.Where(c => c.Members.Count > 1))
            {
                var groups = members.Select(r => r.GroupId).Distinct().ToList();
                proposals.Add(new LinkProposal(members.Select(r => r.Id).Order().ToList(), "same-secret", $"same secret value, {string.Join(", ", why)}",
                    groups.Count == 1 && groups[0] is not null));
            }
            // Links people made, or made by DNS, count too: nothing is left to review when everything is in one group.
            if (clusters.Count > 1 && !(g.All(r => r.GroupId is not null) && g.Select(r => r.GroupId).Distinct().Count() == 1))
                proposals.Add(new LinkProposal(g.Select(r => r.Id).Order().ToList(), "reuse",
                    g.Select(r => r.EndpointLogin).Where(l => !string.IsNullOrEmpty(l)).Distinct().Count() > 1
                        ? $"same secret used by different logins ({string.Join(", ", g.Select(r => string.IsNullOrEmpty(r.EndpointLogin) ? "(none)" : r.EndpointLogin).Distinct())}): not linked, rotate each"
                        : "same value, but no login, server or setting name in common: not linked, possible reuse to review", true));
        }

        if (!dryRun)
        {
            using var scope = Begin();
            foreach (var p in proposals.Where(p => !p.AlreadyLinked && p.Method == "same-secret")) LinkCore(p.CredentialIds.ToList(), p.Method, p.Reason);
            ApplyVerdicts();
            scope.Commit();
        }
        return proposals;
    }

    /// <summary>
    /// Finds the same setting on different hosts, in a web farm or not, whatever its value: the same place in the same file. In a web farm, or when its name says
    /// what it is (not just "Password"), the folder may differ. A login or server that differs means another account; servers under several names are for <see cref="LinkByDnsAsync"/>.
    /// Without <paramref name="differentSecrets"/>, those with different secrets are only proposed.
    /// </summary>
    public IReadOnlyList<LinkProposal> LinkBySetting(bool dryRun, bool differentSecrets = false) =>
        Spans.Run("link by same setting", span =>
        {
            var found = LinkBySettingCore(dryRun, differentSecrets);
            span.With("DryRun", dryRun).With("Proposals", found.Count);
            return found;
        });

    private List<LinkProposal> LinkBySettingCore(bool dryRun, bool differentSecrets)
    {
        var rows = ListCredentials().Where(c => c.Kind is not (nameof(CredentialKind.ProtectedConfigSection) or nameof(CredentialKind.VaultReference))).ToDictionary(c => c.Id); // without the new values of rotated ones
        var farmOf = Farms().SelectMany(f => f.Hosts.Select(h => (Host: h.ToLowerInvariant(), f.Name))).DistinctBy(x => x.Host).ToDictionary(x => x.Host, x => x.Name);
        var clusters = new List<(List<long> Ids, SortedSet<string> Why)>();
        foreach (var g in CurrentSightings().Where(s => rows.ContainsKey(s.CredentialId)).GroupBy(s => (File: PathKey.FileName(s.FilePath), s.Location)))
        {
            var generic = SettingIdentity.IsGeneric(SettingIdentity.Parts(g.First().Name, g.Key.Location));
            var seen = g.ToList();
            for (var i = 0; i < seen.Count; i++)
                for (var j = i + 1; j < seen.Count; j++)
                {
                    var (a, b) = (seen[i], seen[j]);
                    var (hostA, hostB) = (a.Host.ToLowerInvariant(), b.Host.ToLowerInvariant());
                    if (a.CredentialId == b.CredentialId || hostA == hostB) continue;
                    var samePath = PathKey.Of(a.FilePath) == PathKey.Of(b.FilePath);
                    var farm = farmOf.TryGetValue(hostA, out var f) && farmOf.GetValueOrDefault(hostB) == f ? f : null;
                    if (!samePath && farm is null && generic) continue;
                    Join(a.CredentialId, b.CredentialId, $"{a.Name} in {(samePath ? a.FilePath : g.Key.File)}{(farm is null ? "" : $" on web farm {farm}")}");
                }
        }

        var proposals = clusters.Select(c =>
        {
            var groups = c.Ids.Select(id => rows[id].GroupId).Distinct().ToList();
            return new LinkProposal(c.Ids.Order().ToList(), "setting", $"same setting: {string.Join("; ", c.Why.Take(4))}", groups.Count == 1 && groups[0] is not null,
                c.Ids.Select(id => rows[id].ValueFingerprint).Distinct().Count() > 1);
        }).OrderBy(p => p.CredentialIds[0]).ToList();
        if (!dryRun)
        {
            using var scope = Begin();
            foreach (var p in proposals.Where(p => !p.AlreadyLinked && (differentSecrets || !p.SecretsDiffer))) LinkCore(p.CredentialIds, p.Method, p.Reason);
            ApplyVerdicts();
            scope.Commit();
        }
        return proposals;

        void Join(long a, long b, string why)
        {
            var (x, y) = (clusters.FindIndex(c => c.Ids.Contains(a)), clusters.FindIndex(c => c.Ids.Contains(b)));
            if (x >= 0 && x == y) { clusters[x].Why.Add(why); return; }
            var left = x >= 0 ? clusters[x] : (Ids: [a], Why: new SortedSet<string>(StringComparer.Ordinal));
            var right = y >= 0 ? clusters[y] : (Ids: [b], Why: new SortedSet<string>(StringComparer.Ordinal));
            var all = left.Ids.Concat(right.Ids).Select(id => rows[id]).ToList();
            if (Several(all.Select(r => r.EndpointLogin)) || Several(all.Select(r => r.EndpointHost == "(unspecified)" ? null : r.EndpointHost))
                || Several(all.Select(r => r.EndpointPort?.ToString())) || Several(all.Select(r => r.EndpointInstance))) return;
            foreach (var i in new[] { x, y }.Where(i => i >= 0).OrderDescending()) clusters.RemoveAt(i);
            clusters.Add(([.. left.Ids, .. right.Ids], [.. left.Why, .. right.Why, why]));
        }

        static bool Several(IEnumerable<string?> values) => values.Where(v => !string.IsNullOrEmpty(v)).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1;
    }

    private static string? SameLogin(CredentialRow a, CredentialRow b) =>
        !string.IsNullOrEmpty(a.EndpointLogin) && a.EndpointLogin == b.EndpointLogin ? $"login {a.EndpointLogin}" : null;

    private static string? SameServer(CredentialRow a, CredentialRow b) =>
        a.EndpointHost is { } h && h != "(unspecified)" && h == b.EndpointHost ? $"server {h}" : null;

    private List<EndpointCred> LoadEndpointCredentials()
    {
        var hostsByCred = Query<(long CredentialId, long HostId)>("SELECT credential_id, host_id FROM findings")
            .GroupBy(x => x.CredentialId).ToDictionary(g => g.Key, g => (IReadOnlyList<long>)g.Select(x => x.HostId).Distinct().ToList());
        return Query<(long Id, string Host, long? Port, string? Instance, string Login, long IsLocal, long? GroupId, string ValueFingerprint)>($"""
                SELECT id, endpoint_host, endpoint_port, endpoint_instance, endpoint_login, endpoint_is_local, group_id, value_fingerprint
                FROM credentials c
                WHERE endpoint_host IS NOT NULL AND endpoint_host <> '(unspecified)' AND endpoint_login IS NOT NULL AND NOT {IsReplacement}
                """)
            .Select(r => new EndpointCred(r.Id, NormalizeName(r.Host), (int?)r.Port, r.Instance, r.Login, r.IsLocal != 0,
                hostsByCred.GetValueOrDefault(r.Id) ?? [], r.GroupId, r.ValueFingerprint))
            .ToList();
    }

    private static void Add(Dictionary<string, HashSet<string>> map, string key, IEnumerable<string> values)
    {
        if (!map.TryGetValue(key, out var set)) map[key] = set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var v in values) set.Add(v);
    }
}
