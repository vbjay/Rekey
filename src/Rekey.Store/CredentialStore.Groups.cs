namespace Rekey.Store;

/// <summary>Who is linked with whom at one moment: enough to put links back exactly as they were.</summary>
public sealed record LinkState(IReadOnlyDictionary<long, long?> GroupOf, IReadOnlyDictionary<long, string?> Labels, IReadOnlyDictionary<long, long> LinkRows);

public sealed partial class CredentialStore
{
    public const int MaxGroupNameLength = 200;

    /// <summary>Names a link group. A blank name goes back to the default (its first credential's name).</summary>
    public void RenameGroup(long groupId, string? name)
    {
        var members = GroupMembers(groupId);
        var label = string.IsNullOrWhiteSpace(name) ? Scalar<string>("SELECT display_name FROM credentials WHERE id = @id", new { id = members[0] }) : name.Trim();
        if (label!.Length > MaxGroupNameLength) throw new ArgumentException($"A group name can have at most {MaxGroupNameLength} characters.");
        Exec("UPDATE link_groups SET label = @label WHERE id = @groupId", new { label, groupId });
    }

    /// <summary>Unlinks every credential in a group. Returns their ids.</summary>
    public IReadOnlyList<long> DissolveGroup(long groupId)
    {
        var members = GroupMembers(groupId);
        Unlink(members);
        return members;
    }

    /// <summary>Links each proposal's credentials, all or nothing. Reuse reports are never linked.</summary>
    public void ApplyProposals(IReadOnlyCollection<LinkProposal> proposals)
    {
        if (proposals.Any(p => p.Method == "reuse")) throw new ArgumentException("Possible reuse is for review only. Link those credentials by hand if they are the same account.");
        using var scope = Begin();
        foreach (var p in proposals) LinkCore(p.CredentialIds, p.Method, p.Reason);
        ApplyVerdicts();
        scope.Commit();
    }

    /// <summary>Keeps lookups made from this machine, so later linking can use them.</summary>
    public void SaveLiveLookup(string name, IEnumerable<string> addresses)
    {
        foreach (var a in addresses)
            Exec("INSERT INTO dns_resolutions (name, address, source, resolved_at) VALUES (@name, @a, 'live', @t)", new { name, a, t = Now() });
    }

    /// <summary>What DNS answered the intake when a bundle from this computer arrived. Takes the place of the answer before it.</summary>
    public void SaveArrivalLookup(string machine, string name, IReadOnlyCollection<string> addresses, string? error)
    {
        if (name.Length == 0) return;
        using var scope = Begin();
        name = NormalizeName(name);
        var hostId = Scalar<long>("SELECT id FROM hosts WHERE machine_key = @key", new { key = machine.ToLowerInvariant() });
        Exec("DELETE FROM dns_resolutions WHERE source = 'intake' AND name = @name AND host_id = @hostId", new { name, hostId });
        foreach (var address in addresses.Count > 0 ? addresses : [null!])
            Exec("INSERT INTO dns_resolutions (name, address, error, source, host_id, resolved_at) VALUES (@name, @address, @error, 'intake', @hostId, @t)", new { name, address, error, hostId, t = Now() });
        scope.Commit();
    }

    /// <summary>The ids in a link group, lowest first. Throws when there is no such group.</summary>
    public IReadOnlyList<long> GroupMembers(long groupId)
    {
        var ids = Query<long>("SELECT id FROM credentials WHERE group_id = @groupId ORDER BY id", new { groupId }).ToList();
        return ids.Count > 0 ? ids : throw new KeyNotFoundException($"No linked group {groupId}.");
    }

    /// <summary>Sets the status of a whole group. Marking it rotated leaves its current value alone, unless every member is current.</summary>
    public IReadOnlyList<long> SetGroupStatus(long groupId, string status, string? note)
    {
        var members = GroupMembers(groupId);
        var old = members.Where(id => StatusOf(id).Status != CredentialStatus.Current).ToList();
        return SetStatus(CredentialStatus.Normalize(status) == CredentialStatus.Rotated && old.Count > 0 ? old : members, status, note, applyToLinkedGroup: false);
    }

    public LinkState GetLinkState() => new(
        Query<(long Id, long? GroupId)>("SELECT id, group_id FROM credentials").ToDictionary(x => x.Id, x => x.GroupId),
        Query<(long Id, string? Label)>("SELECT id, label FROM link_groups").ToDictionary(x => x.Id, x => x.Label),
        Query<(long Id, long GroupId)>("SELECT id, group_id FROM credential_links").ToDictionary(x => x.Id, x => x.GroupId));

    /// <summary>
    /// Undoes one linking change, given the state before and after it. Only what that change touched is put back;
    /// refuses if any of it has been changed again since.
    /// </summary>
    public void UndoLinkChange(LinkState before, LinkState after)
    {
        using var scope = Begin();
        var now = GetLinkState();
        var moved = after.GroupOf.Where(a => before.GroupOf.TryGetValue(a.Key, out var b) && b != a.Value).ToList();
        var renamed = after.Labels.Where(a => before.Labels.TryGetValue(a.Key, out var b) && b != a.Value).ToList();
        if (moved.Any(m => now.GroupOf.GetValueOrDefault(m.Key) != m.Value) || renamed.Any(r => now.Labels.GetValueOrDefault(r.Key) != r.Value))
            throw new InvalidOperationException("Can't undo: these links have been changed again since.");

        foreach (var (id, _) in moved) Exec("UPDATE credentials SET group_id = @group WHERE id = @id", new { group = before.GroupOf[id], id });
        foreach (var (id, _) in renamed) Exec("UPDATE link_groups SET label = @label WHERE id = @id", new { label = before.Labels[id], id });
        foreach (var (id, group) in after.LinkRows)
        {
            if (!before.LinkRows.TryGetValue(id, out var old)) Exec("DELETE FROM credential_links WHERE id = @id", new { id });
            else if (old != group) Exec("UPDATE credential_links SET group_id = @old WHERE id = @id", new { old, id });
        }
        ApplyVerdicts();
        scope.Commit();
    }
}
