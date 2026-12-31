using Rekey.Core.Logging;
using System.Text.Json.Nodes;
using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>A credential as the viewers show it: everything except the secret value.</summary>
public sealed record CredentialView(long Id, string Kind, string Name, string DisplayName, string Masked, string? Service, string? EndpointHost,
    int? EndpointPort, string? EndpointInstance, string? EndpointLogin, string Status, string? StatusNote, string? RotatedAt, long? GroupId,
    string Confidence, string FirstSeen, string LastSeen, int Occurrences, int HostCount, string Hosts)
{
    public string Endpoint => EndpointHost is null ? ""
        : $"{Service ?? "?"} {EndpointHost}{(EndpointInstance is null ? "" : "\\" + EndpointInstance)}{(EndpointPort is null ? "" : "," + EndpointPort)}  login {EndpointLogin ?? "(none)"}";

    public static CredentialView From(CredentialRow c) => new(c.Id, c.Kind, c.Name, c.DisplayName, c.Masked, c.Service, c.EndpointHost, c.EndpointPort,
        c.EndpointInstance, c.EndpointLogin, c.Status, c.StatusNote, c.RotatedAt, c.GroupId, c.Confidence, c.FirstSeen, c.LastSeen, c.Occurrences,
        c.HostCount, c.Hosts);
}

public sealed record MemberView(CredentialView Credential, string LinkedBy);

public sealed record CredentialDetail(CredentialView Credential, bool Readable, IReadOnlyList<FindingRow> Findings,
    IReadOnlyList<HistoryRow> History, IReadOnlyList<MemberView> Members,
    IReadOnlyList<ValueChange> Changes, IReadOnlyList<CredentialView> SameValue, IReadOnlyList<FarmDifference> Differences, MachineKeyUse? MachineKey = null, SshKeyUse? SshKey = null, string? Exposure = null, VaultView? Vault = null)
{
    /// <summary>What the viewers say in place of a secret's length when there is none.</summary>
    public string? NoSecret => Readable ? null : Credential.Kind == nameof(Rekey.Core.Models.CredentialKind.VaultReference) ? "(it is in a vault, which Rekey doesn't read)" : "(it could not be read)";
}

public sealed record GroupView(long GroupId, string? Label, string Statuses, IReadOnlyList<CredentialView> Members, IReadOnlyList<string> Reasons);

public sealed record BundleView(string BundleId, string GatheredAt, string? SourceFile, JsonNode? Metadata);

public sealed record ResolutionView(string Name, string? Address, string? Error, string Source, string? Host);

public sealed record ProposalView(string Result, string Method, string Reason, IReadOnlyList<long> CredentialIds, string Credentials, string? Warning = null)
{
    /// <summary>What "Check all" may check. One with a warning has to be checked by itself.</summary>
    public bool CanCheckAll => CanApply && Warning is null;

    /// <summary>Reuse reports and existing links can't be applied.</summary>
    public bool CanApply => Result == "would link";
}

public sealed record SummaryView(int Credentials, int NeedsRotation, int Rotated, int Hosts, int Bundles, int Groups, string Provider, string Database, string Project);

/// <summary>
/// What the viewers do with the findings database, in one place: the API has one of these for each viewer window. One call at a time.
/// Nothing here returns a secret value: they are only ever shown masked.
/// </summary>
/// <param name="who">The viewer, for the log.</param>
/// <param name="project">The project the window already shows, when the API started again since. Null: the present one.</param>
public sealed partial class FindingsViewer(CredentialStore store, Serilog.ILogger? audit = null, string? inbox = null, string who = "the viewer", string? project = null, IGatherers? gatherers = null, IVaults? vaults = null) : IFindings, IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);

    public static IReadOnlyList<string> Statuses => CredentialStatus.All;
    /// <summary>Those a person can set.</summary>
    public static IReadOnlyList<string> SettableStatuses => CredentialStatus.Settable;

    /// <summary>Asked again on every refresh.</summary>
    private static readonly HashSet<string> Reads = [nameof(SummaryAsync), nameof(CredentialsAsync), nameof(DetailAsync), nameof(VaultsAsync), nameof(VaultAccessAsync), nameof(VaultSignInAsync), nameof(GroupsAsync), nameof(GroupNamesAsync), nameof(HostsAsync), nameof(FarmsAsync), nameof(AllowedHostsAsync), nameof(GathererFoldersAsync), nameof(GathererAnalyzersAsync),
        nameof(BundlesAsync), nameof(SuffixesAsync), nameof(ResolutionsAsync), nameof(ProjectHasDataAsync), nameof(ProjectFilesAsync), nameof(WarningsAsync), nameof(HostWarningsAsync), nameof(AffectedHostsAsync), nameof(SetupChoicesAsync), nameof(QueueAsync), nameof(WatchQueueAsync)];

    /// <param name="call">As in the API: without Async.</param>
    public static bool IsRead(string call) => Reads.Contains(call + "Async");

    /// <summary>What a read-only viewer may ask for as well: it is no part of a refresh, but changes nothing, contacts nobody and gives out no upload token or project.</summary>
    private static readonly HashSet<string> AlsoReadOnly = [nameof(GathererAsync), nameof(PlanRemediationAsync), nameof(PreviewBySecretAsync), nameof(PreviewBySettingAsync)];

    /// <summary>Whether a read-only viewer may do it. What is new here is refused until it is on one of the two lists. Looking into a vault is on neither, and whose sign-in that uses isn't told: it is of no use to someone who may not look.</summary>
    public static bool IsReadOnly(string call) => call + "Async" != nameof(VaultSignInAsync) && (IsRead(call) || AlsoReadOnly.Contains(call + "Async"));

    private readonly Dictionary<long, DateTime> _lookedAt = [];

    /// <summary>For an entry that says who did what, for reading back later. Names of credentials are in it, values and notes never.</summary>
    /// <param name="ids">The credentials it is about. Only inside <see cref="Run{T}(Func{Task{T}}, string)"/>, because their names are looked up.</param>
    private Serilog.ILogger? Audit(IEnumerable<long>? ids = null, [System.Runtime.CompilerServices.CallerMemberName] string name = "")
    {
        var log = audit?.Audit(name.Replace("Async", "")).ForContext("Viewer", who);
        return log is null || ids is null ? log : log.ForContext("Credentials", store.CredentialNames(ids.Take(500)).Select(c => $"#{c.Key} {c.Value}").ToArray());
    }

    private async Task<T> Run<T>(Func<Task<T>> f, [System.Runtime.CompilerServices.CallerMemberName] string name = "")
    {
        var step = "viewer: " + name.Replace("Async", "");
        using var span = Reads.Contains(name) ? Spans.Read(step) : Spans.Start(step);
        var waited = System.Diagnostics.Stopwatch.StartNew();
        await _gate.WaitAsync();
        span.With("WaitedMs", waited.ElapsedMilliseconds);
        try { return await f(); }
        catch (Exception ex)
        {
            span.Fail(ex);
            if (!Reads.Contains(name)) Audit(name: name)?.ForContext("Outcome", "Failed").Warning("{Viewer} tried {Call}, but it didn't work ({ErrorType})", who, name.Replace("Async", ""), ex.GetType().Name);
            throw;
        }
        finally { _gate.Release(); }
    }

    private Task<T> Run<T>(Func<T> f, [System.Runtime.CompilerServices.CallerMemberName] string name = "") => Run(() => Task.FromResult(f()), name);

    /// <summary>What a person should look at. Held uploads are missing when the viewer doesn't know the inbox.</summary>
    public async Task<WarningList> WarningsAsync()
    {
        var (total, held) = inbox is null ? (0, []) : await Task.Run(() => HeldUploads.Read(inbox));
        var stored = await Run(() => store.Warnings());
        return WarningList.From([.. held.Select(h => new HeldUploadWarning(h)), .. stored], total - held.Count);
    }

    /// <summary>The same for one host, with more of what a scan couldn't read.</summary>
    public async Task<WarningList> HostWarningsAsync(string machine)
    {
        var held = inbox is null ? [] : (await Task.Run(() => HeldUploads.Read(inbox))).Item2;
        var stored = await Run(() => store.Warnings(mostErrors: 200));
        return WarningList.From([.. held.Select(h => new HeldUploadWarning(h)).Concat(stored).Where(w => w.IsAbout(machine))]);
    }

    /// <summary>Only reads the inbox, so it doesn't wait for the database.</summary>
    public Task<QueueStatus> QueueAsync() => Task.Run(() => QueueStatus.Read(inbox));
    public IAsyncEnumerable<QueueStatus> WatchQueueAsync(CancellationToken ct) => QueueStatus.WatchAsync(inbox, ct);

    /// <summary>Closes a warning. For an upload that wasn't loaded this deletes the bundle; ask <see cref="ViewerWarning.AskBeforeClosing"/> first.</summary>
    public async Task<bool> CloseWarningAsync(ViewerWarning warning)
    {
        var w = warning;
        if (!w.CanClose) throw new ArgumentException("This warning can't be closed.");
        if (w is HeldUploadWarning { Upload: var u })
        {
            using var step = Spans.Start("delete held upload").With("File", u.File);
            await Task.Run(() => HeldUploads.Delete(inbox ?? throw new InvalidOperationException("This viewer doesn't know the inbox."), u));
            Audit()?.Warning("deleted {File}, which was not loaded (from {Host}; {Reason})", u.File, u.Host ?? "unknown host", u.Reason);
            return true;
        }
        await Run(() => { store.CloseWarning(w); return true; });
        Audit()?.Information("warning {Warning} closed", w.Key);
        return true;
    }

    public Task<SummaryView> SummaryAsync() => Run(() =>
    {
        FollowProject();
        var s = store.Summary();
        return new SummaryView(s.Credentials, s.NeedsRotation, s.Rotated, s.Hosts, s.Bundles, s.Groups, store.Provider.ToString(), store.DatabasePath, store.ProjectName);
    });

    public Task<IReadOnlyList<CredentialView>> CredentialsAsync(CredentialFilter? filter = null) =>
        Run<IReadOnlyList<CredentialView>>(() => store.ListCredentials(filter).Select(CredentialView.From).ToList());

    public Task<CredentialDetail> DetailAsync(long id) => Run(() =>
    {
        var c = store.GetCredential(id);
        // The viewer asks again every few seconds while a credential is open.
        if (!_lookedAt.TryGetValue(id, out var last) || DateTime.UtcNow - last > TimeSpan.FromHours(1))
        {
            _lookedAt[id] = DateTime.UtcNow;
            Audit([id])?.Information("{Viewer} opened credential #{CredentialId} {Name}", who, id, c.DisplayName);
        }
        var members = new List<MemberView>();
        if (c.GroupId is { } g)
        {
            var reasons = store.LinksFor(g).GroupBy(l => l.CredentialId)
                .ToDictionary(x => x.Key, x => string.Join("; ", x.Select(l => $"{l.Method}: {l.Reason}").Distinct()));
            members = store.ListCredentials(new CredentialFilter { GroupId = g }).Where(m => m.Id != id)
                .Select(m => new MemberView(CredentialView.From(m), reasons.GetValueOrDefault(m.Id, ""))).ToList();
        }
        // Same value but not linked: possible reuse, for a person to judge.
        var sameValue = c.SecretHash is null ? [] : store.ListCredentials(new() { Replacements = true })
            .Where(o => o.Id != id && o.ValueFingerprint == c.ValueFingerprint && (o.GroupId is null || o.GroupId != c.GroupId)).Select(CredentialView.From).ToList();
        return new CredentialDetail(CredentialView.From(c), c.SecretHash is not null, store.FindingsFor(id), store.HistoryFor(id), members, store.ValueChangesFor(id), sameValue,
            store.FarmViews().SelectMany(f => f.Differences).Where(d => d.Values.Any(v => v.CredentialId == id)).ToList(), store.MachineKeyUseOf(id), store.SshKeyUseOf(id), store.ExposureOf(id), store.VaultOf(id));
    });

    public Task<IReadOnlyList<long>> SetStatusAsync(IReadOnlyCollection<long> ids, string status, string? note, bool wholeGroup) => Run(() =>
    {
        CheckProject();
        var changed = store.SetStatus(ids, status, string.IsNullOrWhiteSpace(note) ? null : note.Trim(), wholeGroup);
        Audit(changed)?.Information("status {Status} set on {CredentialIds}", CredentialStatus.Normalize(status), changed);
        return changed;
    });

    public Task<RemediationPlan> PlanRemediationAsync(IReadOnlyCollection<long> ids, bool wholeGroup) => Run(() =>
    {
        var plan = store.PlanRemediation(ids, wholeGroup);
        Audit(ids)?.Debug("remediation of {CredentialIds} looked at", ids);
        return plan;
    });

    public Task<bool> CheckRemediationAsync(IReadOnlyList<RemediationEntry> entries) => Run(() => { CheckProject(); store.CheckRemediation(entries); return true; });

    /// <summary>One script for each host (see <see cref="CredentialStore.MakeRemediation"/>). The new values are not kept.</summary>
    public Task<IReadOnlyList<RemediationScript>> MakeRemediationAsync(IReadOnlyList<RemediationEntry> entries) => Run(() =>
    {
        CheckProject();
        var scripts = store.MakeRemediation(entries);
        Audit(entries.SelectMany(e => e.CredentialIds))?.Information("remediation scripts made for {CredentialIds} on {Hosts}", entries.SelectMany(e => e.CredentialIds).ToList(), scripts.Select(s => s.Host).ToList());
        return scripts;
    });

    // ---------------------------------------------------------------- linking, with undo

    private const int MaxUndo = 20;
    private readonly List<(string What, LinkState Before, LinkState After)> _undo = [];

    /// <summary>What <see cref="UndoLinkingAsync"/> would undo, or null when there is nothing. Lasts until the viewer closes.</summary>
    public string? NextUndo { get; private set; }

    private async Task<T> UndoableAsync<T>(Func<Task<T>> change, Func<T, string> describe)
    {
        CheckProject();
        var before = store.GetLinkState();
        var result = await change();
        var after = store.GetLinkState();
        if (before.GroupOf.Any(b => after.GroupOf.GetValueOrDefault(b.Key) != b.Value) || before.Labels.Any(b => after.Labels.GetValueOrDefault(b.Key) != b.Value))
        {
            _undo.Add((describe(result), before, after));
            if (_undo.Count > MaxUndo) _undo.RemoveAt(0);
            NextUndo = _undo[^1].What;
        }
        return result;
    }

    private Task<T> Undoable<T>(Func<T> change, Func<T, string> describe) => UndoableAsync(() => Task.FromResult(change()), describe);

    /// <summary>Undoes the latest link, unlink, merge, dissolve or rename made in this viewer. Returns what was undone (null when nothing was).</summary>
    public Task<string?> UndoLinkingAsync() => Run(() =>
    {
        CheckProject();
        if (_undo.Count == 0) return null;
        var (what, before, after) = _undo[^1];
        _undo.RemoveAt(_undo.Count - 1); // also when refused: it can't succeed later, and it would block the older ones
        NextUndo = _undo.Count > 0 ? _undo[^1].What : null;
        store.UndoLinkChange(before, after);
        Audit()?.Information("undone: {Change}", what);
        return what;
    });

    /// <summary>The name of every linked group, by id.</summary>
    public Task<IReadOnlyDictionary<long, string>> GroupNamesAsync() => Run<IReadOnlyDictionary<long, string>>(() =>
        store.ListGroups().ToDictionary(g => g.GroupId, g => g.Label ?? ""));

    public Task<bool> RenameGroupAsync(long groupId, string? name) => Run(() => Undoable(() =>
    {
        store.RenameGroup(groupId, name);
        Audit()?.Information("group {GroupId} renamed to {GroupName}", groupId, name);
        return true;
    }, _ => $"rename group {groupId}"));

    /// <summary>Merges linked groups into the lowest-numbered one, and returns its id.</summary>
    public Task<long> MergeGroupsAsync(IReadOnlyCollection<long> groupIds) => Run(() => Undoable(() =>
    {
        if (groupIds.Count < 2) throw new ArgumentException("Pick at least two groups to merge.");
        var from = string.Join(", ", groupIds.Order());
        var g = store.Link(groupIds.Select(id => store.GroupMembers(id)[0]).ToList(), "manual", $"merged groups {from}");
        Audit()?.Information("merged groups {GroupIds} into {GroupId}", groupIds.Order().ToList(), g);
        return g;
    }, _ => $"merge groups {string.Join(", ", groupIds.Order())}"));

    public Task<IReadOnlyList<long>> DissolveGroupAsync(long groupId) => Run(() => Undoable(() =>
    {
        var ids = store.DissolveGroup(groupId);
        Audit(ids)?.Information("group {GroupId} dissolved ({CredentialIds})", groupId, ids);
        return ids;
    }, _ => $"dissolve group {groupId}"));

    /// <summary>Sets the status of every credential in a linked group.</summary>
    public Task<IReadOnlyList<long>> SetGroupStatusAsync(long groupId, string status, string? note = null) => Run(() =>
    {
        CheckProject();
        var changed = store.SetGroupStatus(groupId, status, string.IsNullOrWhiteSpace(note) ? null : note.Trim());
        Audit(changed)?.Information("status {Status} set on group {GroupId} ({CredentialIds})", CredentialStatus.Normalize(status), groupId, changed);
        return changed;
    });

    public Task<long> LinkAsync(IReadOnlyCollection<long> ids, string? note) => Run(() => Undoable(() =>
    {
        var g = store.Link(ids, "manual", string.IsNullOrWhiteSpace(note) ? "linked in the viewer" : note.Trim());
        Audit(ids)?.Information("linked {CredentialIds} into group {GroupId}", ids, g);
        return g;
    }, g => $"link {ids.Count} credentials (group {g})"));

    public Task<bool> UnlinkAsync(IReadOnlyCollection<long> ids) => Run(() => Undoable(() =>
    {
        store.Unlink(ids);
        Audit(ids)?.Information("unlinked {CredentialIds}", ids);
        return true;
    }, _ => ids.Count == 1 ? $"unlink #{ids.First()}" : $"unlink {ids.Count} credentials"));

    public Task<IReadOnlyList<GroupView>> GroupsAsync() => Run<IReadOnlyList<GroupView>>(() =>
    {
        var all = store.ListCredentials();
        return store.ListGroups().Select(g => new GroupView(g.GroupId, g.Label, g.Statuses,
            all.Where(c => c.GroupId == g.GroupId).Select(CredentialView.From).ToList(),
            store.LinksFor(g.GroupId).Select(l => $"{l.Method}: {l.Reason}").Distinct().ToList())).ToList();
    });

    public Task<IReadOnlyList<HostRow>> HostsAsync() => Run(() => store.ListHosts());

    public Task<IReadOnlyList<FarmView>> FarmsAsync() => Run(store.FarmViews);

    public Task<string> LinkHostsAsync(IReadOnlyCollection<string> hosts, string? name) => Run(() =>
    {
        CheckProject();
        var farm = store.LinkHosts(hosts, name);
        Audit()?.Information("hosts {Hosts} put in web farm {Farm}", hosts, farm);
        return farm;
    });

    public Task<string> RenameFarmAsync(string name, string? newName) => Run(() =>
    {
        CheckProject();
        var farm = store.RenameFarm(name, newName);
        Audit()?.Information("web farm {OldName} renamed to {Farm}", name, farm);
        return farm;
    });

    public Task<int> UnlinkHostsAsync(IReadOnlyCollection<string> hosts) => Run(() =>
    {
        CheckProject();
        var n = store.UnlinkHosts(hosts);
        Audit()?.Information("hosts {Hosts} taken out of their web farms", hosts);
        return n;
    });

    public Task<IReadOnlyList<AffectedHost>> AffectedHostsAsync(string machine) => Run(() => store.AffectedBy(machine));

    public Task<VerdictResult> JudgeHostsAsync(IReadOnlyCollection<string> hosts, string? verdict) => Run(() =>
    {
        CheckProject();
        var r = store.JudgeHosts(hosts, verdict);
        Audit()?.Information("hosts {Hosts} marked as {Verdict}: {ToRotate} more credential(s) to rotate, {NotExposed} no longer", r.Hosts, verdict ?? "not judged", r.ToRotate, r.NotExposed);
        return r;
    });

    public Task<AllowedHosts> AllowedHostsAsync() => Run(store.HostsAllowed);

    public Task<int> AddAllowedHostsAsync(IReadOnlyCollection<string> names) => Run(() =>
    {
        store.AddAllowedHosts(names);
        var again = inbox is null ? 0 : HeldUploads.Retry(inbox, store.AllowedNames());
        Audit()?.Information("allowed hosts {Hosts} added by {Viewer}; {Bundles} held bundle(s) are tried again", names, who, again);
        return again;
    });

    public Task<bool> RemoveAllowedHostAsync(string name) => Run(() =>
    {
        var listed = store.RemoveAllowedHost(name);
        Audit()?.Information("allowed host {Host} removed by {Viewer}", name, who);
        return listed;
    });

    public Task<IReadOnlyList<BundleView>> BundlesAsync(string machine) => Run<IReadOnlyList<BundleView>>(() =>
        store.BundlesFor(machine).Select(b => new BundleView(b.BundleId, b.GatheredAt, b.SourceFile, b.Metadata is null ? null : JsonNode.Parse(b.Metadata))).ToList());

    public Task<IReadOnlyList<string>> SuffixesAsync() => Run(() => store.ListDnsSuffixes());

    public Task<IReadOnlyList<ResolutionView>> ResolutionsAsync() => Run<IReadOnlyList<ResolutionView>>(() =>
        store.ListResolutions().Select(r => new ResolutionView(r.Name, r.Address, r.Error, r.Source, r.Host)).ToList());

    public Task<bool> AddSuffixAsync(string suffix) => Run(() => { store.AddDnsSuffix(suffix); Audit()?.Information("DNS suffix {Suffix} added", suffix); return true; });
    public Task<bool> RemoveSuffixAsync(string suffix) => Run(() => { var gone = store.RemoveDnsSuffix(suffix); Audit()?.Information("DNS suffix {Suffix} removed", suffix); return gone; });
    public Task<bool> AddAliasAsync(string name, string target) => Run(() => { store.AddAlias(name, target); Audit()?.Information("alias {Alias} for {Server} added", name, target); return true; });
    public Task<bool> RemoveAliasAsync(string name) => Run(() => { var gone = store.RemoveAlias(name); Audit()?.Information("alias {Alias} removed", name); return gone; });

    private readonly Dictionary<string, IReadOnlyList<string>> _liveLookups = new(StringComparer.OrdinalIgnoreCase); // from the latest DNS preview

    /// <summary>Links the chosen rows of a preview. Returns how many were linked.</summary>
    public Task<int> ApplyProposalsAsync(IReadOnlyCollection<ProposalView> chosen) => Run(() => Undoable(() =>
    {
        if (chosen.Count == 0) throw new ArgumentException("Check at least one match to link.");
        store.ApplyProposals(chosen.Select(p => new LinkProposal(p.CredentialIds, p.Method, p.Reason, false)).ToList());
        if (chosen.Any(p => p.Method == "dns"))
        {
            foreach (var (name, addresses) in _liveLookups) store.SaveLiveLookup(name, addresses);
            _liveLookups.Clear();
        }
        Audit(chosen.SelectMany(p => p.CredentialIds))?.Information("applied {LinkCount} proposed link(s): {CredentialIds}", chosen.Count, chosen.Select(p => p.CredentialIds).ToList());
        return chosen.Count;
    }, n => $"apply {n} proposed link(s)"));

    public Task<IReadOnlyList<ProposalView>> PreviewByDnsAsync(bool live) => Run<IReadOnlyList<ProposalView>>(async () =>
    {
        _liveLookups.Clear();
        var proposals = await store.LinkByDnsAsync(new DnsLinkOptions
        {
            DryRun = true,
            LiveResolver = live
                ? async (name, token) =>
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    cts.CancelAfter(TimeSpan.FromSeconds(3));
                    var addresses = (await System.Net.Dns.GetHostAddressesAsync(name, cts.Token)).Select(a => a.ToString()).ToList();
                    _liveLookups[name] = addresses;
                    return addresses;
                }
                : null,
        });
        return Describe(proposals);
    });

    public Task<IReadOnlyList<ProposalView>> PreviewBySecretAsync() => Run(() => Describe(store.LinkBySecret(dryRun: true)));

    public Task<IReadOnlyList<ProposalView>> PreviewBySettingAsync() => Run(() => Describe(store.LinkBySetting(dryRun: true)));

    private IReadOnlyList<ProposalView> Describe(IReadOnlyList<LinkProposal> proposals)
    {
        var rows = store.ListCredentials().ToDictionary(c => c.Id);
        return proposals.Select(p => new ProposalView(
            p.Method == "reuse" ? "reuse" : p.AlreadyLinked ? "already linked" : "would link",
            p.Method, p.Reason, p.CredentialIds,
            string.Join("; ", p.CredentialIds.Select(id => $"#{id} {rows.GetValueOrDefault(id)?.DisplayName}")),
            p.SecretsDiffer ? "Their secrets differ: " + string.Join("; ", p.CredentialIds.Where(rows.ContainsKey).GroupBy(id => rows[id].ValueFingerprint).Select(g => $"{string.Join(", ", g.Select(id => "#" + id))} on {string.Join(", ", g.Select(id => rows[id].Hosts).Distinct())}")) + ". One may be out of date, or not what it says. Link them only if you know they are the same login." : null)).ToList();
    }

    // ---------------------------------------------------------------- projects

    private string _project = project ?? store.ProjectId;

    /// <summary>The project this window has loaded.</summary>
    public ApiState State => new(_project, NextUndo, ProjectsFolder, Demo);

    /// <summary>Goes up when another project takes over, here or in another window. Credential numbers start over then, so selections must be dropped.</summary>
    public int Generation { get; private set; }

    /// <summary>A change is refused until the viewer has loaded the project it would apply to.</summary>
    private void CheckProject()
    {
        if (store.ProjectId != _project) throw new InvalidOperationException("Another project was opened in this database, so nothing was changed. Refresh, then try again.");
    }

    private void FollowProject()
    {
        var id = store.ProjectId;
        if (id == _project) return;
        _project = id;
        _undo.Clear();
        NextUndo = null;
        _liveLookups.Clear();
        _lookedAt.Clear(); // the numbers start over
        Generation++;
    }

    string? IFindings.Wrapper => null;
    /// <summary>scripts/demo-project.sh says so, in the settings of the demo's containers.</summary>
    public bool Demo { get; init; } = Environment.GetEnvironmentVariable("REKEY_DEMO") == "1";
    public string ProjectsFolder => store.ProjectsFolder;

    public Task<bool> ProjectHasDataAsync() => Run(() => store.ProjectHasData);
    public Task<IReadOnlyList<ProjectFile>> ProjectFilesAsync() => Run(() => store.ProjectFiles());

    public Task<bool> RenameProjectAsync(string? name) => Run(() =>
    {
        CheckProject();
        store.RenameProject(name);
        Audit()?.Information("project renamed to {Project}", name);
        return true;
    });

    /// <summary>Exports to the projects folder. An empty password means the file opens with this database's key only.</summary>
    public Task<string> ExportProjectAsync(string? password, string? repeat) => Run(() =>
    {
        CheckProject();
        if ((password ?? "") != (repeat ?? "")) throw new ArgumentException("The two passwords don't match.");
        var path = store.ExportProject(null, string.IsNullOrEmpty(password) ? null : password);
        Audit()?.Information("project, with its secrets, exported to {File} ({Protection})", path, string.IsNullOrEmpty(password) ? "opens with this database's key" : "with a password");
        return path;
    });

    /// <summary>Starts an empty project. <paramref name="typed"/> is needed only when the current one has data and is not being saved.</summary>
    public Task<ProjectChange> NewProjectAsync(string? name, ProjectOptions options, string? typed = null) =>
        ReplaceProject(options, typed, "new project started", () => store.NewProject(name, options));

    public Task<ProjectChange> ImportProjectAsync(string file, string? password, ProjectOptions options, string? typed = null) =>
        ReplaceProject(options, typed, $"project imported from {Path.GetFileName(file)}", () => store.ImportProject(Known(file).Path, string.IsNullOrEmpty(password) ? null : password, options));

    /// <summary>Only files in the projects folder, whatever a client asks for.</summary>
    private ProjectFile Known(string file) => store.ProjectFiles().FirstOrDefault(f => f.Name == Path.GetFileName(file) && (file == f.Name || file == f.Path))
        ?? throw new KeyNotFoundException($"There is no project file {Path.GetFileName(file)} in the projects folder.");

    public Task<Stream> OpenProjectFileAsync(string name) => Run<Stream>(() =>
    {
        var file = File.OpenRead(Known(name).Path);
        Audit()?.Information("project file {File} downloaded by {Viewer}", name, who);
        return file;
    });

    public async Task<string> AddProjectFileAsync(string name, Stream content)
    {
        var folder = ProjectsFolder;
        var stem = string.Concat(Path.GetFileNameWithoutExtension(name.Replace('\\', '/')).Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' or ' ' ? c : '-')).Trim();
        if (stem.Length is 0 or > 100) throw new ArgumentException("Give the project file a shorter, plain name.");
        Directory.CreateDirectory(folder);
        using var step = Spans.Start("save project file");
        var partial = Path.Combine(folder, $".{Guid.NewGuid():N}.partial");
        try
        {
            await using (var to = File.Create(partial)) await content.CopyToAsync(to);
            var file = stem + CredentialStore.ProjectExtension;
            for (var n = 2; File.Exists(Path.Combine(folder, file)); n++) file = $"{stem}-{n}{CredentialStore.ProjectExtension}";
            File.Move(partial, Path.Combine(folder, file));
            Audit()?.Information("project file {File} added by {Viewer}", file, who);
            return file;
        }
        finally { File.Delete(partial); }
    }

    // ---------------------------------------------------------------- gatherers. Not one at a time with the rest: a build takes a minute.

    private static readonly SemaphoreSlim Building = new(1, 1);

    public Task<GathererInfo> GathererAsync() => Task.FromResult(gatherers?.Info ?? new GathererInfo("The API wasn't started from a rekey setup folder.", ""));

    /// <summary>What both viewers offer to filter by.</summary>
    public static IReadOnlyList<(string Value, string Label)> ConfidenceFilters { get; } = [("", "Any confidence"), (nameof(Core.Models.Confidence.Medium), "Without low confidence"), (nameof(Core.Models.Confidence.High), "High confidence only")];

    public Task<SetupChoices> SetupChoicesAsync() => Run(() => store.SetupChoices(gatherers));

    public Task<IReadOnlyList<string>> GathererFoldersAsync() => Run(store.GathererFolders);

    public Task<int> AddGathererFoldersAsync(IReadOnlyCollection<string> folders) => Run(() =>
    {
        var added = store.AddGathererFolders(folders);
        Audit()?.Information("folders {Folders} added by {Viewer} for new gatherers to scan", folders, who);
        return added;
    });

    public Task<bool> RemoveGathererFolderAsync(string folder) => Run(() =>
    {
        var listed = store.RemoveGathererFolder(folder);
        Audit()?.Information("folder {Folder} removed by {Viewer} from what new gatherers scan", folder, who);
        return listed;
    });

    private IGatherers Gatherers => gatherers ?? throw new InvalidOperationException("The API wasn't started from a rekey setup folder.");

    public Task<IReadOnlyList<ExtraAnalyzers>> GathererAnalyzersAsync() => Run(() => gatherers?.Analyzers ?? []);

    public async Task<IReadOnlyList<string>> AddGathererAnalyzersAsync(string name, string? version)
    {
        (name, version) = (name.Trim(), string.IsNullOrWhiteSpace(version) ? null : version.Trim());
        using var step = Spans.Start("add analyzers").With("Name", name);
        await Building.WaitAsync();
        try
        {
            var added = await Task.Run(() => Gatherers.AddAnalyzers(name, version));
            Audit()?.Information("analyzers {Name} from {From} added by {Viewer} for new gatherers: {Packs}", name, version is null ? "src/Analyzers/3rdParty" : $"the NuGet package, version {version}", who, added);
            return added;
        }
        finally { Building.Release(); }
    }

    public Task<bool> RemoveGathererAnalyzersAsync(string name) => Run(() =>
    {
        var listed = Gatherers.RemoveAnalyzers(name);
        Audit()?.Information("analyzer pack {Pack} set back by {Viewer}: new gatherers have it only if they come with it", name, who);
        return listed;
    });

    public async Task<GathererMade> MakeGathererAsync(string name, string? runtime, string? host)
    {
        if (gatherers is null) return new(null, (await GathererAsync()).Unavailable!);
        using var step = Spans.Start("make gatherer").With("Gatherer", name).With("Runtime", runtime);
        step?.SetBaggage("Viewer", who); // for the builder's log
        await Building.WaitAsync();
        try
        {
            var folders = await GathererFoldersAsync();
            var made = await Task.Run(() => gatherers.Make(name, runtime, host, folders));
            Audit()?.Information("gatherer {Gatherer} asked for by {Viewer}: {Result}", name, who, made.Message);
            return made;
        }
        finally { Building.Release(); }
    }

    public Task<Stream> OpenGathererAsync(string name, string? runtime)
    {
        var file = File.OpenRead(gatherers?.FileFor(name, runtime) ?? throw new KeyNotFoundException("There is no such gatherer. Build it first."));
        Audit()?.Information("gatherer {Gatherer} for {Runtime} downloaded by {Viewer}", name, runtime ?? "this computer's system", who); // it holds an upload token
        return Task.FromResult<Stream>(file);
    }

    private Task<ProjectChange> ReplaceProject(ProjectOptions options, string? typed, string what, Func<ProjectChange> replace, [System.Runtime.CompilerServices.CallerMemberName] string caller = "") => Run(() =>
    {
        CheckProject();
        var hadData = store.ProjectHasData;
        if (hadData && !options.SaveCurrent && !CredentialStore.IsDiscard(typed))
            throw new ArgumentException($"Type {CredentialStore.DiscardWord} to replace the current project without saving it.");
        var r = replace();
        FollowProject();
        Audit(name: caller)?.Information("{Change}; previous project {Previous}", what, r.SavedTo is { } f ? $"saved to {f}" : hadData ? "NOT saved" : "was empty");
        return r;
    });

    public void Dispose() => _gate.Dispose();
}
