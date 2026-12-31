using Rekey.Core.Vaults;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// What a credentials list and its details share, so the details can also be in a browser tab of their own. Every tab is a separate
/// session on the server; this is the one thing both hold. Handlers run on the caller's thread: components pass them to InvokeAsync.
/// </summary>
public sealed class ListLink(IFindings viewer)
{
    /// <summary>One window of the API: the list and the tabs that follow it have one undo history.</summary>
    public IFindings Viewer { get; } = viewer;

    private readonly Lock _gate = new();

    /// <summary>The credential whose details are shown.</summary>
    public long? Selected { get; private set; }

    /// <summary>The selected host, and whether the details are about it rather than the credential: about whichever was picked last.</summary>
    public string? Host { get; private set; }
    public bool ShowsHost { get; private set; }

    /// <summary>The checked rows. A new status goes to all of them.</summary>
    public IReadOnlyCollection<long> Checked { get; private set; } = [];

    /// <summary>The note being typed; linking checked rows uses it too.</summary>
    public string Note { get; set; } = "";

    /// <summary>What was collected for the remediation scripts, whichever tab it was entered in. Gone when the last tab closes.</summary>
    public RemediationCollection Collected { get; } = new();

    /// <summary>Which clouds a credential has to do with.</summary>
    internal IReadOnlyDictionary<long, string> Clouds { get; set; } = new Dictionary<long, string>();

    public int Lists { get; private set; }
    private readonly Dictionary<PanelKind, int> _tabs = [];

    /// <summary>The panels that are in browser tabs of their own.</summary>
    public IReadOnlyList<PanelKind> Away { get { lock (_gate) return _tabs.Where(t => t.Value > 0).Select(t => t.Key).Order().ToList(); } }

    /// <summary>The new secrets being typed on the Remediation panel, and what for. Here so they are still there when it moves to another tab.</summary>
    internal TypedSecrets Typed { get; } = new();

    internal ProjectInput Project { get; } = new();
    internal LinkingInput Linking { get; } = new();
    internal AllowedInput Allowed { get; } = new();
    private readonly VaultInput _azure = new(VaultServices.AzureKeyVault), _aws = new(VaultServices.SecretsManager);
    internal VaultInput Vault(string cloud) => cloud == VaultServices.Azure ? _azure : _aws;

    /// <summary>Something asks for the panel of a cloud.</summary>
    public event Action<PanelKind>? Opened;
    public void OpenVault(string cloud) => Opened?.Invoke(cloud == VaultServices.Azure ? PanelKind.Azure : PanelKind.Aws);

    /// <summary>Something above changed, or the data did.</summary>
    public event Action? Changed;

    /// <summary>The details changed something; the list refreshes and shows the text, if any.</summary>
    public event Func<string?, Task>? Edited;

    /// <summary>The list wants a panel back.</summary>
    public event Action<PanelKind>? PutBack;

    public void Select(long? id) { (Selected, ShowsHost) = (id, false); Changed?.Invoke(); }
    public void SelectHost(string? machine) { (Host, ShowsHost) = (machine, true); Changed?.Invoke(); }

    /// <summary>Another list came to the front.</summary>
    public void Turn(bool toHost) { if (ShowsHost == toHost) return; ShowsHost = toHost; Changed?.Invoke(); }

    public void ShareChecked(IReadOnlyCollection<long> ids)
    {
        if (ids.Count == Checked.Count && ids.All(Checked.Contains)) return;
        Checked = ids.ToHashSet();
        Changed?.Invoke();
    }

    public void DataChanged() => Changed?.Invoke();
    public void AskPutBack(PanelKind panel) => PutBack?.Invoke(panel);

    public async Task EditedAsync(string? notice)
    {
        if (Edited is not { } handlers) { DataChanged(); return; } // the list was closed
        foreach (var h in handlers.GetInvocationList().Cast<Func<string?, Task>>()) await h(notice);
    }

    internal void Count(PanelKind? panel, int by)
    {
        lock (_gate) { if (panel is { } p) _tabs[p] = _tabs.GetValueOrDefault(p) + by; else Lists += by; }
    }

    internal bool Unused { get { lock (_gate) return Lists == 0 && _tabs.Values.All(n => n == 0); } }
}

internal static class PanelKinds
{
    public static string Title(this PanelKind panel) => panel switch { PanelKind.Linking => "DNS and linking", PanelKind.Allowed => "Allowed hosts", PanelKind.Aws => "AWS", PanelKind.Start => Rekey.Store.GettingStarted.Title, _ => panel.ToString() };
}

/// <summary>The panels that can be in a browser tab of their own.</summary>
public enum PanelKind { Details, Remediation, Project, Allowed, Linking, Azure, Aws, Start }

/// <summary>What is typed, built or announced on the Project panel.</summary>
internal sealed class ProjectInput
{
    public bool Busy { get; set; }
    public bool Building { get; set; }
    public bool HasData { get; set; }
    public bool SaveCurrent { get; set; } = true;
    public bool KeepDns { get; set; } = true;
    public string? ProjectNotice { get; set; }
    /// <summary>The file that was exported, to download.</summary>
    public string? Exported { get; set; }
    public string? ShownName { get; set; }
    public string ProjectName { get; set; } = "";
    public string NewProject { get; set; } = "";
    public string DiscardWord { get; set; } = "";
    public string ImportFile { get; set; } = "";
    public string ImportPassword { get; set; } = "";
    public string ExportPassword { get; set; } = "";
    public string ExportRepeat { get; set; } = "";
    /// <summary>What a setup script would put back; null until it is asked for.</summary>
    public SetupChoices? Script { get; set; }
    public string ScriptProject { get; set; } = "";
    public string ScriptFolders { get; set; } = "";
    public string ScriptHosts { get; set; } = "";
    public string ScriptGatherers { get; set; } = "";
    public string GathererName { get; set; } = SetupDefaults.GathererName;
    public string GathererRuntime { get; set; } = GathererBuilder.DefaultRuntime;
    public string GathererHost { get; set; } = "";
    public string GathererFolders { get; set; } = "";
    public bool TrustAnalyzers { get; set; }
    public string PackageName { get; set; } = "";
    public string PackageVersion { get; set; } = "";
    /// <summary>The analyzers being built.</summary>
    public string? AddingAnalyzers { get; set; }
    public string BuiltName { get; set; } = "";
    public string BuiltRuntime { get; set; } = "";
    public GathererMade? Built { get; set; }
}

/// <summary>What is typed or announced on the Allowed hosts panel.</summary>
internal sealed class AllowedInput
{
    public bool Busy { get; set; }
    public string? Notice { get; set; }
    public string Names { get; set; } = "";
}

/// <summary>What is typed, listed or announced on the panel of a cloud.</summary>
internal sealed class VaultInput(string service)
{
    public int Generation { get; set; }
    public bool Busy { get; set; }
    public string? Notice { get; set; }
    public bool Failed { get; set; }
    public string Service { get; set; } = service;
    public string Where { get; set; } = "";
    public string Filter { get; set; } = "";
    /// <summary>The last list, and what it is of.</summary>
    public IReadOnlyList<VaultSecret>? Secrets { get; set; }
    public string ListedService { get; set; } = service;
    public string Listed { get; set; } = "";
    /// <summary>The account that was signed in for it. Another one sees other secrets.</summary>
    public string? ListedAs { get; set; }
}

/// <summary>What is typed, previewed or announced on the DNS and linking panel.</summary>
internal sealed class LinkingInput
{
    public int Generation { get; set; }
    public bool Live { get; set; }
    public string? Notice { get; set; }
    public string NewSuffix { get; set; } = "";
    public string AliasName { get; set; } = "";
    public string AliasTarget { get; set; } = "";
    public IReadOnlyList<ProposalView>? Proposals { get; set; }
    public HashSet<ProposalView> Picks { get; } = new(ReferenceEqualityComparer.Instance);
    public void Forget() { Proposals = null; Picks.Clear(); Notice = null; }
}

internal sealed class TypedSecrets
{
    public IReadOnlyCollection<long> For { get; set; } = [];
    public int Generation { get; set; }
    public Dictionary<long, string> New { get; } = [];
    public Dictionary<long, string> Again { get; } = [];
    /// <summary>The algorithms picked for a set of machine keys.</summary>
    public Dictionary<long, MachineKeyChoice> Algorithms { get; } = [];
    /// <summary>Values that weren't typed but generated, so other algorithms can replace them.</summary>
    public HashSet<long> Generated { get; } = [];

    public void Clear() { New.Clear(); Again.Clear(); Algorithms.Clear(); Generated.Clear(); }
}

/// <summary>Finds the link of a list by the id its browser tab keeps. One is forgotten when its last tab closes.</summary>
/// <param name="newWindow">A window of the API for each list.</param>
public sealed class DetailLinks(Func<IFindings> newWindow)
{
    /// <summary>For a list that isn't shared yet.</summary>
    public ListLink Alone() => new(newWindow());

    private readonly Dictionary<Guid, ListLink> _links = [];

    public int Count { get { lock (_links) return _links.Count; } }

    /// <param name="panel">The panel this tab shows; null for the list itself.</param>
    public ListLink Join(Guid id, PanelKind? panel = null)
    {
        ListLink link;
        lock (_links)
        {
            if (!_links.TryGetValue(id, out link!)) _links[id] = link = new ListLink(newWindow());
            link.Count(panel, 1);
        }
        link.DataChanged();
        return link;
    }

    public void Leave(Guid id, PanelKind? panel = null)
    {
        ListLink? link;
        lock (_links)
        {
            if (!_links.TryGetValue(id, out link)) return;
            link.Count(panel, -1);
            if (link.Unused) _links.Remove(id);
        }
        link.DataChanged();
    }
}
