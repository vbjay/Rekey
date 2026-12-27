namespace CredRemediation.Store;

/// <summary>
/// Everything a viewer can do with the findings. This is also the API: each method is one call, with its parameters as a JSON object (see <see cref="ApiContract"/>).
/// <see cref="FindingsViewer"/> does the work beside the database; <see cref="FindingsClient"/> is the same over HTTP, for one viewer window.
/// </summary>
public interface IFindings
{
    /// <summary>Goes up when another project takes over. Credential numbers start over then, so selections must be dropped.</summary>
    int Generation { get; }
    /// <summary>What <see cref="UndoLinkingAsync"/> would undo, or null when there is nothing.</summary>
    string? NextUndo { get; }
    bool CanExport { get; }
    string? ProjectsFolder { get; }
    /// <summary>Who reads along on the connection to the API, such as an antivirus program. Null: nobody.</summary>
    string? Wrapper { get; }

    Task<SummaryView> SummaryAsync();
    Task<WarningList> WarningsAsync();
    Task<bool> CloseWarningAsync(ViewerWarning warning);
    Task<IReadOnlyList<CredentialView>> CredentialsAsync(CredentialFilter? filter = null);
    Task<CredentialDetail> DetailAsync(long id);
    /// <summary>The stored secret value (null when none is stored). The only call that returns one, and it is logged.</summary>
    Task<string?> RevealAsync(long id);
    Task<IReadOnlyList<long>> SetStatusAsync(IReadOnlyCollection<long> ids, string status, string? note, bool wholeGroup);

    Task<RemediationPlan> PlanRemediationAsync(IReadOnlyCollection<long> ids, bool wholeGroup);
    Task<bool> CheckRemediationAsync(IReadOnlyList<RemediationEntry> entries);
    Task<IReadOnlyList<RemediationScript>> MakeRemediationAsync(IReadOnlyList<RemediationEntry> entries);

    Task<string?> UndoLinkingAsync();
    Task<IReadOnlyDictionary<long, string>> GroupNamesAsync();
    Task<IReadOnlyList<GroupView>> GroupsAsync();
    Task<bool> RenameGroupAsync(long groupId, string? name);
    Task<long> MergeGroupsAsync(IReadOnlyCollection<long> groupIds);
    Task<IReadOnlyList<long>> DissolveGroupAsync(long groupId);
    Task<IReadOnlyList<long>> SetGroupStatusAsync(long groupId, string status, string? note = null);
    Task<long> LinkAsync(IReadOnlyCollection<long> ids, string? note);
    Task<bool> UnlinkAsync(IReadOnlyCollection<long> ids);

    Task<IReadOnlyList<HostRow>> HostsAsync();
    Task<IReadOnlyList<BundleView>> BundlesAsync(string machine);

    Task<IReadOnlyList<string>> SuffixesAsync();
    Task<IReadOnlyList<ResolutionView>> ResolutionsAsync();
    Task<bool> AddSuffixAsync(string suffix);
    Task<bool> RemoveSuffixAsync(string suffix);
    Task<bool> AddAliasAsync(string name, string target);
    Task<bool> RemoveAliasAsync(string name);
    Task<int> ApplyProposalsAsync(IReadOnlyCollection<ProposalView> chosen);
    /// <param name="live">Also look names up now, from the computer the API runs on.</param>
    Task<IReadOnlyList<ProposalView>> LinkByDnsAsync(bool apply, bool live);
    Task<IReadOnlyList<ProposalView>> LinkBySecretAsync(bool apply);

    Task<bool> ProjectHasDataAsync();
    Task<IReadOnlyList<ProjectFile>> ProjectFilesAsync();
    Task<bool> RenameProjectAsync(string? name);
    Task<string> ExportProjectAsync(string? password, string? repeat);
    Task<ProjectChange> NewProjectAsync(string? name, ProjectOptions options, string? typed = null);
    /// <param name="file">The name of one of <see cref="ProjectFilesAsync"/>.</param>
    Task<ProjectChange> ImportProjectAsync(string file, string? password, ProjectOptions options, string? typed = null);
    /// <summary>Puts a project file from the viewer's computer in the projects folder, and returns its name there.</summary>
    Task<string> AddProjectFileAsync(string name, Stream content);
    Task<Stream> OpenProjectFileAsync(string name);

    Task<GathererInfo> GathererAsync();
    /// <summary>Builds a gatherer that sends to this intake. Takes a minute or so.</summary>
    Task<GathererMade> MakeGathererAsync(string name, string? runtime, string? host);
    Task<Stream> OpenGathererAsync(string name, string? runtime);
}

/// <param name="Unavailable">Why there is no gatherer to get here, or null.</param>
/// <param name="Address">Where a new gatherer sends its results.</param>
public sealed record GathererInfo(string? Unavailable, string Address);

/// <param name="File">Its file name, or null when none was built; <paramref name="Message"/> says why.</param>
/// <param name="Path">Where it is on the computer (or in the container) that built it.</param>
public sealed record GathererMade(string? File, string Message, string? Path = null);

/// <summary>Builds gatherers. Beside the API only: it has the deployment, the source code and the .NET SDK.</summary>
public interface IGatherers
{
    GathererInfo Info { get; }
    GathererMade Make(string name, string? runtime, string? host);
    string? FileFor(string name, string? runtime);
}
