using Rekey.Core.Vaults;
using System.ComponentModel;

namespace Rekey.Store;

/// <summary>
/// Everything a viewer can do with the findings. This is also the API: each method is one call, with the verb and address given here (see <see cref="ApiCall"/>).
/// <see cref="FindingsViewer"/> does the work beside the database; <see cref="FindingsClient"/> is the same over HTTP, for one viewer window.
/// </summary>
public interface IFindings
{
    /// <summary>Goes up when another project takes over. Credential numbers start over then, so selections must be dropped.</summary>
    int Generation { get; }
    /// <summary>What <see cref="UndoLinkingAsync"/> would undo, or null when there is nothing.</summary>
    string? NextUndo { get; }
    /// <summary>Where exported projects are, as the program with the database sees it.</summary>
    string ProjectsFolder { get; }
    /// <summary>Who reads along on the connection to the API, such as an antivirus program. Null: nobody.</summary>
    string? Wrapper { get; }
    /// <summary>Whether this is the system that scripts/demo.sh made, where everything is made up. Known after the first call.</summary>
    bool Demo { get; }

    [Category("Findings"), Description("Counts, and which project and database are open.")]
    [Call(Verb.Get, "summary")]
    Task<SummaryView> SummaryAsync();
    [Category("Findings"), Description("What needs attention, urgent ones first.")]
    [Call(Verb.Get, "warnings")]
    Task<WarningList> WarningsAsync();
    [Category("Findings"), Description("The warnings about one host. For a scan with errors it lists up to 200 of them, such as files that couldn't be read.")]
    [Call(Verb.Get, "hosts/{machine}/warnings")]
    Task<WarningList> HostWarningsAsync(string machine);
    [Category("Findings"), Description("How many bundles wait to be loaded, which one is being loaded, and how far the intake is.")]
    [Call(Verb.Get, "queue")]
    Task<QueueStatus> QueueAsync();
    [Category("Findings"), Description("The same as events: one JSON line now, and another whenever something changes. It doesn't end by itself.")]
    [Call(Verb.Get, "queue/events")]
    IAsyncEnumerable<QueueStatus> WatchQueueAsync(CancellationToken ct);
    [Category("Findings"), Description("Closes a warning. For a held upload this deletes the bundle.")]
    [Call(Verb.Post, "warnings/close")]
    Task<bool> CloseWarningAsync(ViewerWarning warning);
    [Category("Findings"), Description("All credentials, or those that match the filter. Secrets are masked.")]
    [Call(Verb.Query, "credentials")]
    Task<IReadOnlyList<CredentialView>> CredentialsAsync(CredentialFilter? filter = null);
    [Category("Findings"), Description("One credential: where it was found, its linked group and its history. The secret is masked.")]
    [Call(Verb.Get, "credentials/{id}")]
    Task<CredentialDetail> DetailAsync(long id);
    [Category("Findings"), Description("Sets a status, with an optional note, for the credentials or for their whole groups.")]
    [Call(Verb.Patch, "credentials")]
    Task<IReadOnlyList<long>> SetStatusAsync(IReadOnlyCollection<long> ids, string status, string? note, bool wholeGroup);

    [Category("Vaults"), Description("The credentials that are kept in Azure Key Vault, AWS Secrets Manager or AWS Parameter Store, with what the vault said at the last look. Contacts no cloud.")]
    [Call(Verb.Get, "vaults")]
    Task<IReadOnlyList<VaultRow>> VaultsAsync();
    [Category("Vaults"), Description("How the servers themselves get into Azure and AWS: the keys and sign-ins that were found, and the hosts that name secrets there without one. These have to be replaced before the secrets in the vaults.")]
    [Call(Verb.Get, "vaults/access")]
    Task<IReadOnlyList<VaultAccess>> VaultAccessAsync();
    [Category("Vaults"), Description("Whether the container that looks into a cloud's vaults runs, and who is signed in to it. Cloud: azure or aws. An answer counts for some minutes unless asked again.")]
    [Call(Verb.Get, "vaults/{cloud}/sign-in")]
    Task<VaultSignIn> VaultSignInAsync(string cloud, bool again);
    [Category("Vaults"), Description("The names of the secrets in a vault and when each was last changed, with the credentials that go with them. The 'azure' or 'aws' container looks, and never reads a value. Service: azure-key-vault, aws-secrets-manager or aws-parameter-store. Where: the vault's name, or the AWS region.")]
    [Call(Verb.Query, "vaults/secrets")]
    Task<IReadOnlyList<VaultSecret>> VaultSecretsAsync(string service, string where);
    [Category("Vaults"), Description("Says that a credential is kept in that item of a vault, to follow when it changes.")]
    [Call(Verb.Put, "credentials/{id}/vault")]
    Task<string> LinkVaultAsync(long id, string service, string where, string item, string? account);
    [Category("Vaults"), Description("Has the vault looked at again: which version it has, and since when. A newer one marks a credential that is only in the vault as rotated.")]
    [Call(Verb.Post, "credentials/{id}/vault/check")]
    Task<string> CheckVaultAsync(long id);
    [Category("Vaults"), Description("Takes that link away. Nothing changes in the vault.")]
    [Call(Verb.Delete, "credentials/{id}/vault")]
    Task<bool> UnlinkVaultAsync(long id);

    [Category("Remediation"), Description("What a remediation script for these credentials would change, and where.")]
    [Call(Verb.Query, "remediation/plan")]
    Task<RemediationPlan> PlanRemediationAsync(IReadOnlyCollection<long> ids, bool wholeGroup);
    [Category("Remediation"), Description("Checks the new values without making scripts.")]
    [Call(Verb.Query, "remediation/check")]
    Task<bool> CheckRemediationAsync(IReadOnlyList<RemediationEntry> entries);
    [Category("Remediation"), Description("Makes the scripts, one for each host. They hold the new secrets. Nothing is kept here.")]
    [Call(Verb.Post, "remediation/scripts")]
    Task<IReadOnlyList<RemediationScript>> MakeRemediationAsync(IReadOnlyList<RemediationEntry> entries);

    [Category("Linking"), Description("Takes back the last linking change of this session. Null when there is nothing to undo.")]
    [Call(Verb.Post, "groups/undo")]
    Task<string?> UndoLinkingAsync();
    [Category("Linking"), Description("The names of the linked groups, by number.")]
    [Call(Verb.Get, "groups/names")]
    Task<IReadOnlyDictionary<long, string>> GroupNamesAsync();
    [Category("Linking"), Description("The linked groups with their credentials.")]
    [Call(Verb.Get, "groups")]
    Task<IReadOnlyList<GroupView>> GroupsAsync();
    [Category("Linking"), Description("Names a group.")]
    [Call(Verb.Put, "groups/{groupId}/name")]
    Task<bool> RenameGroupAsync(long groupId, string? name);
    [Category("Linking"), Description("Makes one group of several, and returns its number.")]
    [Call(Verb.Post, "groups/merge")]
    Task<long> MergeGroupsAsync(IReadOnlyCollection<long> groupIds);
    [Category("Linking"), Description("Removes a group. Its credentials stay.")]
    [Call(Verb.Delete, "groups/{groupId}")]
    Task<IReadOnlyList<long>> DissolveGroupAsync(long groupId);
    [Category("Linking"), Description("Sets a status for all credentials of a group.")]
    [Call(Verb.Put, "groups/{groupId}/status")]
    Task<IReadOnlyList<long>> SetGroupStatusAsync(long groupId, string status, string? note = null);
    [Category("Linking"), Description("Links credentials as the same login, and returns the number of the group.")]
    [Call(Verb.Post, "groups")]
    Task<long> LinkAsync(IReadOnlyCollection<long> ids, string? note);
    [Category("Linking"), Description("Takes credentials out of their groups.")]
    [Call(Verb.Post, "groups/unlink")]
    Task<bool> UnlinkAsync(IReadOnlyCollection<long> ids);

    [Category("Findings"), Description("The computers that were scanned.")]
    [Call(Verb.Get, "hosts")]
    Task<IReadOnlyList<HostRow>> HostsAsync();
    [Category("Findings"), Description("The bundles from one computer, with what the gatherer recorded about it.")]
    [Call(Verb.Get, "hosts/{machine}/bundles")]
    Task<IReadOnlyList<BundleView>> BundlesAsync(string machine);

    [Category("Findings"), Description("The web farms: hosts that should have the same settings, and the settings whose secret differs between them. Secrets are masked.")]
    [Call(Verb.Get, "farms")]
    Task<IReadOnlyList<FarmView>> FarmsAsync();
    [Category("Findings"), Description("Puts hosts in one web farm, and returns its name. Without a name: the farm some of them are in, or a new one.")]
    [Call(Verb.Post, "farms")]
    Task<string> LinkHostsAsync(IReadOnlyCollection<string> hosts, string? name);
    [Category("Findings"), Description("Gives a web farm another name, and returns it as saved.")]
    [Call(Verb.Put, "farms/{name}/name")]
    Task<string> RenameFarmAsync(string name, string? newName);
    [Category("Findings"), Description("Takes hosts out of their web farm, and returns how many were in one. A farm with one host left is gone.")]
    [Call(Verb.Post, "farms/unlink")]
    Task<int> UnlinkHostsAsync(IReadOnlyCollection<string> hosts);
    [Category("Findings"), Description("The other hosts where something has to change because this one is compromised, or would if it were: the same secrets, linked logins, and SSH keys that get in there.")]
    [Call(Verb.Get, "hosts/{machine}/affected")]
    Task<IReadOnlyList<AffectedHost>> AffectedHostsAsync(string machine);
    [Category("Findings"), Description("Notes whether hosts are compromised: 'compromised', 'not_compromised', or nothing for not judged. That decides which of their credentials need rotation.")]
    [Call(Verb.Patch, "hosts")]
    Task<VerdictResult> JudgeHostsAsync(IReadOnlyCollection<string> hosts, string? verdict);

    [Category("Findings"), Description("The computers bundles may come from, and which of them have reported.")]
    [Call(Verb.Get, "allowed-hosts")]
    Task<AllowedHosts> AllowedHostsAsync();
    [Category("Findings"), Description("Adds computers to that list. Bundles from others are held. Returns how many held bundles are tried again because of it.")]
    [Call(Verb.Post, "allowed-hosts")]
    Task<int> AddAllowedHostsAsync(IReadOnlyCollection<string> names);
    [Category("Findings"), Description("Takes a computer off that list: its next bundle is held. Its findings stay. Returns whether it was on the list.")]
    [Call(Verb.Delete, "allowed-hosts/{name}")]
    Task<bool> RemoveAllowedHostAsync(string name);

    [Category("Linking"), Description("The DNS suffixes tried on short names.")]
    [Call(Verb.Get, "suffixes")]
    Task<IReadOnlyList<string>> SuffixesAsync();
    [Category("Linking"), Description("Known names and addresses of servers.")]
    [Call(Verb.Get, "resolutions")]
    Task<IReadOnlyList<ResolutionView>> ResolutionsAsync();
    [Category("Linking"), Description("Adds a DNS suffix.")]
    [Call(Verb.Put, "suffixes/{suffix}")]
    Task<bool> AddSuffixAsync(string suffix);
    [Category("Linking"), Description("Removes a DNS suffix.")]
    [Call(Verb.Delete, "suffixes/{suffix}")]
    Task<bool> RemoveSuffixAsync(string suffix);
    [Category("Linking"), Description("Says that a name means another server.")]
    [Call(Verb.Post, "aliases")]
    Task<bool> AddAliasAsync(string name, string target);
    [Category("Linking"), Description("Removes an alias.")]
    [Call(Verb.Delete, "aliases/{name}")]
    Task<bool> RemoveAliasAsync(string name);
    [Category("Linking"), Description("Links the chosen proposals.")]
    [Call(Verb.Post, "proposals/apply")]
    Task<int> ApplyProposalsAsync(IReadOnlyCollection<ProposalView> chosen);
    [Category("Linking"), Description("Finds credentials that are the same login by server name, to link with ApplyProposals. With 'live', names are also looked up now, from the computer the API runs on.")]
    [Call(Verb.Query, "proposals/by-dns")]
    Task<IReadOnlyList<ProposalView>> PreviewByDnsAsync(bool live);
    [Category("Linking"), Description("Finds credentials that are the same login by secret and name, to link with ApplyProposals.")]
    [Call(Verb.Get, "proposals/by-secret")]
    Task<IReadOnlyList<ProposalView>> PreviewBySecretAsync();
    [Category("Linking"), Description("Finds the same setting in the same file on different hosts, whatever its value, to link with ApplyProposals.")]
    [Call(Verb.Get, "proposals/by-setting")]
    Task<IReadOnlyList<ProposalView>> PreviewBySettingAsync();

    [Category("Projects"), Description("Whether starting another project would lose something.")]
    [Call(Verb.Get, "project/has-data")]
    Task<bool> ProjectHasDataAsync();
    [Category("Projects"), Description("The exported projects.")]
    [Call(Verb.Get, "project-files")]
    Task<IReadOnlyList<ProjectFile>> ProjectFilesAsync();
    [Category("Projects"), Description("Names the open project.")]
    [Call(Verb.Put, "project/name")]
    Task<bool> RenameProjectAsync(string? name);
    [Category("Projects"), Description("Saves the project as one encrypted file, with the hashes of the secrets, and returns where.")]
    [Call(Verb.Post, "project/export")]
    Task<string> ExportProjectAsync(string? password, string? repeat);
    [Category("Projects"), Description("Replaces the open project with an empty one.")]
    [Call(Verb.Post, "project")]
    Task<ProjectChange> NewProjectAsync(string? name, ProjectOptions options, string? typed = null);
    /// <param name="file">The name of one of <see cref="ProjectFilesAsync"/>.</param>
    [Category("Projects"), Description("Replaces the open project with an exported one.")]
    [Call(Verb.Post, "project/import")]
    Task<ProjectChange> ImportProjectAsync(string file, string? password, ProjectOptions options, string? typed = null);
    [Category("Projects"), Description("Uploads an exported project, and returns its name here. Import it afterwards.")]
    [Call(Verb.Post, "project-files")]
    Task<string> AddProjectFileAsync(string name, Stream content);
    [Category("Projects"), Description("Downloads an exported project.")]
    [Call(Verb.Get, "project-files/{name}")]
    Task<Stream> OpenProjectFileAsync(string name);

    [Category("Projects"), Description("What a setup script would put back in a new deployment: project name, folders, allowed hosts, DNS names, time server and gatherers. No keys or findings.")]
    [Call(Verb.Get, "setup-choices")]
    Task<SetupChoices> SetupChoicesAsync();

    [Category("Gatherers"), Description("Where a new gatherer would send to, or why none can be built.")]
    [Call(Verb.Get, "gatherer-info")]
    Task<GathererInfo> GathererAsync();
    [Category("Gatherers"), Description("The folders every new gatherer scans besides the usual places, as POSIX paths.")]
    [Call(Verb.Get, "gatherer-folders")]
    Task<IReadOnlyList<string>> GathererFoldersAsync();
    [Category("Gatherers"), Description("Adds folders to that list, such as C:\\Windows\\SomeCompanyConfig or /srv/config, and returns how many are new. Gatherers built before don't have them.")]
    [Call(Verb.Post, "gatherer-folders")]
    Task<int> AddGathererFoldersAsync(IReadOnlyCollection<string> folders);
    [Category("Gatherers"), Description("Takes a folder off that list, and returns whether it was on it.")]
    [Call(Verb.Delete, "gatherer-folders")]
    Task<bool> RemoveGathererFolderAsync(string folder);
    [Category("Gatherers"), Description("What differs from the analyzers a gatherer comes with: packs that were added or left out, and the projects in src/Analyzers/3rdParty that can be added.")]
    [Call(Verb.Get, "gatherer-analyzers")]
    Task<IReadOnlyList<ExtraAnalyzers>> GathererAnalyzersAsync();
    [Category("Gatherers"), Description("Adds analyzers to every gatherer built from now on, and returns the names of the DLLs. Without a version it tests and builds a project in src/Analyzers/3rdParty; with one it downloads that NuGet package. Their code runs with the gatherer's rights on every scanned computer. Takes a minute or so.")]
    [Call(Verb.Post, "gatherer-analyzers")]
    Task<IReadOnlyList<string>> AddGathererAnalyzersAsync(string name, string? version);
    [Category("Gatherers"), Description("Takes an added pack out again, or puts back one that was left out. Returns whether it was on the list. Gatherers built before stay as they are.")]
    [Call(Verb.Delete, "gatherer-analyzers")]
    Task<bool> RemoveGathererAnalyzersAsync(string name);
    [Category("Gatherers"), Description("Builds a gatherer that sends to this intake. Takes a minute or so.")]
    [Call(Verb.Post, "gatherers")]
    Task<GathererMade> MakeGathererAsync(string name, string? runtime, string? host);
    [Category("Gatherers"), Description("Downloads a gatherer that was built. It holds an upload token.")]
    [Call(Verb.Get, "gatherers/{name}")]
    Task<Stream> OpenGathererAsync(string name, string? runtime);
}

/// <param name="Unavailable">Why there is no gatherer to get here, or null.</param>
/// <param name="Address">Where a new gatherer sends its results.</param>
public sealed record GathererInfo(string? Unavailable, string Address);

/// <param name="File">Its file name, or null when none was built; <paramref name="Message"/> says why.</param>
/// <param name="Path">Where it is on the computer (or in the container) that built it.</param>
public sealed record GathererMade(string? File, string Message, string? Path = null);

/// <summary>A pack of analyzers besides those a gatherer comes with.</summary>
/// <param name="Version">Of the NuGet package it is from.</param>
/// <param name="Analyzers">The classes with the analyzers. Empty for a DLL that others need, and for a project that wasn't built yet.</param>
/// <param name="Missing">The DLLs it needs that aren't added. Without them its analyzers don't work.</param>
/// <param name="Project">The project in src/Analyzers/3rdParty it is from.</param>
public sealed record ExtraAnalyzers(string Name, string? Version, IReadOnlyList<string> Analyzers, IReadOnlyList<string> Missing, ExtraAnalyzersState State, string? Project = null)
{
    /// <summary>What both viewers say about it.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string Text => Name + (Version is null ? "" : " " + Version) + State switch
    {
        ExtraAnalyzersState.LeftOut => ": left out",
        ExtraAnalyzersState.Available => ": in 3rdParty, not added",
        ExtraAnalyzersState.Changed => ": added, and its source changed since",
        _ => "",
    } + (Missing.Count > 0 ? $". Needs {string.Join(", ", Missing)} too" : "");

    [System.Text.Json.Serialization.JsonIgnore]
    public bool CanAdd => State is ExtraAnalyzersState.Available or ExtraAnalyzersState.Changed;

    /// <summary>Shown where analyzers are added.</summary>
    public const string Trust = "I trust this code. It will run on every scanned computer with the gatherer's rights, usually administrator, and sees the files it reads.";

    /// <summary>Where they come from.</summary>
    public const string From = "Projects in src/Analyzers/3rdParty are listed here: Rekey tests and builds one when you add it. With Docker, start with 'scripts/docker-up.sh --analyzers' first.";
}

public enum ExtraAnalyzersState
{
    /// <summary>In every gatherer built from now on.</summary>
    Added,
    /// <summary>One a gatherer comes with, and that new ones don't get.</summary>
    LeftOut,
    /// <summary>A project in src/Analyzers/3rdParty. It is in no gatherer until it is added.</summary>
    Available,
    /// <summary>Added, but its source is another one now.</summary>
    Changed,
}

/// <summary>Builds gatherers. Beside the API only: it has the deployment. In Docker the builder container compiles them.</summary>
public interface IGatherers
{
    GathererInfo Info { get; }
    /// <param name="folders">Folders of your own it scans too.</param>
    GathererMade Make(string name, string? runtime, string? host, IReadOnlyList<string> folders);
    string? FileFor(string name, string? runtime);
    /// <summary>Those that have a config, for a setup script.</summary>
    IReadOnlyList<SetupGatherer> Existing => [];
    IReadOnlyList<ExtraAnalyzers> Analyzers => [];
    /// <summary>Builds and adds a project in src/Analyzers/3rdParty or, with a version, a NuGet package.</summary>
    IReadOnlyList<string> AddAnalyzers(string name, string? version) => throw new InvalidOperationException(Info.Unavailable);
    bool RemoveAnalyzers(string name) => false;
    /// <summary>Null for a deployment in Docker.</summary>
    SetupComputer? Computer => null;
    /// <summary>"off", "public" or an address, and the certificate expected there.</summary>
    (string Url, string? Certificate) TimeServer => (SetupScript.Public, null);
}
