using System.Text.Json;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Store;

/// <summary>The folders every new gatherer scans besides the usual places (see <see cref="ExtraFolders"/>). Like the allowed hosts, a new project keeps them.</summary>
public sealed partial class CredentialStore
{
    private const string FoldersKey = "gatherer_folders";

    /// <summary>As POSIX paths.</summary>
    public IReadOnlyList<string> GathererFolders() => Meta(FoldersKey) is { } json ? JsonSerializer.Deserialize<List<string>>(json) ?? [] : [];

    /// <summary>What a setup script would put back.</summary>
    /// <param name="gatherers">Null when there is no deployment beside the database: the script then builds the default one.</param>
    public SetupChoices SetupChoices(IGatherers? gatherers)
    {
        var (server, certificate) = gatherers?.TimeServer ?? (SetupScript.Public, null);
        return new(ProjectName, GathererFolders(), [.. HostsAllowed().Hosts.Select(h => h.Name)], ListDnsSuffixes(),
            [.. ListResolutions().Where(r => r.Source == "manual" && r.Address is not null).Select(r => new SetupAlias(r.Name, r.Address!.StartsWith("name:", StringComparison.Ordinal) ? r.Address[5..] : r.Address))],
            gatherers?.Existing is { Count: > 0 } made ? made : [new("default")], server, certificate, gatherers?.Computer);
    }

    /// <summary>Returns how many are new.</summary>
    public int AddGathererFolders(IEnumerable<string> folders)
    {
        var add = ExtraFolders.Parse(string.Join('\n', folders));
        if (add.Count == 0) throw new ArgumentException("Enter at least one folder.");
        using var scope = Begin();
        var before = GathererFolders();
        var after = before.Concat(add).Distinct(ExtraFolders.Same).Order(StringComparer.OrdinalIgnoreCase).ToList();
        SetMeta(FoldersKey, JsonSerializer.Serialize(after));
        scope.Commit();
        return after.Count - before.Count;
    }

    /// <param name="folder">In either spelling.</param>
    public bool RemoveGathererFolder(string folder)
    {
        var gone = ExtraFolders.Parse(folder);
        using var scope = Begin();
        var before = GathererFolders();
        var after = before.Except(gone, ExtraFolders.Same).ToList();
        SetMeta(FoldersKey, JsonSerializer.Serialize(after));
        scope.Commit();
        return after.Count < before.Count;
    }
}
