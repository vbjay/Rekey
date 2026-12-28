using System.Text.Json;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Store;

/// <summary>The folders every new gatherer scans besides the usual places (see <see cref="ExtraFolders"/>). Like the allowed hosts, a new project keeps them.</summary>
public sealed partial class CredentialStore
{
    private const string FoldersKey = "gatherer_folders";

    /// <summary>As POSIX paths.</summary>
    public IReadOnlyList<string> GathererFolders() => Meta(FoldersKey) is { } json ? JsonSerializer.Deserialize<List<string>>(json) ?? [] : [];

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
