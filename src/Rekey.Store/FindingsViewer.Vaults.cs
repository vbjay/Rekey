using Rekey.Core.Logging;
using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>The API doesn't contact a cloud. It has the 'azure' and 'aws' containers look, and those can only list names, versions and dates.</summary>
public sealed partial class FindingsViewer
{
    // Not one at a time with the rest: an answer can take a while.
    private async Task<IReadOnlyList<VaultItem>> LookUpAsync(VaultPlace place)
    {
        if (place.Problem() is { } problem) throw new ArgumentException(problem);
        using var step = Spans.Start("look into vault").With("Vault", place.ToString());
        var items = await (vaults ?? throw new InvalidOperationException("Only Rekey in Docker looks into vaults.")).LookUpAsync(place);
        audit?.Audit("LookIntoVault").ForContext("Viewer", who).Information("{Viewer} had {Vault} looked up: {Count} item(s); names, versions and dates only", who, place.ToString(), items.Count);
        return items;
    }

    private static VaultPlace Place(string service, string where, string? item, string? account) =>
        new(service, where.Trim(), string.IsNullOrWhiteSpace(item) ? null : item.Trim(), string.IsNullOrWhiteSpace(account) ? null : account.Trim());

    public async Task<IReadOnlyList<VaultChoice>> VaultItemsAsync(long id, string service, string where, string? account)
    {
        var items = await LookUpAsync(Place(service, where, null, account));
        return await Run(() => store.VaultChoices(id, service, items));
    }

    public Task<string> LinkVaultAsync(long id, string service, string where, string item, string? account) => SaveAsync(id, Place(service, where, item, account), mustExist: true);

    public async Task<string> CheckVaultAsync(long id)
    {
        var known = await Run(() => store.VaultOf(id)) ?? throw new ArgumentException("This isn't linked to a vault.");
        return await SaveAsync(id, new(known.Service, known.Where, known.Item ?? throw new ArgumentException("Pick a secret in the vault first."), known.Account), mustExist: false);
    }

    private async Task<string> SaveAsync(long id, VaultPlace place, bool mustExist)
    {
        await Run(() => { CheckProject(); store.GetCredential(id); return true; });
        var found = (await LookUpAsync(place)).FirstOrDefault();
        if (found is null && mustExist) throw new ArgumentException($"{place} doesn't exist, or the sign-in may not see it.");
        return await Run(() =>
        {
            CheckProject();
            var rotated = store.SaveVault(id, place, found);
            Audit([id])?.Information("credential #{CredentialId} is {Vault}, version {Version} of {Changed}{Rotated}", id, place.ToString(), found?.Version, found?.Changed, rotated ? ": rotated" : "");
            return store.VaultOf(id)!.Text + (rotated ? " Marked as rotated." : "");
        }, nameof(CheckVaultAsync));
    }

    public Task<bool> UnlinkVaultAsync(long id) => Run(() =>
    {
        CheckProject();
        var was = store.RemoveVault(id);
        Audit([id])?.Information("credential #{CredentialId} no longer linked to a vault", id);
        return was;
    });
}
