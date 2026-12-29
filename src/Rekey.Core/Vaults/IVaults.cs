namespace Rekey.Core.Vaults;

/// <summary>What a vault says about one of its secrets. There is no value here, and no call that returns one.</summary>
/// <param name="Version">Only when this item was asked for by its name.</param>
/// <param name="Changed">With a version: when that one was made. In a list it can be later, because some vaults count other changes too.</param>
public sealed record VaultItem(string Name, string? Version, DateTimeOffset? Changed);

/// <summary>Looks up names, versions and dates in vaults. Only the 'azure' and 'aws' containers do that; everything else asks them.</summary>
public interface IVaults
{
    /// <summary>All items of the vault or, when <see cref="VaultPlace.Item"/> is set, that one with its present version, or nothing.</summary>
    /// <exception cref="InvalidOperationException">With a message for the person who asked, such as how to sign in.</exception>
    Task<IReadOnlyList<VaultItem>> LookUpAsync(VaultPlace place, CancellationToken ct = default);
}
