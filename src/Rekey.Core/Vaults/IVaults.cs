namespace Rekey.Core.Vaults;

/// <summary>What a vault says about one of its secrets. There is no value here, and no call that returns one.</summary>
/// <param name="Version">Only when this item was asked for by its name.</param>
/// <param name="Changed">With a version: when that one was made. In a list it can be later, because some vaults count other changes too.</param>
public sealed record VaultItem(string Name, string? Version, DateTimeOffset? Changed);

/// <summary>The sign-in of the container that looks into a cloud's vaults.</summary>
/// <param name="State">One of the constants here.</param>
/// <param name="Who">The account, as the cloud calls it.</param>
/// <param name="Problem">Why it isn't known.</param>
public sealed record VaultSignIn(string State, string? Who = null, string? Problem = null)
{
    /// <summary>The vaults or regions that the settings name, with commas between; empty when any will do.</summary>
    public string Places { get; init; } = "";

    /// <summary>Someone else is signed in now than when a list was made.</summary>
    public bool IsOtherThan(string? listedAs) => State == SignedIn && listedAs is not null && Who is not null && Who != listedAs;

    public const string NotRunning = "not-running", SignedOut = "signed-out", SignedIn = "signed-in", Unknown = "unknown";

    /// <summary>A lookup can work. When nobody could tell, it may be tried.</summary>
    public bool CanLook => State is SignedIn or Unknown;
}

/// <summary>Looks up names, versions and dates in vaults. Only the 'azure' and 'aws' containers do that; everything else asks them.</summary>
public interface IVaults
{
    /// <summary>All items of the vault or, when <see cref="VaultPlace.Item"/> is set, that one with its present version, or nothing.</summary>
    /// <exception cref="InvalidOperationException">With a message for the person who asked, such as how to sign in.</exception>
    Task<IReadOnlyList<VaultItem>> LookUpAsync(VaultPlace place, CancellationToken ct = default);

    /// <summary>Whether the container of a cloud runs, and who is signed in to it.</summary>
    /// <param name="again">Ask now, even if it was asked a moment ago.</param>
    Task<VaultSignIn> SignInAsync(string cloud, bool again = false, CancellationToken ct = default);
}
