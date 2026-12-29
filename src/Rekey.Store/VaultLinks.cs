using System.Globalization;
using System.Text.Json;
using Rekey.Core.Models;
using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>Where in a vault a credential is kept, and what the vault said about it. Never its value: nobody asks for that.</summary>
/// <param name="Linked">A person said so. False: a config file names the place, and nobody looked it up yet.</param>
/// <param name="Version">The version in use at the last check. Null when the vault didn't have the item.</param>
/// <param name="Changed">When that version was made.</param>
/// <param name="Newer">The version was made after the credential was found to need rotation.</param>
public sealed record VaultView(string Service, string Where, string? Item, string? Account, bool Linked, string? Version, string? Changed, string? CheckedAt, bool Newer)
{
    public const string Promise = "Rekey sees names, versions and dates in a vault, never the secret itself. Only the 'azure' and 'aws' containers look, with your own sign-in there.";

    public string Place => new VaultPlace(Service, Where, Item).ToString();

    /// <summary>What the viewers say below the place.</summary>
    public string Text => CheckedAt is null ? (Item is null ? "A config file names this vault. Pick the secret in it to follow when that changes." : "A config file names this secret. Look it up to see when it was last changed.")
        : Changed is null ? $"Not in the vault when it was checked on {Day(CheckedAt)}."
        : $"Version {Version ?? "?"}, made on {Day(Changed)}. Checked on {Day(CheckedAt)}."
            + (Newer ? " That is after this was found to need rotation. A new version usually has a new value, but only a person can tell." : "");

    private static string Day(string iso) => iso.Length >= 16 ? iso[..16].Replace('T', ' ') + " UTC" : iso;
}

/// <summary>An item to pick in a vault.</summary>
/// <param name="SameName">It goes by the name of the setting, so it may well be the one.</param>
public sealed record VaultChoice(string Name, string? Changed, bool SameName);

public sealed partial class CredentialStore
{
    private sealed record VaultLinkDb(string Service, string Place, string? Account, string Item, string? Version, string? ChangedAt, string CheckedAt);

    private VaultLinkDb? VaultLink(long id) =>
        Query<(string Service, string Place, string? Account, string Item, string? Version, string? ChangedAt, string CheckedAt)>(
                "SELECT service, place, account, item, version, changed_at, checked_at FROM vault_links WHERE credential_id = @id", new { id })
            .Select(x => new VaultLinkDb(x.Service, x.Place, x.Account, x.Item, x.Version, x.ChangedAt, x.CheckedAt)).FirstOrDefault();

    /// <summary>The place a person linked or, without that, the one that a config file names. Null for an ordinary secret in a file.</summary>
    public VaultView? VaultOf(long id)
    {
        if (VaultLink(id) is { } l) return new(l.Service, l.Place, l.Item, l.Account, true, l.Version, l.ChangedAt, l.CheckedAt, l.ChangedAt is { } at && After(at, NeedsRotationSince(id)));
        var metadata = QueryFirstOrDefault<string>("SELECT metadata FROM findings WHERE credential_id = @id AND kind = @kind ORDER BY id DESC", new { id, kind = nameof(CredentialKind.VaultReference) });
        return metadata is not null && VaultPlace.Of(JsonSerializer.Deserialize<Dictionary<string, string>>(metadata) ?? []) is { } p ? new(p.Service, p.Where, p.Item, p.Account, false, null, null, null, false) : null;
    }

    /// <summary>Notes that this credential is kept there, and what the vault says about it now.</summary>
    /// <param name="found">Null: the vault doesn't have it.</param>
    /// <returns>True when that made it rotated.</returns>
    public bool SaveVault(long id, VaultPlace place, VaultItem? found)
    {
        if (place.Problem() is { } problem) throw new ArgumentException(problem);
        if (place.Item is null) throw new ArgumentException("Pick a secret in the vault.");
        using var scope = Begin();
        var (status, _) = StatusOf(id);
        var now = Now();
        Exec("DELETE FROM vault_links WHERE credential_id = @id", new { id });
        Exec("INSERT INTO vault_links (credential_id, service, place, account, item, version, changed_at, checked_at) VALUES (@id, @service, @where, @account, @item, @version, @changed, @now)",
            new { id, service = place.Service, where = place.Where, account = place.Account, item = place.Item, version = found?.Version, changed = found?.Changed is { } c ? Iso(c) : null, now });
        // Of a reference there is nothing more to see than this. A secret in a file has its own say: the file still has the old value until a scan finds another.
        var rotated = Scalar<string>("SELECT kind FROM credentials WHERE id = @id", new { id }) == nameof(CredentialKind.VaultReference)
            && status is CredentialStatus.NeedsRotation or CredentialStatus.InProgress
            && found?.Changed is { } at && After(Iso(at), NeedsRotationSince(id));
        if (rotated) SetStatusCore(id, CredentialStatus.Rotated, $"{place} has version {found!.Version ?? "?"} since {Iso(found.Changed!.Value)}. The value was not read.", now);
        scope.Commit();
        return rotated;
    }

    public bool RemoveVault(long id)
    {
        StatusOf(id);
        return Exec("DELETE FROM vault_links WHERE credential_id = @id", new { id }) > 0;
    }

    /// <summary>A version made before this may be the one that was exposed.</summary>
    private string NeedsRotationSince(long id) =>
        Scalar<string?>("SELECT max(changed_at) FROM status_history WHERE credential_id = @id AND new_status = @s AND (old_status IS NULL OR old_status <> @p)",
            new { id, s = CredentialStatus.NeedsRotation, p = CredentialStatus.InProgress }) ?? Scalar<string>("SELECT first_seen FROM credentials WHERE id = @id", new { id })!;

    private static bool After(string a, string b) => DateTimeOffset.Parse(a, CultureInfo.InvariantCulture) > DateTimeOffset.Parse(b, CultureInfo.InvariantCulture);

    /// <summary>The items of a vault, those that go by the credential's name first.</summary>
    public IReadOnlyList<VaultChoice> VaultChoices(long id, string service, IReadOnlyList<VaultItem> items)
    {
        var names = FindingsFor(id).Select(f => f.Name).Append(GetCredential(id).Name).Distinct().ToList();
        // Secrets Manager ends an ARN with six characters of its own; a list has the name without them.
        bool Same(string item) => names.Any(n => VaultPlace.SameName(service, item, n) || n == item || n.Length == item.Length + 7 && n.StartsWith(item + "-", StringComparison.Ordinal));
        return [.. items.Select(i => new VaultChoice(i.Name, i.Changed is { } c ? Iso(c) : null, Same(i.Name))).OrderByDescending(c => c.SameName).ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)];
    }
}
