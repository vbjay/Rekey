using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>
/// The icons of both viewers for Azure and AWS, as vectors. Drawn for Rekey: Microsoft allows its icons only in diagrams, training and documentation, and AWS its logo only with a license.
/// </summary>
/// <param name="Cloud">One of <see cref="VaultServices.Clouds"/>.</param>
/// <param name="Sign">What is in the cloud, in white: it also tells them apart without colors.</param>
public sealed record CloudMark(string Cloud, string Name, string Color, string Sign)
{
    /// <summary>Everything is drawn in a square of this size.</summary>
    public const int Size = 24;
    public const string Outline = "M 7 19 A 5 5 0 0 1 6.4 9.04 A 6 6 0 0 1 17.9 9.6 A 4.75 4.75 0 0 1 17.6 19 Z";

    // A keyhole, and a list.
    private static readonly CloudMark Azure = new(VaultServices.Azure, "Azure", "#0b74d1", "M 12 9 A 2.1 2.1 0 1 1 11.99 9 Z M 11.2 12.6 L 12.8 12.6 L 13.7 16.8 L 10.3 16.8 Z");
    private static readonly CloudMark Aws = new(VaultServices.Aws, "AWS", "#c65d00", "M 8 9.6 L 16 9.6 L 16 11.2 L 8 11.2 Z M 8 12.4 L 16 12.4 L 16 14 L 8 14 Z M 8 15.2 L 16 15.2 L 16 16.8 L 8 16.8 Z");

    public static CloudMark Of(string cloud) => cloud == VaultServices.Aws ? Aws : Azure;

    /// <param name="clouds">With spaces between, as <see cref="ByCredential"/> has them.</param>
    public static IEnumerable<CloudMark> Each(string? clouds) => (clouds ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(Of);

    /// <summary>The credentials that have to do with a cloud: kept in a vault there, naming one, or a way in. With spaces between when it is more than one.</summary>
    public static IReadOnlyDictionary<long, string> ByCredential(IReadOnlyList<VaultRow> vaults, IReadOnlyList<VaultAccess> access) =>
        vaults.Select(v => (v.Id, Cloud: VaultServices.CloudOf(v.Vault.Service))).Concat(access.SelectMany(a => a.Keys.Select(k => (k.Id, a.Cloud))))
            .Distinct().GroupBy(x => x.Id).ToDictionary(g => g.Key, g => string.Join(' ', g.Select(x => x.Cloud).Order(StringComparer.Ordinal)));
}
