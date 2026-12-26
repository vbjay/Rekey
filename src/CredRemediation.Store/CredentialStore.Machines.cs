using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Store;

/// <summary>Which computer each name belongs to. Kept with the database rather than the project, so starting a new project doesn't forget it.</summary>
public sealed partial class CredentialStore
{
    // Upper case, unlike Sha256Hex: databases already hold these names.
    private static string MachineKey(string name) => "machine:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name.ToLowerInvariant())));

    private sealed record Machine(int Version, List<string> Values);

    private Machine? Remembered(string name) => Meta(MachineKey(name)) is { } json ? JsonSerializer.Deserialize<Machine>(json) : null;

    /// <summary>What differs from the computer first seen under this name. Empty when it matches or the name is new.</summary>
    public IReadOnlyList<string> MachineDifferences(string name, IReadOnlyCollection<string> reported, int version = MachineIdentity.Version) =>
        Remembered(name) is { } known ? MachineIdentity.Differences(known.Values, reported, version) : [];

    /// <summary>Remembers the computer behind a name. A name already known keeps its values unless <paramref name="replace"/> is set or
    /// the same computer (checked first with <see cref="MachineDifferences"/>) now reports a newer version of the fingerprint.</summary>
    public void RememberMachine(string name, IReadOnlyCollection<string> identity, int version = MachineIdentity.Version, bool replace = false)
    {
        if (identity.Count == 0 || !replace && Remembered(name) is { } known && known.Version >= version) return;
        using var scope = Begin();
        SetMeta(MachineKey(name), JsonSerializer.Serialize(new Machine(version, [.. identity])));
        scope.Commit();
    }
}
