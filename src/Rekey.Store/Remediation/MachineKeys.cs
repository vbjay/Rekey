using System.Security.Cryptography;
using System.Text.Json.Serialization;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Store;

/// <summary>What a remediation item is when it is one of the keys of an ASP.NET machineKey.</summary>
/// <param name="Set">The same number for keys that need the same new value and algorithms: those of one site, or of the computer, on every host of its web farm. The lowest item among them.</param>
/// <param name="Validation">True for the validationKey, false for the decryptionKey.</param>
/// <param name="Now">The algorithms that its files name now. Empty for one that names none.</param>
public sealed record RemediationMachineKey(long Set, bool Validation, IReadOnlyList<string> Now);

/// <summary>The algorithms for new machine keys. An empty one leaves what each file says.</summary>
public sealed record MachineKeyChoice(string Validation, string Decryption, string Compatibility)
{
    public static readonly MachineKeyChoice Recommended = new("HMACSHA384", "AES-256", "");

    public static readonly IReadOnlyList<(string Value, string Label)> Validations =
        [("HMACSHA384", "HMACSHA384 (recommended)"), ("HMACSHA256", "HMACSHA256 (ASP.NET's default)"), ("HMACSHA512", "HMACSHA512"), ("SHA1", "SHA1 (for ASP.NET 2.0 and 3.5)"), ("", "Keep what each file has")];
    public static readonly IReadOnlyList<(string Value, string Label)> Decryptions =
        [("AES-256", "AES, 256-bit key (recommended)"), ("AES-192", "AES, 192-bit key"), ("AES-128", "AES, 128-bit key"), ("", "Keep what each file has")];
    public static readonly IReadOnlyList<(string Value, string Label)> Compatibilities =
        [("", "Keep what each file has"), ("Framework45", "Framework45 (stronger; every site that shares the keys must target ASP.NET 4.5 or later)")];

    public const string Advice = "New machine keys sign everybody out and make open pages fail once. Every host of a web farm needs the same keys, so run the scripts on all of them together. "
        + "Passwords that a membership provider stored encrypted can't be read any more after a new decryptionKey: check that first. HMACSHA256 and up need ASP.NET 4.";

    /// <summary>A new random key, as the hexadecimal text that machineKey takes.</summary>
    public string NewKey(RemediationMachineKey key)
    {
        Check();
        // 64 bytes is the most that ASP.NET documents for a validationKey, and enough for every algorithm.
        if (key.Validation) return RandomNumberGenerator.GetHexString(128);
        if (Decryption.Length > 0) return RandomNumberGenerator.GetHexString(int.Parse(Decryption.AsSpan(4), System.Globalization.CultureInfo.InvariantCulture) / 4);
        var (des, triple) = (key.Now.Contains("DES", StringComparer.OrdinalIgnoreCase), key.Now.Contains("3DES", StringComparer.OrdinalIgnoreCase));
        if (des && key.Now.Count > 1) throw new ArgumentException("These files name different decryption algorithms, and no key fits all of them. Choose one.");
        return RandomNumberGenerator.GetHexString(des ? 16 : triple ? 48 : 64);
    }

    /// <summary>New keys for the items of one set, by their item key: one validationKey and one decryptionKey for all of them.</summary>
    public Dictionary<long, string> NewKeys(IReadOnlyCollection<RemediationItem> items)
    {
        var keys = items.GroupBy(i => i.MachineKey!.Validation).ToDictionary(g => g.Key, g => NewKey(new(0, g.Key, [.. g.SelectMany(i => i.MachineKey!.Now).Distinct(StringComparer.OrdinalIgnoreCase)])));
        return items.ToDictionary(i => i.Key, i => keys[i.MachineKey!.Validation]);
    }

    /// <summary>"Machine key: Shop on web farm shops", from what the store calls the items.</summary>
    public static string Title(IReadOnlyCollection<RemediationItem> items) => "Machine key" + (items.FirstOrDefault()?.Label.Split(", ", 3) is [_, var place, ..] ? ": " + place : "");

    /// <summary>What these items' files name now, in words.</summary>
    public static string NowText(IEnumerable<RemediationItem> items) => "Now: " + string.Join("; ", items.GroupBy(i => i.MachineKey!.Validation).OrderByDescending(g => g.Key)
        .Select(g => $"{(g.Key ? "validation" : "decryption")} {string.Join(", ", g.SelectMany(i => i.MachineKey!.Now).Distinct(StringComparer.OrdinalIgnoreCase).Select(n => n.Length == 0 ? "ASP.NET's default" : n))}"));

    /// <summary>The attributes a script sets beside the key.</summary>
    internal Dictionary<string, string> Attributes(bool validation)
    {
        var a = new Dictionary<string, string>();
        if (validation && Validation.Length > 0) a["validation"] = Validation;
        if (!validation && Decryption.Length > 0) a["decryption"] = "AES";
        if (Compatibility.Length > 0) a["compatibilityMode"] = Compatibility;
        return a;
    }

    /// <summary>These go into the scripts and the files as they are, so only what is on the lists passes.</summary>
    internal void Check()
    {
        if (Validations.All(v => v.Value != Validation) || Decryptions.All(v => v.Value != Decryption) || Compatibilities.All(v => v.Value != Compatibility))
            throw new ArgumentException("That isn't one of the algorithms for machine keys.");
    }

    /// <summary>Throws when ASP.NET wouldn't take the key.</summary>
    internal static void CheckKey(string label, RemediationMachineKey key, string value, MachineKeyChoice? choice)
    {
        var fits = key.Validation ? value.Length is >= 40 and <= 256 && value.Length % 2 == 0 : value.Length is 16 or 32 or 48 or 64;
        if (!fits || !value.All(char.IsAsciiHexDigit))
            throw new ArgumentException($"{label}: a {(key.Validation ? "validationKey is 40 to 256" : "decryptionKey is 16 (DES), 32, 48 or 64")} hexadecimal characters. Generate one, or enter one that ASP.NET takes.");
        if (!key.Validation && value.Length == 16 && choice is { Decryption.Length: > 0 }) throw new ArgumentException($"{label}: this key is for DES, and AES was chosen. Generate one, or keep the algorithm each file has.");
    }
}

public sealed partial class CredentialStore
{
    /// <summary>The keys that are generated together, and must have the same new value.</summary>
    private static void CheckSets(IEnumerable<(RemediationItem Item, string? Value)> entered)
    {
        foreach (var g in entered.Where(e => e.Item.MachineKey is not null && e.Value is not null).GroupBy(e => (e.Item.MachineKey!.Set, e.Item.MachineKey.Validation)))
            if (g.Select(e => e.Value).Distinct(StringComparer.OrdinalIgnoreCase).Count() > 1)
                throw new ArgumentException($"{string.Join("; ", g.Select(e => e.Item.Label))}: these are for one site or computer, so they need the same new key.");
    }

    /// <summary>The other keys for the same site or computer, on every host of its web farm: a new validationKey without the decryptionKey, or on one host only, is half the work.</summary>
    private HashSet<long> MachineKeyPartners(IEnumerable<CredentialRow> of)
    {
        var known = of.Where(c => MachineKeyKinds.Contains(c.Kind)).Select(c => c.Id).ToHashSet();
        if (known.Count == 0) return [];
        var places = MachineKeysNow().GroupBy(k => k.Place.Key).Select(g => g.Select(k => k.Found.CredentialId).ToHashSet()).ToList();
        for (var before = 0; before != known.Count;)
        {
            before = known.Count;
            foreach (var e in places.Where(e => e.Overlaps(known))) known.UnionWith(e);
        }
        return known;
    }

    /// <summary>Says for each item that is a machine key which ones belong together, and which algorithms their files name.</summary>
    private List<RemediationItem> WithMachineKeys(List<RemediationItem> items, List<CredentialRow> rows, List<RemediationEdit> edits, IReadOnlyDictionary<RemediationEdit, string> algorithms)
    {
        var row = rows.ToDictionary(c => c.Id);
        var keys = items.Where(i => MachineKeyKinds.Contains(row[i.Key].Kind)).Select(i => i.Key).ToHashSet();
        if (keys.Count == 0) return items;
        var itemOf = items.SelectMany(i => i.CredentialIds.Select(id => (id, i.Key))).ToDictionary(x => x.id, x => x.Key);
        var places = MachineKeysNow().Where(k => itemOf.TryGetValue(k.Found.CredentialId, out var i) && keys.Contains(i)).GroupBy(k => k.Place.Key).Select(g => g.Select(k => itemOf[k.Found.CredentialId]).ToHashSet()).ToList();
        var set = keys.ToDictionary(k => k, k => k);
        for (var changed = true; changed;)
        {
            changed = false;
            foreach (var e in places)
                foreach (var i in e.Where(i => set[i] != e.Min(x => set[x])).ToList()) { set[i] = e.Min(x => set[x]); changed = true; }
        }
        return items.ConvertAll(i => !keys.Contains(i.Key) ? i : i with
        {
            // Those for the same site get the same key on purpose.
            Warning = items.Any(o => o != i && row[o.Key].GroupId is { } g && g == row[i.Key].GroupId && (!keys.Contains(o.Key) || set[o.Key] != set[i.Key])) ? i.Warning : null,
            MachineKey = new(set[i.Key], row[i.Key].Kind == MachineKeyKinds[0],
                [.. edits.Where(e => e.Item == i.Key).Select(e => algorithms.GetValueOrDefault(e, "")).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal)]),
        });
    }
}
