using System.ComponentModel;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

namespace CredRemediation.Core.Gathering;

/// <summary>
/// Tells computers apart by values their name doesn't give away: the hardware id (SMBIOS UUID), the operating system's install id, the system
/// drive's serial number and the built-in addresses of the network cards. The intake remembers them per computer name and holds a bundle that
/// uses a known name with other values. This is not proof: someone who already controls a computer can read its values and repeat them.
/// Only hashes leave the machine, inside the encrypted bundle. None of it needs administrator rights.
/// </summary>
public static class MachineIdentity
{
    private const string Mac = "network";
    private static readonly (string Kind, string Label)[] Single = [("hardware", "hardware id"), ("os", "operating system id"), ("drive", "system drive serial number")];

    /// <summary>
    /// The parts each version of the fingerprint uses. To add or drop a part, add a version here and leave the old ones: computers remembered
    /// under another version are compared on the parts both have. A part that is read or cleaned up differently needs a new name.
    /// The intake uses this list, never one sent by the gatherer, so a bundle can't excuse a part it leaves out.
    /// </summary>
    internal static readonly IReadOnlyDictionary<int, string[]> PartsByVersion = new Dictionary<int, string[]>
    {
        [1] = ["hardware", "os", "drive", Mac],
    };

    /// <summary>The version this build collects.</summary>
    public const int Version = 1;

    public static bool IsKnownVersion(int version) => PartsByVersion.ContainsKey(version);

    public static List<string> Collect()
    {
        var raw = OperatingSystem.IsWindows() ? OnWindows() : OnUnix();
        return raw.Where(x => IsReal(x.Value)).Select(x => Item(x.Kind, x.Value!)).Distinct().ToList();
    }

    /// <summary>A short form of the fingerprint, for a person to compare what the gatherer shows with what the viewer shows.</summary>
    public static string Short(IEnumerable<string> identity)
    {
        var hash = Sha256Hex.Of(Encoding.UTF8.GetBytes(string.Join('|', identity.Order(StringComparer.Ordinal)))).ToUpperInvariant();
        return $"{hash[..4]}-{hash[4..8]}-{hash[8..12]}";
    }

    [SupportedOSPlatform("windows")]
    private static List<(string Kind, string? Value)> OnWindows() =>
    [
        ("hardware", Try(() => Registry(@"SYSTEM\HardwareConfig", "LastConfig"))),
        ("os", Try(() => Registry(@"SOFTWARE\Microsoft\Cryptography", "MachineGuid"))),
        ("drive", Try(() => VolumeSerial(Path.GetPathRoot(Environment.SystemDirectory)!))),
        .. (Try(WindowsCards) ?? []).Select(m => (Mac, (string?)m)),
    ];

    // product_uuid needs root, so it would come and go with the user; it is left out.
    private static List<(string Kind, string? Value)> OnUnix() =>
        [("os", Try(() => File.ReadAllText("/etc/machine-id"))), .. (Try(UnixCards) ?? []).Select(m => (Mac, (string?)m))];

    /// <summary>What differs between the remembered computer and the reporting one, in words. Empty when they are the same computer.</summary>
    public static IReadOnlyList<string> Differences(IReadOnlyCollection<string> remembered, IReadOnlyCollection<string> reported, int reportedVersion = Version) =>
        Differences(remembered, reported, PartsByVersion[reportedVersion]);

    internal static IReadOnlyList<string> Differences(IReadOnlyCollection<string> remembered, IReadOnlyCollection<string> reported, IReadOnlyCollection<string> usedParts)
    {
        var shared = remembered.Where(i => usedParts.Contains(i.Split(':')[0])).ToList();
        if (shared.Count == 0) return ["fingerprint, with no part in common"];
        remembered = shared;
        static HashSet<string> Of(IEnumerable<string> items, string kind) => items.Where(i => i.StartsWith(kind + ":", StringComparison.Ordinal)).ToHashSet();
        // A value that is now missing counts as different, so leaving one out doesn't get past the check.
        var result = Single.Where(s => Of(remembered, s.Kind) is { Count: > 0 } known && !known.SetEquals(Of(reported, s.Kind))).Select(s => s.Label).ToList();
        // Cards come and go (docks, USB adapters); one card in common is enough.
        if (Of(remembered, Mac) is { Count: > 0 } cards && !cards.Overlaps(Of(reported, Mac))) result.Add("network cards");
        return result;
    }

    internal static string Item(string kind, string value) =>
        $"{kind}:{Sha256Hex.Of(Encoding.UTF8.GetBytes($"credrem-machine-1|{kind}|{value.Trim().Trim('{', '}').ToLowerInvariant()}"))}";

    /// <summary>Some boards report all zeros or all Fs instead of an id.</summary>
    private static bool IsReal(string? v) => v is not null && v.Where(char.IsAsciiLetterOrDigit).Select(char.ToLowerInvariant).ToHashSet() is var c && c.Count > 0 && !c.SetEquals("0") && !c.SetEquals("f");

    private static T? Try<T>(Func<T?> read) where T : class
    {
        try { return read(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or Win32Exception or NetworkInformationException or PlatformNotSupportedException) { return null; }
    }

    [SupportedOSPlatform("windows")]
    private static string? Registry(string key, string name)
    {
        using var root = Microsoft.Win32.RegistryKey.OpenBaseKey(Microsoft.Win32.RegistryHive.LocalMachine, Microsoft.Win32.RegistryView.Registry64);
        using var k = root.OpenSubKey(key);
        return k?.GetValue(name) as string;
    }

    private static string VolumeSerial(string root)
    {
        if (!GetVolumeInformationW(root, null, 0, out var serial, out _, out _, null, 0)) throw new Win32Exception();
        return serial.ToString("X8");
    }

    /// <summary>
    /// Permanent addresses of the physical cards, connected or not. The address in use can be typed over in Windows and is random on some
    /// Wi-Fi networks; the permanent one comes from the card.
    /// </summary>
    private static List<string> WindowsCards()
    {
        // MIB_IF_TABLE2: a count, then MIB_IF_ROW2 rows of 1352 bytes starting at offset 8.
        const int first = 8, rowSize = 1352, length = 1056, permanent = 1092, flags = 1152;
        var error = GetIfTable2(out var table);
        if (error != 0) throw new Win32Exception(error);
        try
        {
            var result = new List<string>();
            for (var i = 0; i < Marshal.ReadInt32(table); i++)
            {
                var row = table + first + i * rowSize;
                if ((Marshal.ReadByte(row, flags) & 1) == 0 || Marshal.ReadInt32(row, length) != 6) continue; // not hardware, or no Ethernet-style address
                var mac = new byte[6];
                Marshal.Copy(row + permanent, mac, 0, 6);
                result.Add(Convert.ToHexString(mac));
            }
            return result;
        }
        finally { FreeMibTable(table); }
    }

    /// <summary>Linux lists a "device" link only for real cards. Elsewhere, wired cards are used.</summary>
    private static List<string> UnixCards() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => OperatingSystem.IsLinux() ? Directory.Exists($"/sys/class/net/{n.Name}/device") : n.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
            .Select(n => Convert.ToHexString(n.GetPhysicalAddress().GetAddressBytes())).Where(m => m.Length == 12).ToList();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationW(string root, char[]? name, int nameSize, out uint serial, out uint maxComponent, out uint flags, char[]? fileSystem, int fileSystemSize);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int GetIfTable2(out IntPtr table);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern void FreeMibTable(IntPtr table);
}
