using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace CredRemediation.Core.Metadata;

/// <summary>
/// The open TCP ports of this computer with the programs behind them, from the system's own table. Nothing is connected to.
/// Another account's programs are only seen as administrator or root.
/// </summary>
public static class Listeners
{
    /// <summary>An open port. The program is null when this account may not see it; the folder and command line are only known on Linux.</summary>
    /// <param name="Command">Can hold a password, so it never goes into the metadata.</param>
    public sealed record Program(int Port, int Id, string? File, string? Folder, string Command, string Address = "", string? Name = null);

    public static bool IsWebPort(int port) =>
        port is >= 80 and <= 90 or 443 or >= 3000 and <= 3010 or >= 4000 and <= 4010 or >= 5000 and <= 5010 or >= 7000 and <= 7010 or >= 8000 and <= 8999 or >= 9000 and <= 9010 or 9443;

    public static List<Program> OnWebPorts() => All().Where(p => p.Id > 0 && IsWebPort(p.Port)).DistinctBy(p => (p.Port, p.Id)).ToList();

    public static List<Program> All() => OperatingSystem.IsWindows() ? OnWindows() : OperatingSystem.IsLinux() ? OnLinux()
        : IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(e => new Program(e.Port, 0, null, null, "", e.Address.ToString())).ToList();

    /// <summary>Addresses, ports and socket numbers from the text of /proc/net/tcp or tcp6: only sockets that listen (state 0A).</summary>
    internal static IEnumerable<(string Address, int Port, string Socket)> Parse(string table) =>
        table.Split('\n').Skip(1).Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Where(c => c.Length > 9 && c[3] == "0A")
            .Select(c => (c[1], At: c[1].LastIndexOf(':'), Socket: c[9]))
            .Select(x => (AddressOf(x.Item1[..x.At]), int.Parse(x.Item1[(x.At + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture), x.Socket));

    // The kernel prints each 4 bytes as one number of this processor.
    private static string AddressOf(string hex)
    {
        var bytes = Convert.FromHexString(hex);
        if (BitConverter.IsLittleEndian) for (var i = 0; i < bytes.Length; i += 4) bytes.AsSpan(i, 4).Reverse();
        return new IPAddress(bytes).ToString();
    }

    private static List<Program> OnLinux()
    {
        var open = new Dictionary<string, (string Address, int Port)>(StringComparer.Ordinal);
        foreach (var table in new[] { "/proc/net/tcp", "/proc/net/tcp6" })
            if (File.Exists(table)) foreach (var (address, port, socket) in Parse(File.ReadAllText(table))) open.TryAdd($"socket:[{socket}]", (address, port));
        var found = new List<Program>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var dir in Directory.GetDirectories("/proc").Where(d => int.TryParse(Path.GetFileName(d), out _)))
        {
            try
            {
                foreach (var socket in Directory.GetFileSystemEntries(dir + "/fd").Select(f => new FileInfo(f).LinkTarget).OfType<string>().Where(open.ContainsKey).Distinct())
                {
                    found.Add(new(open[socket].Port, int.Parse(Path.GetFileName(dir), CultureInfo.InvariantCulture), new FileInfo(dir + "/exe").LinkTarget, new FileInfo(dir + "/cwd").LinkTarget,
                        File.ReadAllText(dir + "/cmdline").Replace('\0', ' '), open[socket].Address, File.ReadAllText(dir + "/comm").Trim()));
                    seen.Add(socket);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // it ended meanwhile, or is someone else's
        }
        found.AddRange(open.Where(o => !seen.Contains(o.Key)).Select(o => new Program(o.Value.Port, 0, null, null, "", o.Value.Address)));
        return found;
    }

    private static List<Program> OnWindows()
    {
        var found = new List<Program>();
        var programs = new Dictionary<int, (string? File, string? Name)>();
        foreach (var (family, row, addressAt, length, portAt, idAt) in new[] { (2, 24, 4, 4, 8, 20), (23, 56, 0, 16, 20, 52) }) // IPv4 and IPv6
        {
            var size = 0;
            _ = GetExtendedTcpTable(0, ref size, false, family, 3, 0); // 3: listeners with their process
            if (size <= 0) continue;
            size += 4096; // it can grow in between
            var table = Marshal.AllocHGlobal(size);
            try
            {
                if (GetExtendedTcpTable(table, ref size, false, family, 3, 0) != 0) continue;
                for (var i = 0; i < Marshal.ReadInt32(table); i++)
                {
                    var at = table + 4 + i * row;
                    var port = Marshal.ReadByte(at, portAt) << 8 | Marshal.ReadByte(at, portAt + 1);
                    var address = new byte[length];
                    Marshal.Copy(at + addressAt, address, 0, length);
                    var id = Marshal.ReadInt32(at, idAt);
                    if (!programs.TryGetValue(id, out var p)) programs[id] = p = ProgramOf(id);
                    found.Add(new(port, id, p.File, null, "", new IPAddress(address).ToString(), p.Name));
                }
            }
            finally { Marshal.FreeHGlobal(table); }
        }
        return found;
    }

    private static (string? File, string? Name) ProgramOf(int id)
    {
        string? name = null;
        try
        {
            using var p = Process.GetProcessById(id);
            name = p.ProcessName;
            return (p.MainModule?.FileName, name);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException) { return (null, name); }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(nint table, ref int size, bool order, int family, int kind, uint reserved);
}

/// <summary>The computer's open TCP ports. The viewers add what each port is usually for.</summary>
public sealed class OpenPortsMetadata : IMetadataProvider
{
    public const string Section = "openPorts";
    public string Name => Section;

    public JsonNode Collect(MetadataContext ctx) => new JsonArray(Listeners.All().OrderBy(p => p.Port).ThenBy(p => p.Address, StringComparer.Ordinal).ThenBy(p => p.Id).Select(p => (JsonNode)new JsonObject
    {
        ["port"] = p.Port, ["address"] = p.Address, ["process"] = p.Name, ["processId"] = p.Id > 0 ? p.Id : null, ["program"] = p.File,
    }).ToArray());
}
