using System.Globalization;
using System.Runtime.InteropServices;

namespace CredRemediation.Gatherer;

/// <summary>
/// The programs that listen on ports websites use, from the system's own table. Nothing is connected to. Another account's programs are only seen as administrator or root.
/// </summary>
internal static class Listeners
{
    /// <summary>A program behind a port. The folder it works in is only known on Linux.</summary>
    public sealed record Program(int Port, int Id, string? File, string? Folder, string Command);

    internal static bool IsWebPort(int port) =>
        port is >= 80 and <= 90 or 443 or >= 3000 and <= 3010 or >= 4000 and <= 4010 or >= 5000 and <= 5010 or >= 7000 and <= 7010 or >= 8000 and <= 8999 or >= 9000 and <= 9010 or 9443;

    public static List<Program> OnWebPorts() =>
        (OperatingSystem.IsWindows() ? OnWindows() : OperatingSystem.IsLinux() ? OnLinux() : []).Where(p => IsWebPort(p.Port)).DistinctBy(p => (p.Port, p.Id)).ToList();

    /// <summary>Ports and socket numbers from the text of /proc/net/tcp: only sockets that listen (state 0A).</summary>
    internal static IEnumerable<(int Port, string Socket)> Parse(string table) =>
        table.Split('\n').Skip(1).Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries)).Where(c => c.Length > 9 && c[3] == "0A")
            .Select(c => (int.Parse(c[1][(c[1].LastIndexOf(':') + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture), c[9]));

    internal static List<Program> OnLinux()
    {
        var ports = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var table in new[] { "/proc/net/tcp", "/proc/net/tcp6" })
            if (File.Exists(table)) foreach (var (port, socket) in Parse(File.ReadAllText(table))) ports.TryAdd($"socket:[{socket}]", port);
        var found = new List<Program>();
        foreach (var dir in Directory.GetDirectories("/proc").Where(d => int.TryParse(Path.GetFileName(d), out _)))
        {
            try
            {
                foreach (var socket in Directory.GetFileSystemEntries(dir + "/fd").Select(f => new FileInfo(f).LinkTarget).OfType<string>().Where(ports.ContainsKey).Distinct())
                    found.Add(new(ports[socket], int.Parse(Path.GetFileName(dir), CultureInfo.InvariantCulture), new FileInfo(dir + "/exe").LinkTarget, new FileInfo(dir + "/cwd").LinkTarget, File.ReadAllText(dir + "/cmdline").Replace('\0', ' ')));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // it ended meanwhile, or is someone else's
        }
        return found;
    }

    internal static List<Program> OnWindows()
    {
        var found = new List<Program>();
        foreach (var (family, row, portAt, idAt) in new[] { (2, 24, 8, 20), (23, 56, 20, 52) }) // IPv4 and IPv6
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
                    var id = Marshal.ReadInt32(at, idAt);
                    found.Add(new(port, id, FileOf(id), null, ""));
                }
            }
            finally { Marshal.FreeHGlobal(table); }
        }
        return found;
    }

    private static string? FileOf(int id)
    {
        try { using var p = System.Diagnostics.Process.GetProcessById(id); return p.MainModule?.FileName; }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException) { return null; }
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(nint table, ref int size, bool order, int family, int kind, uint reserved);
}
