using System.Runtime.Versioning;
using System.Text;
using Microsoft.Win32;
using Rekey.Core.Models;

namespace Rekey.Core.Gathering;

/// <summary>
/// Environment variables that aren't in a file. Windows keeps those of the computer, its users and its services in the registry. On Linux they come from files, which are scanned,
/// or from whatever started a program, such as a container: of running programs only the names are taken.
/// </summary>
internal static class SetVariables
{
    /// <param name="Path">The registry key, or /proc/program/environ. No file has that name.</param>
    /// <param name="Text">NAME=value on each line, like an .env file.</param>
    public sealed record Set(string Path, string Text);

    private const int MostPrograms = 20_000, MostBytes = 1024 * 1024;

    public static List<Set> Read(List<GatherError> errors) => OperatingSystem.IsWindows() ? InRegistry(errors) : OperatingSystem.IsLinux() ? OfPrograms("/proc", Environment.ProcessId) : [];

    /// <summary>Whether a finding is in the registry, where no script changes it.</summary>
    public static bool InRegistry(string path) => path.StartsWith("HKEY_", StringComparison.Ordinal);

    [SupportedOSPlatform("windows")]
    private static List<Set> InRegistry(List<GatherError> errors)
    {
        const string Services = @"SYSTEM\CurrentControlSet\Services";
        var found = new List<Set>();
        void Try(string path, Action read)
        {
            try { read(); }
            catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { errors.Add(new GatherError(path, "Environment variables not read: " + ex.Message)); }
        }
        void Values(RegistryKey root, string name) => Try($@"{root.Name}\{name}", () =>
        {
            using var key = root.OpenSubKey(name);
            if (key is null) return;
            Keep(key.Name, key.GetValueNames().Select(n => $"{n}={key.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames)}"));
        });
        void Keep(string path, IEnumerable<string> lines) { if (Lines(lines) is { Length: > 0 } text) found.Add(new(path, text)); }

        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);
        Values(machine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
        // Of the users who are signed in, and of the accounts that services run as.
        Try(users.Name, () => { foreach (var sid in users.GetSubKeyNames().Where(n => !n.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))) Values(users, sid + @"\Environment"); });
        Try($@"{machine.Name}\{Services}", () =>
        {
            using var services = machine.OpenSubKey(Services);
            foreach (var name in services?.GetSubKeyNames() ?? [])
                Try($@"{machine.Name}\{Services}\{name}", () =>
                {
                    using var service = services!.OpenSubKey(name);
                    if (service?.GetValue("Environment") is string[] lines) Keep(service.Name + @"\Environment", lines);
                });
        });
        return found;
    }

    /// <summary>One for each program name, with only the names of its variables, and a value only for those that say where logins are kept. Those of other accounts need root; without it they are left out, as the gatherer warns about already.</summary>
    internal static List<Set> OfPrograms(string proc, int own)
    {
        var found = new SortedDictionary<string, SortedSet<string>>(StringComparer.Ordinal);
        foreach (var folder in Directory.EnumerateDirectories(proc).Where(d => int.TryParse(Path.GetFileName(d), out var id) && id != own).Take(MostPrograms))
            try
            {
                using var file = File.OpenRead(Path.Combine(folder, "environ"));
                var bytes = new byte[MostBytes];
                var length = file.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
                var names = Encoding.UTF8.GetString(bytes, 0, length).Split('\0').Select(v => v.IndexOf('=') is > 0 and var at ? Vaults.LoginPlaces.Variables.Contains(v[..at]) ? v : v[..at] + "=" : "").Where(n => n.Length > 0 && !n.Any(char.IsControl)).ToList();
                Array.Clear(bytes);
                if (names.Count == 0) continue;
                var program = new string([.. File.ReadAllText(Path.Combine(folder, "comm")).Trim().Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_')]);
                if (!found.TryGetValue(program, out var set)) found[program] = set = new(StringComparer.Ordinal);
                set.UnionWith(names);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // it ended, or belongs to someone else
        return [.. found.Select(p => new Set($"/proc/{p.Key}/environ", string.Concat(p.Value.Select(n => n + "\n"))))];
    }

    private static string Lines(IEnumerable<string> values) => string.Concat(values.Where(v => v.Contains('=')).Select(v => v.ReplaceLineEndings(" ") + "\n"));
}
