using System.Diagnostics;
using System.Text.Json.Nodes;

namespace CredRemediation.Core.Gathering;

/// <summary>
/// WSL takes its host name from Windows, so both would report the same machine name although they are separate systems with separate
/// files and fingerprints. The distro is added to the name to tell them apart.
/// </summary>
public static class WslName
{
    /// <summary>What is known about the WSL this runs in.</summary>
    /// <param name="Version">1 or 2.</param>
    /// <param name="Container">In a container on WSL: it shares the kernel, but has its own host name and can't see the distro.</param>
    public sealed record Wsl(int Version, string? Distro, string Kernel, bool Container);

    /// <summary>Null outside WSL.</summary>
    public static Wsl? Current { get; } = Detect();

    /// <summary>This computer's name, e.g. PC01, or PC01-WSL-Ubuntu inside WSL.</summary>
    public static string MachineName { get; } = Current is { Container: false } w ? Compose(Environment.MachineName, w.Distro) : Environment.MachineName;

    /// <summary>For the host metadata: false outside WSL.</summary>
    internal static JsonNode Metadata(Wsl? w) => w is null ? JsonValue.Create(false)
        : new JsonObject { ["version"] = w.Version, ["distro"] = w.Distro, ["kernel"] = w.Kernel, ["container"] = w.Container };

    internal static string Compose(string machine, string? distro)
    {
        distro = string.Concat((distro ?? "").Trim().Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' ? c : '-')).Trim('-');
        return distro.Length > 0 ? $"{machine}-WSL-{distro}" : $"{machine}-WSL";
    }

    /// <param name="rootPath">What wslpath calls the root folder: \\wsl.localhost\Ubuntu\. Preferred, because sudo and cron drop the variable.</param>
    internal static string? DistroFrom(string? rootPath, string? variable)
    {
        var parts = (rootPath ?? "").Trim().Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return rootPath?.StartsWith(@"\\", StringComparison.Ordinal) == true && parts.Length > 1 ? parts[1] : string.IsNullOrWhiteSpace(variable) ? null : variable.Trim();
    }

    /// <summary>The WSL version from the kernel's name: 5.15.1-microsoft-standard-WSL2 is 2, 4.4.0-19041-Microsoft is 1. Null for any other kernel.</summary>
    internal static int? VersionOf(string kernel) => !kernel.Contains("microsoft", StringComparison.OrdinalIgnoreCase) ? null
        : kernel.Contains("WSL2", StringComparison.OrdinalIgnoreCase) || kernel.Contains("microsoft-standard", StringComparison.OrdinalIgnoreCase) ? 2 : 1;

    private static Wsl? Detect()
    {
        if (!OperatingSystem.IsLinux()) return null;
        string kernel;
        try { kernel = File.ReadAllText("/proc/sys/kernel/osrelease").Trim(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
        if (VersionOf(kernel) is not { } version) return null;
        var container = File.Exists("/.dockerenv") || File.Exists("/run/.containerenv") || !File.Exists("/usr/bin/wslpath");
        return new Wsl(version, container ? null : DistroFrom(RootPath(), Environment.GetEnvironmentVariable("WSL_DISTRO_NAME")), kernel, container);
    }

    private static string? RootPath()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("/usr/bin/wslpath", ["-w", "/"]) { RedirectStandardOutput = true, RedirectStandardError = true, WorkingDirectory = "/" })!;
            var output = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(3000)) { p.Kill(); return null; }
            return p.ExitCode == 0 ? output.GetAwaiter().GetResult() : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException) { return null; }
    }
}
