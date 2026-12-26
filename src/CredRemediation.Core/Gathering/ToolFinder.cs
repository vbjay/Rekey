using System.Diagnostics;

namespace CredRemediation.Core.Gathering;

/// <summary>
/// Finds the other programs credrem starts. Starting one by name alone would first look beside this program and in the current folder, so
/// anyone who can write there could have their own program run with this account's rights. Only full folders on PATH are searched.
/// </summary>
public static class ToolFinder
{
    /// <summary>Full path of a program on PATH (give the extension on Windows), or null.</summary>
    public static string? Find(string fileName) => Find(fileName, Environment.GetEnvironmentVariable("PATH"), Environment.CurrentDirectory);

    internal static string? Find(string fileName, string? path, string currentFolder)
    {
        static string Full(string d) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(d));
        var unsafeFolders = new[] { Full(currentFolder), Full(AppContext.BaseDirectory) };
        var compare = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        return (path ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(d => d.Trim('"')).Where(Path.IsPathFullyQualified).Select(Full).Where(d => !unsafeFolders.Contains(d, compare))
            .Select(d => Path.Combine(d, fileName)).FirstOrDefault(File.Exists);
    }

    /// <summary>
    /// The .NET CLI with its output captured, or null when it isn't installed. It runs from a system folder: dotnet obeys a global.json in the
    /// folder it starts in, and that file can name another SDK to run.
    /// </summary>
    public static ProcessStartInfo? Dotnet(params string[] arguments)
    {
        if (Find(OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet") is not { } dotnet) return null;
        var psi = new ProcessStartInfo(dotnet) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, WorkingDirectory = SystemFolder };
        foreach (var a in arguments) psi.ArgumentList.Add(a);
        psi.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        psi.Environment["DOTNET_NOLOGO"] = "1";
        return psi;
    }

    /// <summary>What a program printed, or null when it can't be started, fails or takes too long (it is stopped then).</summary>
    public static string? Run(ProcessStartInfo program, TimeSpan timeout)
    {
        try
        {
            using var p = Process.Start(program);
            if (p is null) return null;
            var output = p.StandardOutput.ReadToEndAsync();
            if (program.RedirectStandardError) p.BeginErrorReadLine(); // unread, a full pipe would stop the program
            if (!p.WaitForExit(timeout)) { p.Kill(entireProcessTree: true); return null; }
            return p.ExitCode == 0 ? output.GetAwaiter().GetResult() : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException) { return null; }
    }

    /// <summary>A folder ordinary accounts can't put files in.</summary>
    public static string SystemFolder => OperatingSystem.IsWindows() ? Environment.SystemDirectory : "/";
}
