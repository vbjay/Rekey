using System.Diagnostics;

namespace CredRemediation.Desktop;

/// <summary>"Get gatherer": has credrem build a credgather for the deployment this viewer was opened with. One program does the building for both viewers.</summary>
public sealed class GathererRequest(string deploymentDir, string? credrem)
{
    /// <summary>The credrem that started this viewer, or the one beside it. Never looked up on PATH.</summary>
    private readonly string? _credrem = new[] { credrem, Path.Combine(AppContext.BaseDirectory, OperatingSystem.IsWindows() ? "credrem.exe" : "credrem") }
        .FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p));

    public async Task<(string? File, string Message)> MakeAsync(string name, string runtime, string host)
    {
        if (_credrem is null) return (null, "credrem wasn't found beside this program. Start this viewer with 'credrem serve --gui desktop', or pass --credrem.");
        var psi = new ProcessStartInfo(_credrem) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in new[] { "build-gatherer", "--current", "--dir", deploymentDir, $"--name={name.Trim()}", $"--runtime={runtime}" }) psi.ArgumentList.Add(a);
        if (!string.IsNullOrWhiteSpace(host)) psi.ArgumentList.Add($"--host={host.Trim()}");
        try
        {
            using var p = Process.Start(psi)!;
            var (output, errors) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
            await p.WaitForExitAsync();
            return Read(p.ExitCode, await output, await errors);
        }
        catch (System.ComponentModel.Win32Exception ex) { return (null, $"credrem could not be started: {ex.Message}"); }
    }

    public static (string? File, string Message) Read(int exitCode, string output, string errors)
    {
        static string[] Lines(string s) => s.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var problems = Lines(errors);
        if (exitCode != 0) return (null, problems.LastOrDefault(l => l.StartsWith("error: ", StringComparison.Ordinal))?[7..] ?? problems.LastOrDefault() ?? $"credrem stopped with exit code {exitCode}.");
        var lines = Lines(output);
        var file = lines.LastOrDefault(l => l.StartsWith("Built ", StringComparison.Ordinal))?[6..];
        return (file, string.Join("\n", lines.TakeLast(1).Concat(problems.Where(l => l.StartsWith("WARNING", StringComparison.Ordinal)))));
    }
}
