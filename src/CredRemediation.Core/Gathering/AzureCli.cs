using System.Diagnostics;
using System.Text;

namespace CredRemediation.Core.Gathering;

/// <summary>Runs one Azure CLI command and returns what it printed. Swappable so tests don't need Azure.</summary>
public delegate Task<AzureCliResult> AzureCliRunner(IReadOnlyList<string> arguments, CancellationToken ct);

public sealed record AzureCliResult(int ExitCode, string Output, string Error);

/// <summary>
/// The installed Azure CLI ('az'), used with whatever sign-in it already has ('az login', a service principal or a managed identity).
/// credgather never handles Azure credentials itself.
/// </summary>
public static class AzureCli
{
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(2);

    /// <summary>Full path of az from PATH, or null. Relative PATH entries are ignored, so a planted az in the current folder is never run.</summary>
    public static string? Find()
    {
        var name = OperatingSystem.IsWindows() ? "az.cmd" : "az";
        return (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(d => d.Trim('"')).Where(Path.IsPathFullyQualified).Select(d => Path.Combine(d, name)).FirstOrDefault(File.Exists);
    }

    public static AzureCliRunner Runner(string azPath) => async (arguments, ct) =>
    {
        var psi = new ProcessStartInfo(azPath) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in arguments)
        {
            // az is a batch file on Windows, where cmd.exe would interpret these even inside quotes. Nothing we pass needs them.
            if (a.IndexOfAny(['"', '%', '&', '|', '<', '>', '^', '!', '\r', '\n']) >= 0) throw new ArgumentException($"Unsupported character in Azure CLI argument '{a}'.");
            psi.ArgumentList.Add(a);
        }
        foreach (var a in new[] { "--output", "json", "--only-show-errors" }) psi.ArgumentList.Add(a);
        psi.Environment["AZURE_CORE_COLLECT_TELEMETRY"] = "0";
        psi.Environment["AZURE_CORE_NO_COLOR"] = "1";
        // Key Vault commands are built in. Skipping extensions is faster, and a broken one can't stop the run.
        psi.Environment["AZURE_EXTENSION_DIR"] = Path.Combine(AppContext.BaseDirectory, "no-az-extensions");

        using var p = Process.Start(psi) ?? throw new InvalidOperationException("The Azure CLI did not start.");
        p.StandardInput.Close(); // never wait for a prompt
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(Timeout);
        try
        {
            var output = ReadAsync(p.StandardOutput.BaseStream, limit.Token);
            var error = ReadAsync(p.StandardError.BaseStream, limit.Token);
            await p.WaitForExitAsync(limit.Token);
            return new AzureCliResult(p.ExitCode, await output, await error);
        }
        catch (OperationCanceledException)
        {
            try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            ct.ThrowIfCancellationRequested();
            return new AzureCliResult(-1, "", $"The Azure CLI did not finish within {Timeout.TotalMinutes:0} minutes.");
        }
    };

    private static async Task<string> ReadAsync(Stream s, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        await s.CopyToAsync(ms, ct);
        return Decode(ms.ToArray());
    }

    /// <summary>az writes UTF-8 on Linux and macOS but the ANSI code page on Windows; a wrong guess would corrupt secrets with accented letters.</summary>
    internal static string Decode(byte[] bytes)
    {
        try { return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes); }
        catch (DecoderFallbackException)
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding(0).GetString(bytes);
        }
    }
}
