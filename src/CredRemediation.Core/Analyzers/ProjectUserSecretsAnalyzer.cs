using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Analyzers;

/// <summary>
/// .NET project files (.csproj, .vbproj, .fsproj, Directory.Build.props) that declare &lt;UserSecretsId&gt;.
/// Finds that id's secrets.json in every user profile on the machine and analyzes it as JSON configuration.
/// The project file itself holds no secret.
/// </summary>
public sealed partial class ProjectUserSecretsAnalyzer : IFileAnalyzer
{
    private readonly AppSettingsJsonAnalyzer _json = new();

    public string Name => "user-secrets";

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return f.EndsWith(".csproj", StringComparison.Ordinal) || f.EndsWith(".vbproj", StringComparison.Ordinal)
               || f.EndsWith(".fsproj", StringComparison.Ordinal) || f == "directory.build.props";
    }

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        if (!ctx.Content.Contains("UserSecretsId", StringComparison.OrdinalIgnoreCase)) return [];
        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(ctx.Content), settings);
            doc = XDocument.Load(reader);
        }
        catch (XmlException ex)
        {
            throw new FormatException($"Invalid project XML: {ex.Message}", ex);
        }
        if (ctx.ReadLinkedFile is null) return [];

        var findings = new List<Finding>();
        foreach (var id in doc.Descendants().Where(e => e.Name.LocalName == "UserSecretsId").Select(e => e.Value.Trim()).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            // The id becomes a folder name: refuse anything that could step outside the user-secrets folder.
            if (!SafeId().IsMatch(id)) continue;
            var viaCli = ctx.ReadUserSecretsViaCli;
            if (viaCli is not null && ctx.VisitedLinks.Add($"dotnet-user-secrets:{id}") && viaCli(id) is { } cliJson)
            {
                var virtualPath = $"dotnet user-secrets list --id {id} ({Environment.UserName})";
                foreach (var f in _json.Analyze(ctx.ForLinkedFile(virtualPath, cliJson)))
                    findings.Add(f with
                    {
                        Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { ["linkedFrom"] = ctx.FilePath, ["userSecretsId"] = id, ["source"] = "dotnet user-secrets CLI" },
                        Note = f.Note ?? "From dotnet user-secrets (developer secrets stored in a user profile).",
                    });
            }
            // With the CLI on, the current user's file was just read through it; other profiles are read from their files.
            var skip = viaCli is null ? null : UserSecretsLocator.CurrentUserRoot();
            foreach (var path in UserSecretsLocator.CandidatePaths(id))
            {
                if (skip is not null && path.StartsWith(skip, StringComparison.OrdinalIgnoreCase)) continue;
                if (!ctx.VisitedLinks.Add(Path.GetFullPath(path))) continue;
                if (!File.Exists(path)) continue;
                var content = ctx.ReadLinkedFile(path);
                if (content is null) continue;
                foreach (var f in _json.Analyze(ctx.ForLinkedFile(path, content)))
                {
                    var meta = new Dictionary<string, string>(f.Metadata, StringComparer.OrdinalIgnoreCase)
                    {
                        ["linkedFrom"] = ctx.FilePath,
                        ["userSecretsId"] = id,
                    };
                    findings.Add(f with { Metadata = meta, Note = f.Note ?? "From dotnet user-secrets (developer secrets stored in a user profile)." });
                }
            }
        }
        return findings;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")]
    private static partial Regex SafeId();
}

/// <summary>Where dotnet user-secrets keeps secrets.json for each user profile on this machine.</summary>
public static class UserSecretsLocator
{
    /// <summary>The UserSecrets folders of every profile that can be listed (skips ones access is denied to).</summary>
    public static IEnumerable<string> SecretRoots()
    {
        var roots = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            var profiles = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
            foreach (var p in SafeDirs(profiles)) roots.Add(Path.Combine(p, "AppData", "Roaming", "Microsoft", "UserSecrets"));
            var appData = Environment.GetEnvironmentVariable("APPDATA");
            if (!string.IsNullOrEmpty(appData)) roots.Add(Path.Combine(appData, "Microsoft", "UserSecrets"));
        }
        else
        {
            foreach (var p in SafeDirs("/home").Append("/root").Append(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)))
                roots.Add(Path.Combine(p, ".microsoft", "usersecrets"));
        }
        return roots.Where(r => !string.IsNullOrEmpty(r)).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>The current user's UserSecrets folder.</summary>
    public static string CurrentUserRoot() => OperatingSystem.IsWindows()
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "UserSecrets")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".microsoft", "usersecrets");

    /// <summary>
    /// Runs 'dotnet user-secrets list --id ID --json' (no project evaluation, so no project code runs) and returns the JSON
    /// between its //BEGIN and //END markers, or null when the CLI is missing or the id has no secrets.
    /// </summary>
    public static string? ReadViaCli(string userSecretsId, TimeSpan timeout)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (var a in new[] { "user-secrets", "list", "--id", userSecretsId, "--json" }) psi.ArgumentList.Add(a);
            psi.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
            psi.Environment["DOTNET_NOLOGO"] = "1";
            using var p = System.Diagnostics.Process.Start(psi);
            if (p is null) return null;
            var stdout = p.StandardOutput.ReadToEndAsync();
            if (!p.WaitForExit(timeout)) { p.Kill(entireProcessTree: true); return null; }
            var text = stdout.Result;
            var begin = text.IndexOf("//BEGIN", StringComparison.Ordinal);
            var end = text.IndexOf("//END", StringComparison.Ordinal);
            if (p.ExitCode != 0 || begin < 0 || end <= begin) return null;
            return text[(begin + "//BEGIN".Length)..end].Trim();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { return null; }
    }

    public static IEnumerable<string> CandidatePaths(string userSecretsId) =>
        SecretRoots().Select(r => Path.Combine(r, userSecretsId, "secrets.json"));

    private static IEnumerable<string> SafeDirs(string? parent)
    {
        if (string.IsNullOrEmpty(parent)) return [];
        try { return Directory.GetDirectories(parent); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }
}
