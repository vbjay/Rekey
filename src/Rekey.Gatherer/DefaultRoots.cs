using Rekey.Core;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Core.Metadata;
using System.Xml;
using System.Xml.Linq;

namespace Rekey.Gatherer;

/// <summary>
/// Where to look when no --root is given. Windows: IIS with every site's physical path, the .NET Framework config folders, and other web servers that are installed.
/// Linux: the web servers and services it has, with their sites. Both: dotnet user-secrets, the folders in the config, and those that the analyzers name.
/// </summary>
internal static class DefaultRoots
{
    /// <param name="configured">Folders from the config, as POSIX paths.</param>
    /// <param name="analyzers">The ones in use, which can name folders too.</param>
    public static List<string> Get(Serilog.ILogger log, IReadOnlyList<string> configured, IReadOnlyList<IFileAnalyzer> analyzers)
    {
        var own = Present(configured, log, OperatingSystem.IsWindows());
        foreach (var a in analyzers) own.AddRange(Present(NamedBy(a, log, Rekey.Core.Gathering.UserSecretsLocator.Homes()), log, OperatingSystem.IsWindows(), $"analyzer {a.Name}"));
        if (!OperatingSystem.IsWindows())
        {
            var sites = WebSites.OnLinux(log, running: Listeners.OnWebPorts());
            if (sites.Count == 0 && own.Count == 0)
            {
                log.Information("No --root given and no website or service found here; scanning the current directory.");
                sites.Add(Environment.CurrentDirectory);
            }
            else if (sites.Count > 0) log.Information("No --root given; scanning the websites and services of this computer: {Folders}", sites);
            sites.AddRange(own);
            sites.AddRange(Rekey.Core.Gathering.UserSecretsLocator.SecretRoots().Where(Directory.Exists));
            return sites.Distinct(StringComparer.Ordinal).ToList();
        }

        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var roots = new List<string>();
        var systemDrive = Path.GetPathRoot(windir) ?? @"C:\";
        roots.Add(Path.Combine(systemDrive, "inetpub"));
        var inetsrvConfig = Path.Combine(windir, "System32", "inetsrv", "config");
        roots.Add(inetsrvConfig);
        foreach (var fw in new[] { "Framework", "Framework64" })
        {
            var dir = Path.Combine(windir, "Microsoft.NET", fw);
            if (!Directory.Exists(dir)) continue;
            foreach (var version in Directory.GetDirectories(dir, "v*"))
                roots.Add(Path.Combine(version, "Config"));
        }

        roots.AddRange(IisSitePaths(Path.Combine(inetsrvConfig, "applicationHost.config"), log));
        roots.AddRange(WebSites.OnWindows(log));
        roots.AddRange(own);
        // dotnet user-secrets of every profile, including projects no longer on disk.
        roots.AddRange(Rekey.Core.Gathering.UserSecretsLocator.SecretRoots());
        return roots.Where(r => Directory.Exists(r) || File.Exists(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// The configured folders this computer has. One list serves all computers, so a missing one is no error; one that can't be looked at is.
    /// </summary>
    /// <param name="from">Who names them.</param>
    internal static List<string> Present(IReadOnlyList<string> configured, Serilog.ILogger log, bool windows, string from = "the config")
    {
        var found = new List<string>();
        foreach (var folder in configured)
        {
            if (ExtraFolders.On(folder, windows) is not { } path) { log.Information("Folder from {From:l}, not for this system: {Folder}", from, folder); continue; }
            try
            {
                File.GetAttributes(path);
                found.Add(path);
                log.Information("Folder from {From:l}: {Folder}", from, path);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { log.Information("Folder from {From:l}, not on this computer: {Folder}", from, path); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log.Warning("Could not read {Folder} from {From:l}: {Error}", path, from, ex.Message);
                Problems.Enqueue(new(path, $"Folder from {from}, not read: {ex.Message}"));
            }
        }
        return found;
    }

    /// <summary>
    /// The folders that an analyzer names, as POSIX paths. Its code can be anybody's, so one that fails or names something else only costs its own folders, and the bundle says so.
    /// </summary>
    internal static List<string> NamedBy(IFileAnalyzer analyzer, Serilog.ILogger log, IEnumerable<string> homes)
    {
        var found = new List<string>();
        try
        {
            foreach (var typed in analyzer.Folders)
            {
                var folder = typed.Trim();
                var ofUsers = folder.StartsWith("~/", StringComparison.Ordinal) || folder.StartsWith(@"~\", StringComparison.Ordinal);
                var below = ofUsers ? folder[2..].Replace('\\', '/').Trim('/') : "";
                foreach (var path in ofUsers ? homes.Select(h => Path.Combine(h, below)) : [folder])
                {
                    var posix = PathKey.Posix(path).TrimEnd('/');
                    // A whole disk or home folder is hardly meant, and would take hours.
                    if (ExtraFolders.Refused(path) is { } why) Refuse(folder, why);
                    else if (ofUsers ? below.Length == 0 : posix.Length == 0 || posix.Length == 6 && PathKey.IsOnDrive(posix)) Refuse(folder, "is everything there. Name the folder that is meant.");
                    else { found.Add(posix); continue; }
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            // The message could hold anything.
            log.Warning("Analyzer {Analyzer} failed to name its folders: {Error}", analyzer.Name, ex.GetType().Name);
            Problems.Enqueue(new("analyzer " + analyzer.Name, $"It failed to name its folders ({ex.GetType().Name}), so some may not have been scanned."));
        }
        return found.Distinct(ExtraFolders.Same).ToList();

        void Refuse(string folder, string why)
        {
            var shown = PlainText.OneLine(folder.Length > 80 ? folder[..80] : folder);
            log.Warning("Analyzer {Analyzer} names a folder that isn't scanned: '{Folder:l}' {Why:l}", analyzer.Name, shown, why);
            Problems.Enqueue(new("analyzer " + analyzer.Name, $"Folder not scanned: '{shown}' {why}"));
        }
    }

    /// <summary>Physical paths of every virtual directory in applicationHost.config (sites often live outside inetpub).</summary>
    /// <summary>What couldn't be read while looking for sites. The gatherer scans once, so one list is enough.</summary>
    internal static System.Collections.Concurrent.ConcurrentQueue<GatherError> Problems { get; } = new();

    internal static void CouldNotRead(Serilog.ILogger log, string what, Exception ex)
    {
        log.Warning("Could not read {Path} while looking for websites: {Error}", what, ex.Message);
        Problems.Enqueue(new(what, "Not read while looking for websites, so sites may be missing: " + ex.Message));
    }

    internal static IEnumerable<string> IisSitePaths(string applicationHostConfig, Serilog.ILogger log)
    {
        if (!File.Exists(applicationHostConfig)) return [];
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
            using var reader = XmlReader.Create(applicationHostConfig, settings);
            var doc = XDocument.Load(reader);
            return doc.Descendants("virtualDirectory")
                .Select(v => (string?)v.Attribute("physicalPath"))
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Select(p => Environment.ExpandEnvironmentVariables(p!))
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException)
        {
            CouldNotRead(log, applicationHostConfig, ex);
            return [];
        }
    }
}
