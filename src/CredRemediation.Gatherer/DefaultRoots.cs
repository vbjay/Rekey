using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Core.Metadata;
using System.Xml;
using System.Xml.Linq;

namespace CredRemediation.Gatherer;

/// <summary>
/// Where to look when no --root is given. Windows: IIS with every site's physical path, the .NET Framework config folders, and other web servers that are installed.
/// Linux: the web servers and services it has, with their sites. Both: dotnet user-secrets, and the folders in the config.
/// </summary>
internal static class DefaultRoots
{
    /// <param name="configured">Folders from the config, as POSIX paths.</param>
    public static List<string> Get(Serilog.ILogger log, IReadOnlyList<string> configured)
    {
        var own = Present(configured, log, OperatingSystem.IsWindows());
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
            sites.AddRange(CredRemediation.Core.Gathering.UserSecretsLocator.SecretRoots().Where(Directory.Exists));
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
        roots.AddRange(CredRemediation.Core.Gathering.UserSecretsLocator.SecretRoots());
        return roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// The configured folders this computer has. One list serves all computers, so a missing one is no error; one that can't be looked at is.
    /// </summary>
    internal static List<string> Present(IReadOnlyList<string> configured, Serilog.ILogger log, bool windows)
    {
        var found = new List<string>();
        foreach (var folder in configured)
        {
            if (ExtraFolders.On(folder, windows) is not { } path) { log.Information("Folder from the config, not for this system: {Folder}", folder); continue; }
            try
            {
                File.GetAttributes(path);
                found.Add(path);
                log.Information("Folder from the config: {Folder}", path);
            }
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { log.Information("Folder from the config, not on this computer: {Folder}", path); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                log.Warning("Could not read {Folder} from the config: {Error}", path, ex.Message);
                Problems.Enqueue(new(path, "Folder from the config, not read: " + ex.Message));
            }
        }
        return found;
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
