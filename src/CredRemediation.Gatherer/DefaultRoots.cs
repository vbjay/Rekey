using System.Xml;
using System.Xml.Linq;

namespace CredRemediation.Gatherer;

/// <summary>Where to look when no --root is given: IIS, the .NET Framework config folders and every IIS site's physical path.</summary>
internal static class DefaultRoots
{
    public static List<string> Get(Serilog.ILogger log)
    {
        if (!OperatingSystem.IsWindows())
        {
            log.Information("No --root given; scanning the current directory (default IIS/.NET locations only exist on Windows).");
            return [Environment.CurrentDirectory];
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
        // dotnet user-secrets of every profile, including projects no longer on disk.
        roots.AddRange(CredRemediation.Core.Gathering.UserSecretsLocator.SecretRoots());
        return roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Physical paths of every virtual directory in applicationHost.config (sites often live outside inetpub).</summary>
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
            log.Warning("Could not read IIS site list from {File}: {Error}", applicationHostConfig, ex.Message);
            return [];
        }
    }
}
