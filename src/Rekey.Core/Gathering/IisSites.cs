using System.Xml.Linq;
using Rekey.Core.Detection;

namespace Rekey.Core.Gathering;

/// <summary>The folders of IIS's sites, from its applicationHost.config.</summary>
public static class IisSites
{
    /// <summary>The physical path of every site, application and virtual directory. They are often outside inetpub, and can be on another computer.</summary>
    public static IEnumerable<string> Folders(XDocument applicationHost) =>
        applicationHost.Descendants().Where(e => e.Name.LocalName == "virtualDirectory").Select(v => (string?)v.Attribute("physicalPath")).Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => Expand(p!.Trim()));

    /// <summary>The same as this system has them, in WSL below /mnt/c. Without those on other computers.</summary>
    public static IEnumerable<string> FoldersHere(XDocument applicationHost) =>
        Folders(applicationHost).Select(f => ExtraFolders.On(PathKey.Posix(f), OperatingSystem.IsWindows())).OfType<string>().Distinct(ExtraFolders.Same);

    /// <summary>IIS writes %SystemDrive%\inetpub\wwwroot. Linux doesn't know that variable.</summary>
    internal static string Expand(string folder) => Environment.ExpandEnvironmentVariables(OperatingSystem.IsWindows() ? folder : folder.Replace("%SystemDrive%", "C:", StringComparison.OrdinalIgnoreCase));
}
