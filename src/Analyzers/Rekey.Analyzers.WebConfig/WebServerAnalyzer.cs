using System.Text.RegularExpressions;
using System.Xml.Linq;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Analyzers;

/// <summary>
/// Follows the configuration of nginx, Apache, Caddy and Tomcat, also as part of WampServer, XAMPP and the like, wherever the scan comes across it: to the folders of their sites,
/// other configuration, private keys and password files. What is secret in the configuration itself, the other analyzers find.
/// </summary>
public sealed partial class WebServerAnalyzer : IFileAnalyzer
{
    public string Name => "web-server";

    public bool RunsAlongside => true;

    public bool CanAnalyze(string filePath)
    {
        var name = Path.GetFileName(filePath).ToLowerInvariant();
        return name is "caddyfile" or ".htaccess" || Path.GetExtension(name) is ".conf" or ".vhost" or ".caddy" || IsTomcat(filePath)
               || Path.GetFileName(Path.GetDirectoryName(filePath))?.StartsWith("sites-", StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>conf/server.xml, and conf/Catalina/localhost/shop.xml for one application.</summary>
    private static bool IsTomcat(string path) => path.ToLowerInvariant().Split('/', '\\') is [.., "server.xml"] or [.., "conf", _, _, [.., '.', 'x', 'm', 'l']];

    public IEnumerable<Finding> Analyze(FileAnalysisContext context)
    {
        if (!context.FollowsLinks) return [];
        foreach (var path in (IsTomcat(context.FilePath) ? OfTomcat(context) : OfServer(context)).Distinct(StringComparer.Ordinal))
            // A server can show a whole disk. That isn't scanned for it.
            if (File.Exists(path) || Directory.Exists(path) && !WideFolders.Has(path)) context.ScanToo(path);
        return [];
    }

    private static IEnumerable<string> OfServer(FileAnalysisContext file)
    {
        var text = file.Content;
        var variables = WebServerConfig.Variables([text]);
        // "root html;" and "conf/extra/ssl.conf" start at the server's own folder.
        var home = WebServerConfig.Filled(ServerRoot().Matches(text).Select(m => m.Groups["path"].Value.Trim('"')), variables).FirstOrDefault(Path.IsPathFullyQualified) ?? HomeOf(file.FilePath);
        var files = WebServerConfig.Filled(NamedFile().Matches(text).Select(m => m.Groups["path"].Value.Trim('"', '\'')), variables);
        var includes = Include().Matches(text).Select(m => m.Groups["path"].Value.Trim('"', '\'')).Select(p => p.IndexOf('*') is var star and >= 0 ? p[..Math.Max(p.LastIndexOf('/', star), 0)] : p);
        // Many programs have a .conf with a "root" or "directory" in it.
        var all = IsServer().IsMatch(text) ? WebServerConfig.Filled(WebServerConfig.Folders(text), variables).Select(WebServerConfig.Whole).Concat(files).Concat(WebServerConfig.Filled(includes, variables)) : files;
        foreach (var path in all.Where(p => p.Length > 0))
            foreach (var from in new[] { home, Path.GetDirectoryName(Path.GetFullPath(file.FilePath)) }.OfType<string>().Distinct(StringComparer.Ordinal)) // nginx includes start beside the file
                if (Full(path, from) is { } full) yield return full;
    }

    private static IEnumerable<string> OfTomcat(FileAnalysisContext file)
    {
        if (HomeOf(file.FilePath) is not { } home) yield break;
        string Filled(string value) => value.Replace("${catalina.base}", home, StringComparison.Ordinal).Replace("${catalina.home}", home, StringComparison.Ordinal);
        XDocument doc;
        try { doc = SafeXml.Load(file.Content); } catch (FormatException) { yield break; } // the analyzer that reads the settings in it reports that
        List<string> bases = [];
        foreach (var host in doc.Descendants("Host"))
            if (Full(Filled((string?)host.Attribute("appBase") ?? "webapps"), home) is { } folder) { bases.Add(folder); yield return folder; }
        if (bases.Count == 0) bases.Add(Path.Combine(home, "webapps"));
        foreach (var app in doc.Descendants("Context"))
            if ((string?)app.Attribute("docBase") is { Length: > 0 } at)
                foreach (var from in bases)
                    if (Full(Filled(at), from) is { } full) yield return full;
        foreach (var key in doc.Descendants().Attributes().Where(a => a.Name.LocalName is "certificateKeyFile" or "certificateKeystoreFile" or "keystoreFile" or "SSLCertificateKeyFile"))
            if (Full(Filled(key.Value), home) is { } full) yield return full;
    }

    /// <summary>The folder above conf, or above etc for XAMPP and the like.</summary>
    private static string? HomeOf(string file)
    {
        for (var dir = Path.GetDirectoryName(Path.GetFullPath(file)); dir is not null; dir = Path.GetDirectoryName(dir))
            if (Path.GetFileName(dir).ToLowerInvariant() is "conf") return Path.GetDirectoryName(dir);
        return null;
    }

    private static string? Full(string path, string from)
    {
        try { return Path.GetFullPath(path.Trim(), from); }
        catch (ArgumentException) { return null; } // not a path at all
    }

    [GeneratedRegex(@"^[ \t]*(?:<(?:VirtualHost|Directory|Location|IfModule)\b|(?:DocumentRoot|ServerRoot|ServerName)[ \t]|(?:server|location[ \t][^{\r\n]{1,500}|http|upstream[ \t][^{\r\n]{1,200})\s*\{|(?:root[ \t]+\*|file_server|reverse_proxy)\b)", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex IsServer();

    [GeneratedRegex("""^[ \t]*ServerRoot[ \t]+(?<path>"[^"\r\n]+"|\S+)""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex ServerRoot();

    [GeneratedRegex("""^[ \t]*(?:SSLCertificateKeyFile|SSLProxyMachineCertificateFile|AuthUserFile|AuthDigestFile|ssl_certificate_key|proxy_ssl_certificate_key|auth_basic_user_file)[ \t]+(?<path>"[^"\r\n]+"|'[^'\r\n]+'|[^\s;]+)""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex NamedFile();

    [GeneratedRegex("""^[ \t]*(?:Include|IncludeOptional|import)[ \t]+(?<path>"[^"\r\n]+"|'[^'\r\n]+'|[^\s;]+)""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Include();
}
