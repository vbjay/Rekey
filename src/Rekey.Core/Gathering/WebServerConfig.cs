using System.Text.RegularExpressions;

namespace Rekey.Core.Gathering;

/// <summary>What the configuration of nginx, Apache, Caddy and the services around them says about where sites are.</summary>
public static partial class WebServerConfig
{
    // The folder a server shows is often only a part of the site, and its settings are kept one above.
    private static readonly HashSet<string> Shown = new(StringComparer.OrdinalIgnoreCase) { "public", "public_html", "web", "webroot", "html", "www", "wwwroot", "dist", "build", "static", "pub" };

    /// <summary>Apache's own variables. WampServer writes all its paths with ${INSTALL_DIR}.</summary>
    public static IReadOnlyDictionary<string, string> Variables(IEnumerable<string> texts)
    {
        var defined = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var m in texts.SelectMany(t => Define().Matches(t))) defined.TryAdd(m.Groups["name"].Value, m.Groups["value"].Value.Trim('"'));
        return defined;
    }

    /// <summary>The folders of sites and services, and files with their environment, as they are written.</summary>
    public static IEnumerable<string> Folders(string text) => Folder().Matches(text).Select(m => m.Groups["path"].Value.Trim().Trim('"', '\''));

    /// <summary>With the variables filled in. Without the paths that only the server itself can work out.</summary>
    public static List<string> Filled(IEnumerable<string> paths, IReadOnlyDictionary<string, string> variables) =>
        paths.Select(p => Variable().Replace(p, m => variables.GetValueOrDefault(m.Groups[1].Value, m.Value))).Where(p => p.Length > 0 && p.IndexOfAny(['$', '*', '%']) < 0).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>The site that a shown folder belongs to: /srv/shop for /srv/shop/public.</summary>
    /// <param name="path">With forward slashes.</param>
    public static string Whole(string path)
    {
        path = path.TrimEnd('/');
        var at = path.LastIndexOf('/');
        if (at <= 0 || !Shown.Contains(path[(at + 1)..])) return path;
        return WideFolders.Has(path[..at]) ? path : path[..at];
    }

    [GeneratedRegex("""^[ \t]*Define[ \t]+(?<name>\w+)[ \t]+(?<value>"[^"\r\n]+"|\S+)""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Define();

    [GeneratedRegex(@"\$\{(\w+)\}")]
    private static partial Regex Variable();

    /// <summary>nginx: root, alias. Apache: DocumentRoot, Alias, WSGI. Caddy: root. systemd: WorkingDirectory, EnvironmentFile, CATALINA_BASE. supervisor: directory.</summary>
    [GeneratedRegex("""(?:^|[{;])[ \t]*(?:(?:root|alias)[ \t]+(?:\*[ \t]+)?(?<path>"[^"\r\n]+"|[^;\s]+)|DocumentRoot[ \t]+(?<path>"[^"\r\n]+"|\S+)|(?:Alias|ScriptAlias|WSGIScriptAlias)[ \t]+\S+[ \t]+(?<path>"[^"\r\n]+"|\S+)|(?:WorkingDirectory|EnvironmentFile)[ \t]*=[ \t]*-?(?<path>\S+)|Environment[ \t]*=[ \t]*["']?CATALINA_(?:BASE|HOME)=(?<path>[^\s"']+)|directory[ \t]*=[ \t]*(?<path>\S+))""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Folder();
}
