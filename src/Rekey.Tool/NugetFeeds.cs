using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Rekey.Tool;

/// <summary>Takes the feeds from a NuGet.Config, and nothing else: no logins, keys or proxies. For scripts/nuget-feeds.sh and scripts/docker-up.sh.</summary>
/// <param name="Config">The nuget.config for src/Analyzers/3rdParty.</param>
/// <param name="Hosts">Their servers, for the firewall.</param>
/// <param name="Notes">What was left out, and which feeds need a login. Never with the login.</param>
internal sealed record NugetFeeds(string Config, string Hosts, IReadOnlyList<string> Notes)
{
    /// <summary>In the files made here, so the script doesn't replace one that somebody wrote.</summary>
    public const string Mark = "Made by scripts/nuget-feeds.sh";
    public const string LoginPrefix = "NuGetPackageSourceCredentials_";

    public static NugetFeeds Read(Stream from)
    {
        XDocument doc;
        try
        {
            using var reader = XmlReader.Create(from, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 4 << 20 });
            doc = XDocument.Load(reader);
        }
        catch (XmlException) { throw new InvalidDataException("This isn't a NuGet.Config: it can't be read as XML."); }
        IEnumerable<XElement> In(string section) => doc.Root!.Elements().Where(e => Same(e.Name.LocalName, section)).Elements();
        static string? Of(XElement e, string name) => e.Attributes().FirstOrDefault(a => Same(a.Name.LocalName, name))?.Value;

        var off = In("disabledPackageSources").Where(e => Same(Of(e, "value"), "true")).Select(e => Of(e, "key")).ToList();
        var logins = In("packageSourceCredentials").Select(e => XmlConvert.DecodeName(e.Name.LocalName)).ToList();
        var (notes, names, hosts, sources) = (new List<string>(), new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase), new List<string>(), new List<XElement>());
        foreach (var add in In("packageSources").Where(e => Same(e.Name.LocalName, "add")))
        {
            if (Of(add, "key") is not { Length: > 0 } key || Of(add, "value") is not { Length: > 0 } value || names.ContainsKey(key)) continue;
            if (off.Contains(key, StringComparer.OrdinalIgnoreCase)) { notes.Add($"{key}: left out, it is turned off"); continue; }
            if (!Uri.TryCreate(value, UriKind.Absolute, out var url) || url.IsFile) { notes.Add($"{key}: left out, it is a folder on this computer"); continue; }
            if (url.Scheme != Uri.UriSchemeHttps) { notes.Add($"{key}: left out, only https:// feeds can be used"); continue; }
            if (NugetHosts.Split($"{url.IdnHost}:{url.Port}") is not { } at) { notes.Add($"{key}: left out, its server has no name"); continue; }
            if (url.UserInfo.Length > 0 || url.Query.Length > 0) notes.Add($"{key}: the login or key in its address was left out");
            // The name is part of an environment variable's name when the feed needs a login.
            var name = string.Concat(key.Select(c => char.IsAsciiLetterOrDigit(c) ? c : '_'));
            for (var (n, first) = (2, name); names.Values.Contains(name, StringComparer.OrdinalIgnoreCase); n++) name = $"{first}_{n}";
            names[key] = name;
            sources.Add(new XElement("add", new XAttribute("key", name), new XAttribute("value", new UriBuilder(url) { UserName = "", Password = "", Query = "", Fragment = "" }.Uri.AbsoluteUri),
                Of(add, "protocolVersion") is { } v && v.All(char.IsAsciiDigit) ? new XAttribute("protocolVersion", v) : null));
            hosts.Add(at.Port == 443 ? at.Host : $"{at.Host}:{at.Port}");
            if (logins.Contains(key, StringComparer.OrdinalIgnoreCase)) notes.Add($"{key}: needs a login, which was not copied. Give it in the variable {LoginPrefix}{name}");
        }
        if (sources.Count == 0) throw new InvalidDataException("There are no feeds in it that can be used." + string.Concat(notes.Select(n => "\n  " + n)));

        // Which feed a package may come from: without it, someone could put a package with the name of one of yours on another feed.
        var mapping = In("packageSourceMapping").Where(e => Same(e.Name.LocalName, "packageSource") && names.ContainsKey(Of(e, "key") ?? ""))
            .Select(e => new XElement("packageSource", new XAttribute("key", names[Of(e, "key")!]), e.Elements().Select(p => Of(p, "pattern")).OfType<string>().Select(p => new XElement("package", new XAttribute("pattern", p))))).ToList();
        var made = new XElement("configuration", new XComment($" {Mark}. Feeds only, no logins. "), new XElement("packageSources", new XElement("clear"), sources),
            mapping.Count > 0 ? new XElement("packageSourceMapping", new XElement("clear"), mapping) : null);
        return new(made + "\n", string.Join(',', hosts.Distinct()), notes);
    }

    /// <summary>'feed=Username=...;Password=...' on each line, from docker-up.sh, as the variables that NuGet reads.</summary>
    public static IReadOnlyDictionary<string, string> Logins(string? lines) => (lines ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
        .Select(l => l.Split('=', 2)).Where(p => p.Length == 2 && p[0].Length > 0).GroupBy(p => p[0]).ToDictionary(g => LoginPrefix + g.Key, g => g.Last()[1]);

    private static bool Same(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
