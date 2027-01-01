using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Xml.Linq;
using Rekey.Core.Analyzers;

namespace Rekey.Core.Gathering;

/// <summary>Where a site gets one of its machine keys. Never the key itself.</summary>
/// <param name="State"><see cref="Set"/>, <see cref="Auto"/> or <see cref="Unknown"/>.</param>
/// <param name="From">The file that says so. Null for ASP.NET's own default.</param>
public sealed record SiteKey(string State, string? From)
{
    /// <summary>A key is written in the file.</summary>
    public const string Set = "set";
    /// <summary>ASP.NET makes the key itself, so no two computers have the same.</summary>
    public const string Auto = "autoGenerate";
    /// <summary>The section is encrypted, or in a file that couldn't be read, or the site has no key and the computer's own configuration is out of reach.</summary>
    public const string Unknown = "unknown";
}

/// <summary>The machine keys that an ASP.NET site uses: its own, those of the computer, or ASP.NET's default when neither says anything.</summary>
/// <param name="Site">IIS's name for it with its path, such as "Default Web Site/shop". Null when IIS doesn't know it, or can't be asked.</param>
public sealed record SiteMachineKeys(string File, string? Site, SiteKey ValidationKey, SiteKey DecryptionKey, string Validation, string Decryption, string? CompatibilityMode)
{
    /// <summary>The part of a bundle's metadata that lists these.</summary>
    public const string Section = "machineKeys";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    internal static JsonNode ToJson(IReadOnlyList<SiteMachineKeys> sites) => JsonSerializer.SerializeToNode(sites, Json)!;

    /// <summary>Reads them back from a bundle's metadata. Empty when there are none, or when they aren't what they should be.</summary>
    public static IReadOnlyList<SiteMachineKeys> Read(string metadata)
    {
        try
        {
            return JsonNode.Parse(metadata) is JsonObject o && o[Section] is JsonArray a
                ? a.Deserialize<List<SiteMachineKeys?>>(Json)!.OfType<SiteMachineKeys>().Where(s => s is { File: not null, ValidationKey.State: not null, DecryptionKey.State: not null }).ToList() : [];
        }
        catch (JsonException) { return []; }
    }
}

/// <summary>Works out which machine keys each site uses, as ASP.NET does: attribute by attribute, from the site's web.config up to the computer's machine.config.</summary>
internal sealed class MachineKeyReader(string? windowsFolder)
{
    private static readonly StringComparer SamePath = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    private static readonly string[] Keys = ["validationKey", "decryptionKey"];

    /// <param name="Attributes">Of its machineKey. For the keys only their state.</param>
    /// <param name="From">The file they are in.</param>
    /// <param name="Source">Another file they are in instead, which the scan reads.</param>
    private sealed record Config(bool AspNet, string? Framework, IReadOnlyDictionary<string, string>? Attributes, string From, string? Source = null);

    private sealed record IisApp(string Name, string Folder, string? Runtime, bool Is32Bit);

    private readonly Dictionary<string, Config> _configs = new(SamePath);
    private readonly Dictionary<string, IReadOnlyDictionary<string, string>> _linked = new(SamePath);

    /// <summary>Where Windows is, also around WSL. Null on a Linux without it, where the sites can only be copies or on a share.</summary>
    public static string? WindowsHere() => OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : Directory.Exists(WslWindows) ? WslWindows : null;

    private const string WslWindows = "/mnt/c/Windows";

    /// <summary>In WSL, a site in Linux's own folders isn't one that this Windows runs.</summary>
    private bool OfThisWindows(string file) => windowsFolder is not null && (windowsFolder != WslWindows || Detection.PathKey.IsOnDrive(file));

    public static bool Knows(string path) => Path.GetFileName(path).ToLowerInvariant() is "web.config" or "machine.config";

    public void Add(string path, string content)
    {
        XDocument doc;
        try { doc = SafeXml.Load(content); } catch (FormatException) { return; } // the analyzer reports it
        // One for another part of the site, or for a site by name, says nothing about this one.
        var element = Named(doc, "machineKey").FirstOrDefault(e => !e.Ancestors().Where(l => l.Name.LocalName == "location").Any(l => (string?)l.Attribute("path") is { Length: > 0 } p && p != "."));
        // The scan decides whether that file may be opened, and says what is in it: see AddLinked.
        var source = (string?)element?.Attribute("configSource") is { Length: > 0 } s ? Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!, s.Trim().Replace('\\', Path.DirectorySeparatorChar))) : null;
        var framework = Named(doc, "httpRuntime").Concat(Named(doc, "compilation")).Select(e => (string?)e.Attribute("targetFramework")).FirstOrDefault(v => !string.IsNullOrWhiteSpace(v));
        // ASP.NET Core has its own way of protecting cookies. Its web.config is only for IIS.
        _configs[path] = new(Named(doc, "system.web").Any() && !Named(doc, "aspNetCore").Any(), framework, element is null ? null : AttributesOf(element), path, source);
    }

    /// <summary>Whatever its namespace: old web.config files have one. Comments, such as a commented-out template, aren't elements.</summary>
    private static IEnumerable<XElement> Named(XDocument doc, string name) => doc.Descendants().Where(e => e.Name.LocalName == name);

    /// <summary>A file that may be linked to. Which one names it can turn out later.</summary>
    /// <param name="path">Its real path.</param>
    public void AddLinked(string path, string content)
    {
        if (!content.Contains("machineKey", StringComparison.Ordinal)) return;
        try { if (SafeXml.Load(content).Root is { Name.LocalName: "machineKey" } root) _linked[path] = AttributesOf(root); } catch (FormatException) { }
    }

    private static Dictionary<string, string> AttributesOf(XElement element)
    {
        if (element.HasElements || element.Attribute("configProtectionProvider") is not null) return Keys.ToDictionary(k => k, _ => SiteKey.Unknown);
        return element.Attributes().Where(a => !a.IsNamespaceDeclaration).DistinctBy(a => a.Name.LocalName).ToDictionary(a => a.Name.LocalName,
            a => !Keys.Contains(a.Name.LocalName) ? a.Value.Trim() : a.Value.Trim().StartsWith("AutoGenerate", StringComparison.OrdinalIgnoreCase) ? SiteKey.Auto : SiteKey.Set);
    }

    /// <summary>With what its linked file says in its place.</summary>
    private Config Whole(Config c) => c.Source is not { } s ? c
        : c with { From = s, Attributes = _linked.GetValueOrDefault(RealPath.Of(s) ?? s) ?? Keys.ToDictionary(k => k, _ => SiteKey.Unknown) };

    /// <summary>The computer's own configuration files, which every site gets its settings from. They also matter when only some folders are scanned.</summary>
    public IReadOnlyList<string> MachineLevelFiles() => windowsFolder is null || !_configs.Any(c => c.Value.AspNet && OfThisWindows(c.Key)) ? [] :
        [.. from bits in new[] { "Framework64", "Framework" }
            from version in new[] { "v4.0.30319", "v2.0.50727" }
            from name in new[] { "web.config", "machine.config" }
            let file = Path.Combine(windowsFolder, "Microsoft.NET", bits, version, "Config", name)
            where File.Exists(file)
            select file];

    public IReadOnlyList<SiteMachineKeys> Sites()
    {
        var apps = IisApps();
        var machine = MachineLevelFiles().ToHashSet(SamePath);
        List<SiteMachineKeys> sites = [];
        foreach (var (file, config) in _configs.OrderBy(c => c.Key, StringComparer.Ordinal))
        {
            if (!config.AspNet || !Path.GetFileName(file).Equals("web.config", StringComparison.OrdinalIgnoreCase) || machine.Contains(file)) continue;
            var folder = Path.GetDirectoryName(file)!;
            var app = OfThisWindows(file) ? apps.FirstOrDefault(a => a.Folder == RealFolder(folder)) : null;
            if (app?.Runtime == "") continue; // a pool without managed code
            List<Config> chain = [config];
            for (var up = Path.GetDirectoryName(folder); up is not null; up = Path.GetDirectoryName(up))
                if (_configs.TryGetValue(Path.Combine(up, Path.GetFileName(file)), out var parent) && !machine.Contains(Path.Combine(up, Path.GetFileName(file)))) chain.Add(parent);
            if (chain.Count > 1 && app is null && config.Attributes is null) continue; // a folder of a site that is in the list
            var v2 = app?.Runtime is { } r ? r.StartsWith("v2", StringComparison.OrdinalIgnoreCase)
                : config.Framework is null && machine.Any(m => m.Contains("v2.0.50727", StringComparison.Ordinal)) && !(machine.Count(m => m.Contains("v4.0.30319", StringComparison.Ordinal)) > 0 && chain.Any(c => c.Framework is not null));
            var known = false; // without the machine.config there is no telling that ASP.NET makes a key
            foreach (var name in new[] { "web.config", "machine.config" })
                foreach (var bits in app?.Is32Bit == true ? new[] { "Framework", "Framework64" } : ["Framework64", "Framework"])
                    if (OfThisWindows(file) && _configs.TryGetValue(Path.Combine(windowsFolder!, "Microsoft.NET", bits, v2 ? "v2.0.50727" : "v4.0.30319", "Config", name), out var level)) { chain.Add(level); known |= name == "machine.config"; break; }

            chain = chain.ConvertAll(Whole);
            Config? Has(string attribute) => chain.FirstOrDefault(c => c.Attributes?.ContainsKey(attribute) == true);
            string? Value(string attribute) => Has(attribute)?.Attributes![attribute];
            SiteKey Key(string attribute) => Has(attribute) is { } c ? new(c.Attributes![attribute], c.From) : new(known ? SiteKey.Auto : SiteKey.Unknown, null);
            sites.Add(new(file, app?.Name, Key("validationKey"), Key("decryptionKey"), Value("validation") ?? (v2 ? "SHA1" : "HMACSHA256"), Value("decryption") ?? "Auto", Value("compatibilityMode")));
        }
        return sites;
    }

    /// <summary>A site's folder is often a link to its newest release. The scan can have come to its files by either.</summary>
    private static string RealFolder(string folder) =>
        Detection.PathKey.Of(ExtraFolders.On(Detection.PathKey.Posix(folder), OperatingSystem.IsWindows()) is { } here ? RealPath.Of(here) ?? here : folder);

    /// <summary>Set when there are ASP.NET sites but IIS's file can't be read. In WSL being root doesn't help: Windows goes by the account that started WSL.</summary>
    public Models.GatherError? Problem { get; private set; }

    /// <summary>What IIS runs, and how. Only administrators can read it, so without them the sites have no names and the version is a guess.</summary>
    private List<IisApp> IisApps()
    {
        if (windowsFolder is null || !_configs.Any(c => c.Value.AspNet && OfThisWindows(c.Key))) return [];
        var file = Path.Combine(windowsFolder, "System32", "inetsrv", "config", "applicationHost.config");
        try
        {
            var doc = SafeXml.Load(File.ReadAllText(file));
            var pools = Named(doc, "applicationPools").Elements("add").Where(p => p.Attribute("name") is not null).DistinctBy(p => p.Attribute("name")!.Value).ToDictionary(p => p.Attribute("name")!.Value, StringComparer.OrdinalIgnoreCase);
            var poolDefaults = Named(doc, "applicationPoolDefaults").FirstOrDefault();
            string? Pool(string? pool, string attribute) => (string?)pools.GetValueOrDefault(pool ?? "")?.Attribute(attribute) ?? (string?)poolDefaults?.Attribute(attribute);
            var defaultPool = (string?)Named(doc, "sites").Elements("applicationDefaults").FirstOrDefault()?.Attribute("applicationPool");
            return [.. from site in Named(doc, "sites").Elements("site")
                       from app in site.Elements("application")
                       let folder = (string?)app.Elements("virtualDirectory").FirstOrDefault(v => (string?)v.Attribute("path") == "/")?.Attribute("physicalPath")
                       where !string.IsNullOrWhiteSpace(folder)
                       let pool = (string?)app.Attribute("applicationPool") ?? defaultPool
                       select new IisApp($"{(string?)site.Attribute("name")}{((string?)app.Attribute("path"))?.TrimEnd('/')}",
                           RealFolder(IisSites.Expand(folder).TrimEnd('\\', '/')), Pool(pool, "managedRuntimeVersion"),
                           string.Equals(Pool(pool, "enable32BitAppOnWin64"), "true", StringComparison.OrdinalIgnoreCase))];
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return []; } // no IIS
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException)
        {
            Problem = new(file, $"IIS's list of sites was not read, so machine keys are matched by the sites' folders and which .NET a site runs is a guess: {ex.Message}"
                + (windowsFolder == WslWindows ? " In WSL, start it from a Windows terminal that runs as administrator; root isn't enough." : ""));
            return [];
        }
    }
}
