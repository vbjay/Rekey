using System.Reflection;
using System.Runtime.Loader;
using System.Security.Cryptography;
using System.Text.Json;
using System.Xml.Linq;
using Rekey.Core;
using Rekey.Core.Analyzers;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>An added analyzer pack: a DLL copied into the deployment, or a NuGet package at one exact version.</summary>
internal sealed record AnalyzerPack
{
    public required string Name { get; init; }
    /// <summary>The package version; null for a DLL.</summary>
    public string? Version { get; init; }
    /// <summary>What the DLL was when it was added. The build stops when it is something else.</summary>
    public string? Sha256 { get; init; }
    /// <summary>The analyzers in it. Empty for a DLL that others only need, and for a package, which isn't opened here.</summary>
    public List<string> Analyzers { get; init; } = [];
    /// <summary>One that comes with rekey-scan, and is not to be built in.</summary>
    public bool LeftOut { get; init; }
}

/// <summary>
/// The analyzers a deployment adds to its gatherers or leaves out of them, kept in config/analyzers ('rekey analyzers'). They are compiled into rekey-scan when it is built,
/// so on the scanned servers nothing can be added to it.
/// </summary>
internal sealed class AnalyzerPacks(Deployment d)
{
    /// <summary>The ones rekey-scan comes with, as in its project file.</summary>
    public static readonly string[] Own =
    [
        "Rekey.Analyzers.AppSettings", "Rekey.Analyzers.KeyValue", "Rekey.Analyzers.LoginFiles",
        "Rekey.Analyzers.PlainText", "Rekey.Analyzers.Scripts", "Rekey.Analyzers.Sql",
        "Rekey.Analyzers.UserSecrets", "Rekey.Analyzers.WebCode", "Rekey.Analyzers.WebConfig", "Rekey.Analyzers.XmlFiles",
        "Rekey.Analyzers.Yaml",
    ];

    private string Folder => Path.Combine(d.Config, "analyzers");
    private string ListFile => Path.Combine(Folder, "packs.json");
    private string Dll(string name) => Path.Combine(Folder, name + ".dll");

    public IReadOnlyList<AnalyzerPack> List() => File.Exists(ListFile) ? JsonSerializer.Deserialize<List<AnalyzerPack>>(File.ReadAllText(ListFile), IntakeConfig.Json) ?? [] : [];

    private void Save(IEnumerable<AnalyzerPack> packs)
    {
        Directory.CreateDirectory(Folder);
        File.WriteAllText(ListFile, JsonSerializer.Serialize(packs.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList(), IntakeConfig.Json));
    }

    /// <summary>What differs from the analyzers that rekey-scan comes with, such as "with Acme.Packs 1.2.0, without web.config".</summary>
    public static string Describe(IReadOnlyList<AnalyzerPack> packs) =>
        string.Join(", ", packs.Select(p => (p.LeftOut ? "without " : "with ") + p.Name + (p.Version is null ? "" : " " + p.Version)));

    /// <summary>The added files, to have the gatherer built in another container.</summary>
    public IReadOnlyDictionary<string, byte[]> Dlls() => List().Where(p => p is { LeftOut: false, Version: null } && File.Exists(Dll(p.Name))).ToDictionary(p => p.Name, p => File.ReadAllBytes(Dll(p.Name)));

    /// <summary>What <see cref="List"/> and <see cref="Dlls"/> gave there. Building checks each file's hash.</summary>
    public void Restore(IReadOnlyList<AnalyzerPack> packs, IReadOnlyDictionary<string, byte[]> dlls)
    {
        if (packs.Any(p => p.Name is not { Length: > 0 and <= 200 } n || n is "." or ".." || n.IndexOfAny(['/', '\\', '\0']) >= 0)) throw new ArgumentException("an analyzer pack has no usable name");
        Save(packs);
        foreach (var p in packs) if (dlls.TryGetValue(p.Name, out var content)) File.WriteAllBytes(Dll(p.Name), content);
    }

    /// <summary>Adds DLLs, together because one may need another. Loads them here to see which analyzers they have.</summary>
    public IReadOnlyList<AnalyzerPack> AddDlls(IReadOnlyCollection<string> files)
    {
        var added = Inspect(files);
        Directory.CreateDirectory(Folder);
        foreach (var (pack, content) in added) File.WriteAllBytes(Dll(pack.Name), content);
        Save(List().Where(p => !added.Any(a => Same(a.Pack.Name, p.Name))).Concat(added.Select(a => a.Pack)));
        return added.Select(a => a.Pack).ToList();
    }

    public AnalyzerPack AddPackage(string id, string version)
    {
        if (id.Length is 0 or > 100 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')) throw new ArgumentException($"'{id}' isn't a package name.");
        if (version.Length == 0 || !char.IsAsciiDigit(version[0]) || !version.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+')) throw new ArgumentException($"'{version}' isn't an exact version, such as 1.2.0.");
        var pack = new AnalyzerPack { Name = id, Version = version };
        Save(List().Where(p => !Same(p.Name, id)).Append(pack));
        File.Delete(Dll(id)); // it was a DLL before
        return pack;
    }

    /// <summary>Puts one of rekey-scan's own back in.</summary>
    public bool PutBack(string name)
    {
        if (Own.FirstOrDefault(o => Same(o, name)) is null) return false;
        Save(List().Where(p => !Same(p.Name, name)));
        return true;
    }

    public void Remove(string name)
    {
        var packs = List();
        if (Own.FirstOrDefault(o => Same(o, name)) is { } own)
        {
            var left = packs.Where(p => !Same(p.Name, own)).Append(new AnalyzerPack { Name = own, LeftOut = true }).ToList();
            if (left.All(p => p.LeftOut) && left.Count == Own.Length) throw new ArgumentException("A gatherer needs at least one analyzer. Add another before you leave out the last one.");
            Save(left);
            return;
        }
        if (!packs.Any(p => Same(p.Name, name))) throw new ArgumentException($"No added analyzer pack is named '{name}'.");
        Save(packs.Where(p => !Same(p.Name, name)));
        File.Delete(Dll(packs.First(p => Same(p.Name, name)).Name));
    }

    /// <summary>Writes the build file that puts the packs into rekey-scan. Returns null when there are none.</summary>
    public string? WriteBuildFile(string path)
    {
        var packs = List();
        if (packs.Count == 0) return null;
        var items = new XElement("ItemGroup");
        foreach (var p in packs)
        {
            if (p.LeftOut) { items.Add(new XElement("AnalyzerPack", new XAttribute("Remove", p.Name)), new XElement("ProjectReference", new XAttribute("Remove", $"../Analyzers/{p.Name}/{p.Name}.csproj"))); continue; }
            if (p.Version is { } version)
            {
                items.Add(new XElement("PackageReference", new XAttribute("Include", p.Name), new XAttribute("Version", $"[{version}]")), new XElement("AnalyzerPackage", new XAttribute("Include", p.Name)));
                continue;
            }
            if (!File.Exists(Dll(p.Name)) || Sha256Hex.Of(File.ReadAllBytes(Dll(p.Name))) != p.Sha256)
                throw new InvalidDataException($"{Dll(p.Name)} is missing or not the file that was added. Add it again with 'rekey analyzers add', or remove it.");
            items.Add(new XElement("Reference", new XAttribute("Include", p.Name), new XElement("HintPath", Escape(Dll(p.Name)))));
            if (p.Analyzers.Count > 0) items.Add(new XElement("AnalyzerPack", new XAttribute("Include", p.Name)));
        }
        new XDocument(new XElement("Project", items)).Save(path);
        return path;
    }

    private static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);
    private static string Escape(string path) => string.Concat(path.Select(c => "%$@';?*()".Contains(c) ? $"%{(int)c:X2}" : c.ToString())); // what MSBuild treats specially

    private static List<(AnalyzerPack Pack, byte[] Content)> Inspect(IReadOnlyCollection<string> files)
    {
        var context = new Loader(files.Select(f => Path.GetDirectoryName(Path.GetFullPath(f))!).Distinct().ToList());
        try
        {
            var found = new List<(AnalyzerPack, byte[])>();
            foreach (var f in files)
            {
                var content = File.ReadAllBytes(f);
                Assembly a;
                try { a = context.LoadFromStream(new MemoryStream(content)); }
                catch (BadImageFormatException) { throw new InvalidDataException($"{f} isn't a .NET assembly."); }
                var name = a.GetName().Name!;
                if (name.StartsWith("Rekey.", StringComparison.OrdinalIgnoreCase)) throw new ArgumentException($"{name} is already part of rekey-scan.");
                List<string> analyzers;
                try { analyzers = a.GetExportedTypes().Any(t => t is { IsClass: true, IsAbstract: false } && typeof(IFileAnalyzer).IsAssignableFrom(t)) ? AnalyzerRegistry.Compose(a).Analyzers.Select(x => x.Name).ToList() : []; }
                catch (Exception ex) when (ex is FileNotFoundException or FileLoadException or TypeLoadException or MissingMethodException or System.Composition.Hosting.CompositionFailedException)
                {
                    throw new InvalidDataException($"The analyzers in {f} can't be loaded: {ex.Message} Add the DLLs it needs in the same command, and build it against this rekey's Rekey.Core.", ex);
                }
                found.Add((new AnalyzerPack { Name = name, Sha256 = Sha256Hex.Of(content), Analyzers = analyzers }, content));
            }
            if (found.All(x => x.Item1.Analyzers.Count == 0)) throw new InvalidDataException($"There are no analyzers in {string.Join(", ", files)}: no public class implements {nameof(IFileAnalyzer)}.");
            return found;
        }
        finally { context.Unload(); }
    }

    /// <summary>Finds what the DLLs need beside them. Rekey.Core and .NET come from this program.</summary>
    private sealed class Loader(IReadOnlyList<string> folders) : AssemblyLoadContext("analyzers", isCollectible: true)
    {
        protected override Assembly? Load(AssemblyName name)
        {
            if (name.Name is null || name.Name.StartsWith("Rekey.", StringComparison.OrdinalIgnoreCase)) return null;
            return folders.Select(f => Path.Combine(f, name.Name + ".dll")).FirstOrDefault(File.Exists) is { } file ? LoadFromStream(new MemoryStream(File.ReadAllBytes(file))) : null;
        }
    }
}
