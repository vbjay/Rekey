using System.Security.Cryptography;
using System.Text.Json;
using System.Xml.Linq;
using Rekey.Core;
using Rekey.Core.Analyzers;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>An added analyzer pack: a DLL copied into the deployment, wherever it came from.</summary>
internal sealed record AnalyzerPack
{
    public required string Name { get; init; }
    /// <summary>Of the NuGet package it is from.</summary>
    public string? Version { get; init; }
    /// <summary>The project in src/Analyzers/3rdParty it was built from, and the hash of its source.</summary>
    public string? Project { get; init; }
    public string? ProjectSha256 { get; init; }
    /// <summary>What the DLL was when it was added. The build stops when it is something else.</summary>
    public string? Sha256 { get; init; }
    /// <summary>The classes with the analyzers in it. Empty for a DLL that others only need.</summary>
    public List<string> Analyzers { get; init; } = [];
    /// <summary>The DLLs it needs that a gatherer doesn't have by itself.</summary>
    public List<string> Needs { get; init; } = [];
    /// <summary>One that comes with rekey-scan, and is not to be built in.</summary>
    public bool LeftOut { get; init; }
}

/// <summary>
/// The analyzers a deployment adds to its gatherers or leaves out of them, kept in config/analyzers ('rekey analyzers'). They are compiled into rekey-scan when it is built,
/// so on the scanned servers nothing can be added to it. Their code runs on every scanned server, so the list is signed with the key that signs gatherer configs,
/// and it has the hash of every DLL: who can write in the folder, but doesn't have that key, can't add one.
/// </summary>
internal sealed class AnalyzerPacks(Deployment d)
{
    /// <summary>The ones rekey-scan comes with, as in its project file.</summary>
    public static readonly string[] Own =
    [
        "Rekey.Analyzers.AppSettings", "Rekey.Analyzers.Ini", "Rekey.Analyzers.KeyValue", "Rekey.Analyzers.LoginFiles",
        "Rekey.Analyzers.PlainText", "Rekey.Analyzers.Scripts", "Rekey.Analyzers.Sql",
        "Rekey.Analyzers.UserSecrets", "Rekey.Analyzers.WebCode", "Rekey.Analyzers.WebConfig", "Rekey.Analyzers.XmlFiles",
        "Rekey.Analyzers.Yaml",
    ];

    private string Folder => Path.Combine(d.Config, "analyzers");
    private string ListFile => Path.Combine(Folder, "packs.json");
    private string Dll(string name) => Path.Combine(Folder, name + ".dll");

    /// <summary>One change at a time: the API answers several viewers.</summary>
    private static readonly Lock Changing = new();

    private const string Kind = "rekey-analyzer-packs-1";

    /// <summary>The list as it is kept, with its signature. Null when there is nothing on it.</summary>
    public string? SignedList => File.Exists(ListFile) ? File.ReadAllText(ListFile) : null;

    public IReadOnlyList<AnalyzerPack> List() => SignedList is not { } signed ? []
        : Read(signed, File.Exists(d.ConfigSigningPublicKey) ? File.ReadAllText(d.ConfigSigningPublicKey) : "")
          ?? throw new InvalidDataException($"The list of extra analyzers in {Folder} was changed outside Rekey: its signature is not valid. Nothing is built with it. Find out who did that; then delete that folder and add your analyzers again.");

    /// <summary>What is on a signed list. Null when the signature isn't valid.</summary>
    public static IReadOnlyList<AnalyzerPack>? Read(string? signed, string publicKeyPem) => signed is null ? []
        : SignedText.Read(Kind, signed, publicKeyPem) is { } f ? JsonSerializer.Deserialize<List<AnalyzerPack>>(f.Content, IntakeConfig.Json) : null;

    private void Save(IEnumerable<AnalyzerPack> packs)
    {
        var list = packs.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
        Directory.CreateDirectory(Folder);
        if (list.Count == 0) { File.Delete(ListFile); return; }
        using var key = Setup.ConfigSigningKey(d);
        File.WriteAllText(ListFile, Sign(list, key));
    }

    internal static string Sign(IReadOnlyList<AnalyzerPack> packs, ECDsa key) => SignedText.Sign(Kind, JsonSerializer.Serialize(packs, IntakeConfig.Json), key);

    /// <summary>What differs from the analyzers that rekey-scan comes with, such as "with Acme.Packs 1.2.0, without web.config".</summary>
    public static string Describe(IReadOnlyList<AnalyzerPack> packs) =>
        string.Join(", ", packs.Select(p => (p.LeftOut ? "without " : "with ") + p.Name + (p.Version is null ? "" : " " + p.Version)));

    /// <summary>The added files, to have the gatherer built in another container.</summary>
    public IReadOnlyDictionary<string, byte[]> Dlls() => List().Where(p => !p.LeftOut && File.Exists(Dll(p.Name))).ToDictionary(p => p.Name, p => File.ReadAllBytes(Dll(p.Name)));

    /// <summary>What <see cref="SignedList"/> and <see cref="Dlls"/> gave there. Building checks each file's hash.</summary>
    public void Restore(string? signed, string publicKeyPem, IReadOnlyDictionary<string, byte[]> dlls)
    {
        if (signed is null) return;
        var packs = Read(signed, publicKeyPem) ?? throw new InvalidDataException("the signature of the list of extra analyzers is not valid");
        if (packs.Any(p => p.Name is not { Length: > 0 and <= 200 } n || n is "." or ".." || n.IndexOfAny(['/', '\\', '\0']) >= 0)) throw new ArgumentException("an analyzer pack has no usable name");
        foreach (var folder in new[] { Folder, d.Keys }) Directory.CreateDirectory(folder);
        File.WriteAllText(ListFile, signed);
        File.WriteAllText(d.ConfigSigningPublicKey, publicKeyPem);
        foreach (var p in packs) if (dlls.TryGetValue(p.Name, out var content)) File.WriteAllBytes(Dll(p.Name), content);
    }

    /// <summary>Adds DLLs, together because one may need another. They are read, not loaded.</summary>
    public IReadOnlyList<AnalyzerPack> AddDlls(IReadOnlyCollection<string> files) => Add(Inspect(files));

    /// <summary>Tests and builds a project in src/Analyzers/3rdParty, and adds it with what it needs.</summary>
    public IReadOnlyList<AnalyzerPack> AddProject(string name) => Add(AnalyzerBuilder.Build(new(name, null)), AnalyzerBuilder.Projects().FirstOrDefault(p => Same(p.Name, name))?.Name ?? name, null);

    /// <summary>Every project in src/Analyzers/3rdParty.</summary>
    public IReadOnlyList<AnalyzerPack> AddAll() => AnalyzerBuilder.Projects() is { Count: > 0 } all ? [.. all.SelectMany(p => AddProject(p.Name)).DistinctBy(p => p.Name)]
        : throw new ArgumentException("There are no projects in src/Analyzers/3rdParty, or the 'analyzers' container isn't running (scripts/docker-up.sh --analyzers starts it).");

    /// <summary>The same for a project anywhere on this computer.</summary>
    public IReadOnlyList<AnalyzerPack> AddProjectIn(string folder)
    {
        var file = AnalyzerBuilder.ProjectFile(Path.GetFullPath(folder)) ?? throw new ArgumentException($"There isn't one project (.csproj) in {folder}, or it has only tests.");
        return Add(AnalyzerBuilder.BuildProject(file), Path.GetFileNameWithoutExtension(file), null);
    }

    public IReadOnlyList<AnalyzerPack> AddPackage(string id, string version)
    {
        AnalyzerBuilder.CheckPackage(id, version);
        return Add(AnalyzerBuilder.Build(new(id, version)), null, version);
    }

    internal IReadOnlyList<AnalyzerPack> Add(AnalyzerBuild built, string? project, string? version) =>
        Add([.. built.Dlls.Select(content => Inspect(content, project ?? "The package")).Select(x => x.Pack.Analyzers.Count == 0 ? x
            : (x.Pack with { Version = version, Project = project, ProjectSha256 = built.Sha256 }, x.Content))]);

    /// <summary>The DLLs with analyzers in a folder where something was built, and those they need.</summary>
    /// <param name="what">For the message when there are none.</param>
    public static IReadOnlyList<byte[]> Pick(string folder, string what)
    {
        var found = new List<(AnalyzerPack Pack, byte[] Content)>();
        foreach (var f in Directory.GetFiles(folder, "*.dll").Order(StringComparer.OrdinalIgnoreCase))
        {
            try { found.Add(Inspect(Content(f), Path.GetFileName(f))); }
            catch (ArgumentException) { } // a gatherer has it already
        }
        var picked = found.Where(x => x.Pack.Analyzers.Count > 0).ToList();
        if (picked.Count == 0) throw new InvalidDataException($"There are no analyzers in {what}: no public class implements {nameof(IFileAnalyzer)}.");
        for (var i = 0; i < picked.Count; i++) picked.AddRange(found.Where(x => picked[i].Pack.Needs.Contains(x.Pack.Name, StringComparer.OrdinalIgnoreCase) && !picked.Contains(x)).ToList());
        return [.. picked.Select(x => x.Content)];
    }

    private List<AnalyzerPack> Add(List<(AnalyzerPack Pack, byte[] Content)> added)
    {
        lock (Changing)
        {
            var before = List();
            Directory.CreateDirectory(Folder);
            foreach (var (pack, content) in added) File.WriteAllBytes(Dll(pack.Name), content);
            Save(before.Where(p => !added.Any(a => Same(a.Pack.Name, p.Name))).Concat(added.Select(a => a.Pack)));
            return added.Select(a => a.Pack).ToList();
        }
    }

    /// <summary>For the viewers: what was added or left out, and the projects that can be built and added.</summary>
    public IReadOnlyList<ExtraAnalyzers> Overview() => Overview(AnalyzerBuilder.Projects());

    internal IReadOnlyList<ExtraAnalyzers> Overview(IReadOnlyList<AnalyzerProject> projects)
    {
        var packs = List();
        return [.. packs.Select(p => new ExtraAnalyzers(p.Name, p.Version, p.Analyzers, [.. p.Needs.Where(n => !packs.Any(x => !x.LeftOut && Same(x.Name, n)))], p.LeftOut ? ExtraAnalyzersState.LeftOut
                : projects.Any(x => p.Project is { } own && Same(x.Name, own) && x.Sha256 != p.ProjectSha256) ? ExtraAnalyzersState.Changed : ExtraAnalyzersState.Added, p.Project)),
            .. projects.Where(x => !packs.Any(p => p.Project is { } own && Same(own, x.Name))).Select(x => new ExtraAnalyzers(x.Name, null, [], [], ExtraAnalyzersState.Available, x.Name))];
    }

    /// <summary>Puts one of rekey-scan's own back in.</summary>
    public bool PutBack(string name)
    {
        if (Own.FirstOrDefault(o => Same(o, name)) is null) return false;
        lock (Changing) Save(List().Where(p => !Same(p.Name, name)));
        return true;
    }

    public void Remove(string name)
    {
        lock (Changing) RemoveOne(name);
    }

    /// <summary>Undoes a change, whichever it was: takes out an added pack, or puts back one that was left out.</summary>
    public bool Undo(string name)
    {
        if (!List().Any(p => Same(p.Name, name))) return false;
        if (!PutBack(name)) Remove(name);
        return true;
    }

    private void RemoveOne(string name)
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
        var rest = packs.Where(p => !Same(p.Name, name)).ToList();
        while (rest.RemoveAll(p => p is { LeftOut: false, Analyzers.Count: 0 } && !rest.Any(x => x.Needs.Contains(p.Name, StringComparer.OrdinalIgnoreCase))) > 0) { } // nothing needs them any more
        Save(rest);
        foreach (var gone in packs.Where(p => !p.LeftOut && !rest.Contains(p))) File.Delete(Dll(gone.Name));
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
        var found = files.Select(f => Inspect(Content(f), f)).ToList();
        if (found.All(x => x.Pack.Analyzers.Count == 0)) throw new InvalidDataException($"There are no analyzers in {string.Join(", ", files)}: no public class implements {nameof(IFileAnalyzer)}.");
        return found;
    }

    private static (AnalyzerPack Pack, byte[] Content) Inspect(byte[] content, string file)
    {
        var dll = AnalyzerDll.Read(content, file);
        return (new AnalyzerPack { Name = dll.Name, Sha256 = Sha256Hex.Of(content), Analyzers = [.. dll.Analyzers], Needs = [.. dll.Needs] }, content);
    }

    private static byte[] Content(string file) =>
        new FileInfo(file).Length <= AnalyzerDll.MostBytes ? File.ReadAllBytes(file) : throw new InvalidDataException($"{file} is larger than {AnalyzerDll.MostBytes / 1024 / 1024} MB.");
}
