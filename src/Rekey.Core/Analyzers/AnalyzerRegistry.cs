using System.Composition.Convention;
using System.Composition.Hosting;
using System.Reflection;
using System.Text.RegularExpressions;

namespace Rekey.Core.Analyzers;

/// <summary>Holds the analyzers a gatherer run uses and picks the ones that apply to a file.</summary>
public sealed partial class AnalyzerRegistry
{
    /// <summary>The key of the assembly attributes that name the packs built into a program. The gatherer's project file writes them.</summary>
    public const string PackAttribute = "AnalyzerPack";

    private readonly List<IFileAnalyzer> _analyzers = [];

    public IReadOnlyList<IFileAnalyzer> Analyzers => _analyzers;

    public AnalyzerRegistry Register(IFileAnalyzer analyzer)
    {
        if (_analyzers.FirstOrDefault(a => string.Equals(a.Name, analyzer.Name, StringComparison.OrdinalIgnoreCase)) is { } same)
            throw new InvalidOperationException($"Two analyzers are named '{analyzer.Name}': {Describe(same)} and {Describe(analyzer)}.");
        _analyzers.Add(analyzer);
        return this;
    }

    private static string Describe(IFileAnalyzer a) => $"{a.GetType().FullName} in {a.GetType().Assembly.GetName().Name}";

    /// <summary>
    /// Composes (with MEF) every public <see cref="IFileAnalyzer"/> in the given packs. They need no attributes, and a constructor may ask for anything
    /// else the packs export.
    /// </summary>
    public static AnalyzerRegistry Compose(params IReadOnlyCollection<Assembly> packs)
    {
        var conventions = new ConventionBuilder();
        conventions.ForTypesDerivedFrom<IFileAnalyzer>().Export<IFileAnalyzer>().Shared();
        var types = packs.Distinct().SelectMany(p => p.GetExportedTypes()).Where(t => t is { IsClass: true, IsAbstract: false, ContainsGenericParameters: false }).ToList();
        if (packs.FirstOrDefault(p => !types.Any(t => t.Assembly == p && typeof(IFileAnalyzer).IsAssignableFrom(t))) is { } empty)
            throw new InvalidOperationException($"{empty.GetName().Name} has no analyzers: no public class in it implements {nameof(IFileAnalyzer)}.");
        var container = new ContainerConfiguration().WithParts(types, conventions).CreateContainer(); // lives as long as the analyzers do
        var registry = new AnalyzerRegistry();
        foreach (var a in container.GetExports<IFileAnalyzer>().OrderBy(a => a.GetType().FullName, StringComparer.Ordinal)) registry.Register(a);
        return registry;
    }

    /// <summary>The packs built into a program. Only those: a DLL put beside it is never looked at.</summary>
    public static AnalyzerRegistry BuiltInto(Assembly program) =>
        Compose(program.GetCustomAttributes<AssemblyMetadataAttribute>().Where(m => m is { Key: PackAttribute, Value: not null }).Select(m => Assembly.Load(m.Value!)).ToList());

    public IEnumerable<IFileAnalyzer> For(string filePath)
    {
        var all = _analyzers.Where(a => !a.RunsAlongside && a.CanAnalyze(filePath)).ToList();
        return all.Any(a => !a.IsFallback) ? all.Where(a => !a.IsFallback) : all;
    }

    /// <summary>Those that run beside whichever are chosen for a file.</summary>
    /// <param name="pieces">The file is read in pieces.</param>
    public IEnumerable<IFileAnalyzer> Alongside(string filePath, bool pieces) => _analyzers.Where(a => a.RunsAlongside && (!pieces || a.ReadsPieces) && a.CanAnalyze(filePath));

    /// <summary>
    /// The analyzers for a text that none knows by its name: by the name it had before somebody made a copy (web.config.bak), then by how it starts.
    /// Empty when only the analyzer for any text is left.
    /// </summary>
    /// <returns>ByName: it is a copy of a file that they know.</returns>
    public (IReadOnlyList<IFileAnalyzer> Analyzers, bool ByName) Recognize(string filePath, string start)
    {
        var name = Path.GetFileName(filePath);
        var before = CopyMark().Replace(name, "");
        if (before.Length > 0 && before != name && _analyzers.Where(a => !a.IsFallback && !a.RunsAlongside && a.CanAnalyze(Path.Combine(Path.GetDirectoryName(filePath) ?? "", before))).ToList() is { Count: > 0 } byName) return (byName, true);
        return (_analyzers.FirstOrDefault(a => !a.RunsAlongside && a.Recognizes(start)) is { } one ? [one] : [], false);
    }

    /// <summary>What people and programs add to the name of a copy: .bak, .old, .20240131, ~, " - Copy".</summary>
    [GeneratedRegex(@"(?:\.(?:bak|backup|old|orig|original|save|saved|copy|tmp|disabled|\d{1,14})|~)+$|(?:[ _-]+(?:copy|backup|old)(?:[ _]?\(?\d+\)?)?)(?=\.[A-Za-z]+$)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CopyMark();

    public IFileAnalyzer? ForAnyText(string filePath) => _analyzers.FirstOrDefault(a => a.IsFallback && !a.RunsAlongside && a.CanAnalyze(filePath));

    /// <summary>Keeps only the named analyzers (case-insensitive).</summary>
    public AnalyzerRegistry Only(IEnumerable<string> names)
    {
        var set = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        var r = new AnalyzerRegistry();
        foreach (var a in _analyzers.Where(a => set.Contains(a.Name))) r.Register(a);
        return r;
    }
}
