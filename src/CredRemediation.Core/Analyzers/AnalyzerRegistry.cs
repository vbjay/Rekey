using System.Composition.Convention;
using System.Composition.Hosting;
using System.Reflection;

namespace CredRemediation.Core.Analyzers;

/// <summary>Holds the analyzers a gatherer run uses and picks the ones that apply to a file.</summary>
public sealed class AnalyzerRegistry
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
        var all = _analyzers.Where(a => a.CanAnalyze(filePath)).ToList();
        return all.Any(a => !a.IsFallback) ? all.Where(a => !a.IsFallback) : all;
    }

    /// <summary>Keeps only the named analyzers (case-insensitive).</summary>
    public AnalyzerRegistry Only(IEnumerable<string> names)
    {
        var set = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        var r = new AnalyzerRegistry();
        foreach (var a in _analyzers.Where(a => set.Contains(a.Name))) r.Register(a);
        return r;
    }
}
