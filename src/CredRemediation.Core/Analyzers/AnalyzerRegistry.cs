using System.Reflection;

namespace CredRemediation.Core.Analyzers;

/// <summary>Holds the analyzers a gatherer run uses and picks the ones that apply to a file.</summary>
public sealed class AnalyzerRegistry
{
    private readonly List<IFileAnalyzer> _analyzers = [];

    public IReadOnlyList<IFileAnalyzer> Analyzers => _analyzers;

    public AnalyzerRegistry Register(IFileAnalyzer analyzer)
    {
        if (_analyzers.Any(a => string.Equals(a.Name, analyzer.Name, StringComparison.OrdinalIgnoreCase)))
            throw new InvalidOperationException($"An analyzer named '{analyzer.Name}' is already registered.");
        _analyzers.Add(analyzer);
        return this;
    }

    /// <summary>Registers every concrete <see cref="IFileAnalyzer"/> with a public parameterless constructor in the given assemblies (default: this one).</summary>
    public AnalyzerRegistry RegisterFromAssemblies(params Assembly[] assemblies)
    {
        if (assemblies.Length == 0) assemblies = [typeof(AnalyzerRegistry).Assembly];
        var types = assemblies
            .SelectMany(a => a.GetTypes())
            .Where(t => t is { IsClass: true, IsAbstract: false, IsPublic: true } && typeof(IFileAnalyzer).IsAssignableFrom(t)
                        && t.GetConstructor(Type.EmptyTypes) is not null)
            .OrderBy(t => t.FullName, StringComparer.Ordinal);
        foreach (var t in types)
            Register((IFileAnalyzer)Activator.CreateInstance(t)!);
        return this;
    }

    /// <summary>The built-in analyzers (web/app/machine .config XML and appsettings*.json) plus any others added to this assembly.</summary>
    public static AnalyzerRegistry CreateDefault() => new AnalyzerRegistry().RegisterFromAssemblies();

    public IEnumerable<IFileAnalyzer> For(string filePath) => _analyzers.Where(a => a.CanAnalyze(filePath));

    /// <summary>Keeps only the named analyzers (case-insensitive).</summary>
    public AnalyzerRegistry Only(IEnumerable<string> names)
    {
        var set = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
        var r = new AnalyzerRegistry();
        foreach (var a in _analyzers.Where(a => set.Contains(a.Name))) r.Register(a);
        return r;
    }
}
