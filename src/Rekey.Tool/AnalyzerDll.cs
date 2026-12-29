using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Runtime.Loader;
using Rekey.Core.Analyzers;

namespace Rekey.Tool;

/// <summary>
/// What a DLL with analyzers says about itself. It is only read, never loaded: its code must not run beside the keys and the database. It runs in the gatherer, where
/// MEF loads it.
/// </summary>
/// <param name="Analyzers">The public classes in it that implement <see cref="IFileAnalyzer"/>.</param>
/// <param name="Needs">The assemblies it needs that a gatherer doesn't have by itself.</param>
internal sealed record AnalyzerDll(string Name, IReadOnlyList<string> Analyzers, IReadOnlyList<string> Needs)
{
    public const int MostBytes = 32 * 1024 * 1024;

    /// <param name="file">What to call it in a message.</param>
    public static AnalyzerDll Read(byte[] content, string file)
    {
        try
        {
            using var pe = new PEReader(new MemoryStream(content, writable: false));
            if (!pe.HasMetadata || pe.GetMetadataReader() is not { IsAssembly: true } m) throw new BadImageFormatException();
            var name = m.GetString(m.GetAssemblyDefinition().Name);
            // It becomes a file name, and a part of the gatherer's project.
            if (name.Length is 0 or > 100 || !char.IsAsciiLetterOrDigit(name[0]) || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')) throw new ArgumentException($"{file}: use only letters, digits, dots, - and _ in the assembly's name.");
            if (name.StartsWith("Rekey.", StringComparison.OrdinalIgnoreCase) || InGatherer(name)) throw new ArgumentException($"{name} is already part of rekey-scan.");
            CheckCore(m, file);
            return new(name, [.. m.TypeDefinitions.Where(t => IsAnalyzer(m, t)).Select(t => FullName(m, m.GetTypeDefinition(t))).Order(StringComparer.Ordinal)],
                [.. m.AssemblyReferences.Select(r => m.GetAssemblyReference(r).GetAssemblyName().Name!).Where(n => !InGatherer(n)).Order(StringComparer.OrdinalIgnoreCase)]);
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or ArgumentOutOfRangeException or OverflowException) { throw new InvalidDataException($"{file} isn't a .NET assembly."); }
    }

    private static bool IsAnalyzer(MetadataReader m, TypeDefinitionHandle type)
    {
        var t = m.GetTypeDefinition(type);
        if ((t.Attributes & TypeAttributes.VisibilityMask) != TypeAttributes.Public || (t.Attributes & (TypeAttributes.Abstract | TypeAttributes.Interface)) != 0 || t.GetGenericParameters().Count > 0) return false;
        // The class that says it implements the interface can be a base class of this one.
        for (var depth = 0; depth < 50; depth++)
        {
            if (t.GetInterfaceImplementations().Any(i => m.GetInterfaceImplementation(i).Interface is { Kind: HandleKind.TypeReference } h && m.GetTypeReference((TypeReferenceHandle)h) is var r
                && m.StringComparer.Equals(r.Name, nameof(IFileAnalyzer)) && m.StringComparer.Equals(r.Namespace, typeof(IFileAnalyzer).Namespace!))) return true;
            if (t.BaseType is not { IsNil: false, Kind: HandleKind.TypeDefinition } b) return false;
            t = m.GetTypeDefinition((TypeDefinitionHandle)b);
        }
        return false;
    }

    /// <summary>One built against another version of Rekey.Core would fail on the scanned servers.</summary>
    private static void CheckCore(MetadataReader m, string file)
    {
        var core = typeof(IFileAnalyzer).Assembly;
        foreach (var r in m.TypeReferences.Select(m.GetTypeReference))
        {
            if (r.ResolutionScope is not { IsNil: false, Kind: HandleKind.AssemblyReference } scope || !m.StringComparer.Equals(m.GetAssemblyReference((AssemblyReferenceHandle)scope).Name, core.GetName().Name!)) continue;
            var type = $"{m.GetString(r.Namespace)}.{m.GetString(r.Name)}";
            if (core.GetType(type) is null) throw new InvalidDataException($"{file} uses {type}, which this rekey's Rekey.Core doesn't have. Build it against this one.");
        }
    }

    private static string FullName(MetadataReader m, TypeDefinition t) => t.Namespace.IsNil ? m.GetString(t.Name) : $"{m.GetString(t.Namespace)}.{m.GetString(t.Name)}";

    private static readonly Lazy<HashSet<string>> Core = new(() =>
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(AssemblyName a) { if (names.Add(a.Name!) && Load(a) is { } l) foreach (var r in l.GetReferencedAssemblies()) Add(r); }
        Add(typeof(IFileAnalyzer).Assembly.GetName());
        return names;
    });

    /// <summary>What comes with .NET, or with Rekey.Core. This looks among this program's own files, never among the added ones.</summary>
    private static bool InGatherer(string name) => Core.Value.Contains(name) || (Load(new AssemblyName(name)) is { } a && Convert.ToHexStringLower(a.GetName().GetPublicKeyToken() ?? []) is "b03f5f7f11d50a3a" or "7cec85d7bea7798e" or "b77a5c561934e089" or "cc7b13ffcd2ddd51");

    private static Assembly? Load(AssemblyName name)
    {
        try { return AssemblyLoadContext.Default.LoadFromAssemblyName(name); }
        catch (Exception ex) when (ex is IOException or BadImageFormatException) { return null; }
    }
}
