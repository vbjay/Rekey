using CredRemediation.Core.Models;

namespace CredRemediation.Core.Analyzers;

/// <summary>Input handed to an analyzer for one file.</summary>
public sealed class FileAnalysisContext
{
    public required string FilePath { get; init; }
    public required string Content { get; init; }
    /// <summary>Name of the machine the file was read on, used to resolve ".", "(local)" and "localhost".</summary>
    public string? MachineName { get; init; }

    /// <summary>
    /// Reads a file that this file links to (web.config configSource / file attributes). Supplied by the gatherer, which
    /// also records the linked file in its output. Returns null when the file is missing or unreadable. Null when linking is off.
    /// </summary>
    public Func<string, string?>? ReadLinkedFile { get; init; }

    /// <summary>
    /// When set, reads the current user's dotnet user-secrets for an id through the CLI ('dotnet user-secrets list --id ... --json')
    /// and returns the JSON, or null. Supplied by the gatherer when --use-dotnet-user-secrets is on.
    /// </summary>
    public Func<string, string?>? ReadUserSecretsViaCli { get; init; }

    /// <summary>The file that linked to this one, when this context is for a linked file.</summary>
    public string? LinkedFrom { get; init; }

    /// <summary>How many links were followed to reach this file (0 for a file found by the scan).</summary>
    public int LinkDepth { get; init; }

    /// <summary>Full paths already analyzed in this chain, to stop link loops.</summary>
    public HashSet<string> VisitedLinks { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Makes the context for a linked file.</summary>
    public FileAnalysisContext ForLinkedFile(string path, string content) => new()
    {
        FilePath = path,
        Content = content,
        MachineName = MachineName,
        ReadLinkedFile = ReadLinkedFile,
        ReadUserSecretsViaCli = ReadUserSecretsViaCli,
        LinkedFrom = FilePath,
        LinkDepth = LinkDepth + 1,
        VisitedLinks = VisitedLinks,
    };
}

/// <summary>
/// A file analyzer finds credentials in one kind of file.
/// To add one: create a public class with a parameterless constructor that implements this interface
/// anywhere in CredRemediation.Core (for example under Analyzers/). <see cref="AnalyzerRegistry.CreateDefault"/>
/// picks it up automatically; or register it yourself with <see cref="AnalyzerRegistry.Register"/>.
/// </summary>
public interface IFileAnalyzer
{
    /// <summary>Short, stable name stored with each finding (e.g. "web.config").</summary>
    string Name { get; }

    /// <summary>Cheap check on the file name/path only. Return true if <see cref="Analyze"/> should be called.</summary>
    bool CanAnalyze(string filePath);

    /// <summary>Returns every credential found. Should not throw for malformed files; throw <see cref="FormatException"/> to record a parse error.</summary>
    IEnumerable<Finding> Analyze(FileAnalysisContext context);
}
