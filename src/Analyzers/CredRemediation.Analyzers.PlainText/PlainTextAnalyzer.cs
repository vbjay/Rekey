using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// Any text that no other analyzer takes: source code, web pages, notes, logs, and files with a name that says nothing. Only what is recognizable by itself counts here: keys and tokens with a known format,
/// connection strings, addresses with a password, passwords on command lines, and any of those in base64.
/// </summary>
public sealed class PlainTextAnalyzer : IFileAnalyzer
{
    public string Name => "text";
    public bool IsFallback => true;
    public bool ReadsPieces => true;

    /// <summary>Any name will do: the gatherer only gives it text. Lists of packages hold long checksums and never a password.</summary>
    public bool CanAnalyze(string filePath) => Path.GetFileName(filePath).ToLowerInvariant() is not ("package-lock.json" or "yarn.lock" or "pnpm-lock.yaml" or "packages.lock.json" or "packages.config");

    public IEnumerable<Finding> Analyze(FileAnalysisContext context) => new TextSecrets(Name, context).AddTheRest();
}
