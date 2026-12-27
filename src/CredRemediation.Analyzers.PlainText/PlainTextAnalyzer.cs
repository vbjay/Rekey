using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// Source code, web pages, notes and logs that no other analyzer takes. Only what is recognizable by itself counts here: keys and tokens with a known format,
/// connection strings, addresses with a password, passwords on command lines, and any of those in base64.
/// </summary>
public sealed class PlainTextAnalyzer : IFileAnalyzer
{
    public string Name => "text";
    public bool IsFallback => true;
    public bool ReadsPieces => true;

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".vb", ".fs", ".cshtml", ".razor", ".aspx", ".ascx", ".asax", ".ashx", ".asp", ".inc", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".py", ".php", ".rb", ".pl", ".java", ".kt",
        ".groovy", ".scala", ".go", ".rs", ".c", ".cpp", ".h", ".swift", ".r", ".lua", ".html", ".htm", ".txt", ".md", ".log", ".csv", ".json", ".xml", ".config", ".ipynb", ".http", ".rest", ".tf", ".bicep",
        ".bak", ".old", ".orig", ".save", ".reg", ".rdg", ".ovpn", ".eml",
    };

    public bool CanAnalyze(string filePath) =>
        Extensions.Contains(Path.GetExtension(filePath)) && !filePath.EndsWith(".min.js", StringComparison.OrdinalIgnoreCase) && Path.GetFileName(filePath).ToLowerInvariant() is not ("package-lock.json" or "packages.config");

    public IEnumerable<Finding> Analyze(FileAnalysisContext context) => new TextSecrets(Name, context).AddTheRest();
}
