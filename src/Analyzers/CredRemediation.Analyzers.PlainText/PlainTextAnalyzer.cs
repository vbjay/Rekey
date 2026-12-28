using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// Any text that no other analyzer takes: source code, web pages, notes, logs, and files with a name that says nothing. Keys and tokens with a known format,
/// connection strings, addresses with a password, passwords on command lines, any of those in base64, and what is named a password or key.
/// </summary>
public sealed class PlainTextAnalyzer : IFileAnalyzer
{
    public string Name => "text";
    public bool IsFallback => true;
    public bool ReadsPieces => true;

    /// <summary>Any name will do: the gatherer only gives it text. Lists of packages hold long checksums and never a password.</summary>
    public bool CanAnalyze(string filePath) => Path.GetFileName(filePath).ToLowerInvariant() is not ("package-lock.json" or "yarn.lock" or "pnpm-lock.yaml" or "packages.lock.json" or "packages.config");

    public IEnumerable<Finding> Analyze(FileAnalysisContext context)
    {
        var found = new TextSecrets(Name, context);
        found.AddTheRest(); // first, because these say more about what they find
        // Other people's packages: the passwords named in them are samples and tests.
        if (!context.FilePath.Split('/', '\\').Any(d => d is "vendor" or "node_modules" or "site-packages" or "dist-packages")) found.AddNamed();
        return found.Found;
    }
}
