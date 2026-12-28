using System.Text.RegularExpressions;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>PowerShell, batch, shell and VBScript: password variables and parameters, passwords on command lines (sqlcmd -P, net use), connection strings and keys.</summary>
public sealed partial class ScriptAnalyzer : IFileAnalyzer
{
    public string Name => "script";
    public bool ReadsPieces => true;

    public bool CanAnalyze(string filePath) =>
        Path.GetExtension(filePath).ToLowerInvariant() is ".ps1" or ".psm1" or ".psd1" or ".bat" or ".cmd" or ".sh" or ".bash" or ".zsh" or ".ksh" or ".vbs" or ".wsf"
        || Path.GetFileName(filePath) is ".bashrc" or ".bash_profile" or ".profile" or ".zshrc" or ".bash_history" or ".zsh_history" or "ConsoleHost_history.txt" or "Dockerfile" or "Jenkinsfile" or "crontab";

    private const string Quoted = """(?:"(?<v>[^"\r\n]{1,2000})"|'(?<literal>[^'\r\n]{1,2000})')""";

    /// <summary>Without quotes: "set NAME=value" and "export NAME=value", also as NAME=value before a command.</summary>
    [GeneratedRegex(@"^[ \t]*(?:@?set[ \t]+(?:/p[ \t]+)?""?|export[ \t]+|ENV[ \t]+|ARG[ \t]+|setx[ \t]+)?(?<name>[A-Za-z_][\w.]{1,100})(?:=|(?<=(?i:setx|ENV)[ \t]+\w+)[ \t]+)(?<v>[^\s""';&|]{1,2000})", RegexOptions.CultureInvariant | RegexOptions.Multiline | RegexOptions.IgnoreCase, 20_000)]
    private static partial Regex Bare();

    /// <summary>ConvertTo-SecureString "value" -AsPlainText</summary>
    [GeneratedRegex(@"ConvertTo-SecureString\s+(?:-String\s+)?" + Quoted + @"[^\r\n]{0,100}-(?:AsPlainText|a\w*)|ConvertTo-SecureString\s+-AsPlainText\s+(?:-Force\s+)?(?:-String\s+)?" + Quoted, RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, 20_000)]
    private static partial Regex SecureString();

    public bool Recognizes(string start) => Content().IsMatch(start);

    [GeneratedRegex(@"^#!\s*\S*/(?:env\s+)?(?:ba|z|k|da|a|pw)?sh\b|^\s*@echo off\b", RegexOptions.CultureInvariant | RegexOptions.IgnoreCase, 5_000)]
    private static partial Regex Content();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var found = new TextSecrets(Name, ctx);
        found.AddAssignments();
        foreach (Match m in Bare().Matches(ctx.Content)) found.AddAssignment(m);
        foreach (Match m in SecureString().Matches(ctx.Content))
        {
            var g = Text(m);
            if (g.Name != "literal" && SecretHeuristics.IsVariable(g.Value)) continue;
            found.AddLogin(g.Index, "ConvertTo-SecureString", "ConvertTo-SecureString", CredentialKind.Password, g.Value, null, null, null);
        }
        return found.AddTheRest();
    }

    private static Group Text(Match m) => m.Groups["literal"].Success ? m.Groups["literal"] : m.Groups["v"];
}
