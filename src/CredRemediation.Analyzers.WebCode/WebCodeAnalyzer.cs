using System.Text.RegularExpressions;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// Settings that websites keep in code: PHP (wp-config.php and any other), and the Python, Ruby and JavaScript files that are named for settings.
/// A password gets its login and server from the settings beside it, as in WordPress' DB_USER and DB_HOST.
/// </summary>
public sealed partial class WebCodeAnalyzer : IFileAnalyzer
{
    public string Name => "web-code";
    public bool ReadsPieces => true;

    public bool CanAnalyze(string filePath)
    {
        // Other people's packages: their passwords are samples and tests.
        if (filePath.Split('/', '\\').Any(d => d is "vendor" or "node_modules" or "site-packages")) return false;
        var name = Path.GetFileName(filePath);
        return Path.GetExtension(name).ToLowerInvariant() switch
        {
            ".php" or ".phtml" => true,
            ".py" or ".rb" or ".js" or ".cjs" or ".mjs" or ".ts" => SettingsName().IsMatch(name),
            _ => false,
        };
    }

    [GeneratedRegex("config|settings|secret|credential|database|environment|knexfile", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SettingsName();

    /// <summary>define('NAME', 'value'), $name = 'value', 'name' => 'value', $config['name'] = 'value', NAME = "value" and name: 'value'.</summary>
    [GeneratedRegex("""(?:\bdefine\s*\(\s*["'](?<name>\w{2,100})["']\s*,|(?<![\w-])\$?(?:\w{1,100}\[)*["']?(?<name>[A-Za-z_][\w.]{1,100})["']?\]*\s*(?:=>|=|:))\s*(?:"(?<v>(?:[^"\\\r\n]|\\.){1,2000})"|'(?<v>(?:[^'\\\r\n]|\\.){1,2000})')""", RegexOptions.CultureInvariant, 20_000)]
    private static partial Regex Setting();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var found = new TextSecrets(Name, ctx);
        var settings = new List<Setting>();
        var section = "";
        var end = 0;
        foreach (Match m in Setting().Matches(ctx.Content))
        {
            // Settings far apart have nothing to do with each other: 'user' in another list isn't this password's.
            if (ctx.Content.AsSpan(end, m.Index - end).ContainsAny("{}[]()") && !m.Value.StartsWith("define", StringComparison.Ordinal)) section = $"{m.Index}";
            end = m.Index + m.Length;
            var name = m.Groups["name"].Value;
            settings.Add(new(name, name, Escaped().Replace(m.Groups["v"].Value, "$1"), m.Value.StartsWith("define", StringComparison.Ordinal) ? "define" : section, Position: m.Groups["v"].Index));
        }
        foreach (var f in SettingList.Findings(Name, ctx, settings.Where(s => IsValue(s.Name, s.Value)).ToList()))
            found.Add(f.Position, f.Location, [f]);
        return found.AddTheRest();
    }

    /// <summary>False for what code says about a password instead of the password: a label, a rule for a form, a message, a variable.</summary>
    private static bool IsValue(string name, string value) =>
        !SecretHeuristics.IsVariable(value)
        && !SecretHeuristics.NormalizeName(name).Contains(SecretHeuristics.NormalizeName(value), StringComparison.Ordinal)
        && !Rule().IsMatch(value)
        && (!value.Contains(' ') || value.Contains('=') || value.Length >= 40 && SecretPatterns.Entropy(value) > 4.6); // WordPress' keys have spaces

    [GeneratedRegex(@"^(?:required|nullable|sometimes|string|confirmed|hashed|bcrypt)\b|^put your unique phrase here$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Rule();

    [GeneratedRegex(@"\\([\\'""$])")]
    private static partial Regex Escaped();
}
