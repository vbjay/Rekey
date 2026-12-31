using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Acme.Analyzers;

/// <summary>
/// An example to start from. It reads a made-up kind of file, *.acmelogin, that no analyzer of Rekey's own knows:
/// <code>
/// # server | user | password
/// files.example.test | uploader | made-up-password
/// </code>
/// Change it to read a file that your own software uses.
/// </summary>
public sealed class AcmeLoginAnalyzer : IFileAnalyzer
{
    /// <summary>Stored with each finding, and shown in the viewers.</summary>
    public string Name => "acme-login";

    /// <summary>Asked for every file on the computer, so look only at the name here.</summary>
    public bool CanAnalyze(string filePath) => Path.GetExtension(filePath).Equals(".acmelogin", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Where such files usually are, on any system. The gatherer scans these besides its usual places, and skips the ones a computer doesn't have. Leave this out if yours are
    /// beside websites or services: it looks there anyway.
    /// </summary>
    public IEnumerable<string> Folders => [@"C:\ProgramData\Acme", "/etc/acme", "~/.acme"]; // ~ is the home folder of every user

    public IEnumerable<Finding> Analyze(FileAnalysisContext context)
    {
        var lines = context.Content.Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            // The gatherer notes that this file couldn't be read, and goes on with the next. Never put a piece of the file in the message.
            if (line.Split('|', StringSplitOptions.TrimEntries) is not [var server, var user, var password]) throw new FormatException($"line {i + 1} doesn't have three parts");
            if (password.Length == 0)
            {
                // Goes to the gatherer's window and, with the bundle, to the log viewer. It already says which analyzer and file it is about. Never log a secret.
                context.Log.Information("{User} at {Server} has no password", user, server);
                continue;
            }
            yield return new Finding
            {
                Analyzer = Name,
                FilePath = context.FilePath,
                Location = $"{server}/{user}",      // where in the file. Keep it the same when the password changes: that is how a rotation is recognized
                Name = $"{user} password",
                Kind = CredentialKind.Password,
                Value = password,                   // stays in the gatherer's memory; a bundle only gets its hash
                Scope = $"{server}/{user}",         // the same password of another login is another credential
                Metadata =
                {
                    [FindingKeys.Server] = server,
                    [FindingKeys.User] = user,
                    [FindingKeys.Line] = $"{context.FirstLine + i}", // so a remediation script can change the password here
                },
                Confidence = Confidence.High,
            };
        }
    }
}
