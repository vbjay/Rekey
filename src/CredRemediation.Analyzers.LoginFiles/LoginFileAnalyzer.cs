using System.Text.Json;
using System.Text.RegularExpressions;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>Files made to hold logins or keys: .pgpass, .netrc, .git-credentials, Docker's config.json, .htpasswd, and private keys (PEM, SSH, PuTTY, PFX).</summary>
public sealed partial class LoginFileAnalyzer : IFileAnalyzer
{
    public string Name => "login-file";

    private static readonly string[] Stores = [".pfx", ".p12", ".jks", ".keystore"];

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return f is ".pgpass" or "pgpass.conf" or ".netrc" or "_netrc" or ".git-credentials" or ".htpasswd" or "id_rsa" or "id_dsa" or "id_ecdsa" or "id_ed25519" or ".dockercfg"
               || f == "config.json" && Path.GetFileName(Path.GetDirectoryName(filePath)) == ".docker"
               || Path.GetExtension(f) is ".pem" or ".key" or ".ppk" or ".asc" || Stores.Contains(Path.GetExtension(f));
    }

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var found = new TextSecrets(Name, ctx);
        var f = Path.GetFileName(ctx.FilePath).ToLowerInvariant();
        var at = 0;
        if (Stores.Contains(Path.GetExtension(f)))
            return [new Finding { Analyzer = Name, FilePath = ctx.FilePath, Location = "file", Name = f, Kind = CredentialKind.PrivateKey, Confidence = Confidence.Medium, Note = "A key store. It normally holds a private key, protected only by its password; credgather doesn't open it." }];
        if (f is "config.json" or ".dockercfg") Docker(); // .docker/config.json
        else if (f is ".netrc" or "_netrc")
            foreach (Match m in Machine().Matches(ctx.Content)) found.AddLogin(m.Groups["pw"].Index, $"machine {m.Groups["host"].Value}", m.Groups["host"].Value, CredentialKind.Password, m.Groups["pw"].Value, m.Groups["login"].Value, m.Groups["host"].Value, null);
        else if (f is ".pgpass" or "pgpass.conf" or ".htpasswd")
            foreach (var line in ctx.Content.Split('\n'))
            {
                var p = Colon().Split(line.Trim()).Select(x => x.Replace("\\:", ":").Replace("\\\\", "\\")).ToArray();
                if (line.StartsWith('#')) { }
                else if (f == ".htpasswd") { if (p.Length >= 2 && p[1].Length > 0) found.AddLogin(at, $"user {p[0]}", p[0], CredentialKind.Password, p[1], p[0], null, null, "A password hash, not the password. It can be guessed offline, so change the password."); }
                else if (p.Length == 5) found.AddLogin(at, $"{p[3]} on {p[0]}:{p[1]}, {p[2]}", p[3], CredentialKind.SqlLogin, p[4], p[3], p[0], Services.Postgres, null, int.TryParse(p[1], out var port) ? port : null);
                at += line.Length + 1;
            }
        else if (f.EndsWith(".ppk", StringComparison.Ordinal) && ctx.Content.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal))
            found.AddLogin(0, "file", f, CredentialKind.PrivateKey, ctx.Content.Trim(), null, null, null, ctx.Content.Contains("Encryption: none", StringComparison.Ordinal) ? "It has no passphrase." : "It is protected by a passphrase.");
        return found.AddTheRest().Select(x => x.Kind == CredentialKind.PrivateKey && x.Value is { } v && v.StartsWith("-----", StringComparison.Ordinal)
            ? x with { Note = v.Contains("ENCRYPTED", StringComparison.Ordinal) ? "It is protected by a passphrase." : null } : x);

        void Docker()
        {
            try
            {
                using var doc = JsonDocument.Parse(ctx.Content);
                var root = doc.RootElement;
                if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("auths", out var auths)) root = auths;
                if (root.ValueKind != JsonValueKind.Object) return;
                foreach (var p in root.EnumerateObject())
                {
                    if (p.Value.ValueKind != JsonValueKind.Object || !p.Value.TryGetProperty("auth", out var auth) || auth.ValueKind != JsonValueKind.String) continue;
                    if (SecretPatterns.DecodeBase64(auth.GetString()!)?.Split(':', 2) is not { Length: 2 } login) continue;
                    var host = Uri.TryCreate(p.Name, UriKind.Absolute, out var u) && u.Host.Length > 0 ? u.Host : p.Name.Split('/')[0];
                    found.AddLogin(--at, $"auths {p.Name}", p.Name, CredentialKind.Password, login[1], login[0], host, null);
                }
            }
            catch (JsonException ex) { throw new FormatException($"Invalid JSON: {ex.Message}", ex); }
        }
    }

    [GeneratedRegex(@"\b(?:machine\s+(?<host>\S{1,255})|default)\s+login\s+(?<login>\S{1,255})\s+(?:account\s+\S+\s+)?password\s+(?<pw>\S{1,1000})", RegexOptions.CultureInvariant, 20_000)]
    private static partial Regex Machine();

    [GeneratedRegex(@"(?<!\\):")]
    private static partial Regex Colon();
}
