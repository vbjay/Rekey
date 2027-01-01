using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using System.Xml.Linq;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Analyzers;

/// <summary>
/// .NET Framework / IIS XML config: web.config (and web.*.config transforms), machine.config, app.config,
/// *.exe.config, *.dll.config and IIS applicationHost.config.
/// Reads connectionStrings, appSettings, machineKey, encrypted (protected) sections and password-like attributes.
/// </summary>
public sealed partial class XmlConfigAnalyzer : IFileAnalyzer
{
    public string Name => "web.config";

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return f == "web.config" || (f.StartsWith("web.", StringComparison.Ordinal) && f.EndsWith(".config", StringComparison.Ordinal))
               || f is "machine.config" or "app.config" or "nuget.config" or "nlog.config" or "log4net.config" or "applicationhost.config" or "administration.config"
               || f.EndsWith(".exe.config", StringComparison.Ordinal) || f.EndsWith(".dll.config", StringComparison.Ordinal);
    }

    public bool Recognizes(string start) => Content().IsMatch(start);

    [GeneratedRegex(@"^\s*(?:<\?xml[^>]{0,200}>\s*)?(?:<!--(?:[^-]|-(?!->)){0,2000}-->\s*){0,5}<(?:configuration|connectionStrings|appSettings)[\s>]", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex Content();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var doc = SafeXml.Load(ctx.Content);

        var findings = new List<Finding>();
        var handled = new HashSet<XAttribute>();

        foreach (var section in doc.Descendants().Where(e => e.Attribute("configProtectionProvider") is not null))
            findings.Add(ProtectedSection(ctx, section));

        foreach (var add in doc.Descendants("connectionStrings").Elements("add"))
        {
            var name = (string?)add.Attribute("name") ?? "(unnamed)";
            var csAttr = add.Attribute("connectionString");
            if (csAttr is null) continue;
            handled.Add(csAttr);
            findings.AddRange(FindingFactory.FromConnectionString(Name, ctx, $"{PathOf(add.Parent!)}/add[@name='{name}']", name,
                csAttr.Value, (string?)add.Attribute("providerName")));
        }

        // appSettings, and the like: NuGet's packageSourceCredentials, or a section of the application's own.
        foreach (var add in doc.Descendants("add"))
        {
            var key = (string?)add.Attribute("key");
            var valAttr = add.Attribute("value");
            if (key is null || valAttr is null) continue;
            handled.Add(valAttr);
            findings.AddRange(FindingFactory.FromSetting(Name, ctx, $"{PathOf(add.Parent!)}/add[@key='{key}']", key, valAttr.Value));
        }

        // Environment variables for an application (<aspNetCore>) or a whole application pool, where it can matter which pool.
        foreach (var el in doc.Descendants())
        {
            if ((string?)el.Attribute("name") is not { } name || el.Attribute("value") is not { } value || el.Attribute("key") is not null || !handled.Add(value)) continue;
            var pool = el.Ancestors("add").FirstOrDefault(a => a.Parent?.Name.LocalName == "applicationPools");
            var parent = PathOf(el);
            if ((string?)pool?.Attribute("name") is { } of) parent = parent.Replace("/applicationPools/add/", $"/applicationPools/add[@name='{of}']/", StringComparison.Ordinal);
            findings.AddRange(FindingFactory.FromSetting(Name, ctx, $"{parent}[@name='{name}']/@value", name, value.Value));
        }

        // Strongly typed settings: <setting name="X"><value>...</value></setting>
        foreach (var setting in doc.Descendants("setting"))
        {
            var key = (string?)setting.Attribute("name");
            var value = setting.Element("value")?.Value;
            if (key is null || value is null) continue;
            findings.AddRange(FindingFactory.FromSetting(Name, ctx, $"{PathOf(setting.Parent!)}/setting[@name='{key}']", key, value));
        }

        foreach (var mk in doc.Descendants("machineKey"))
            findings.AddRange(MachineKey(ctx, mk, handled));

        // Any other attribute that looks like a credential (smtp network password, identity impersonate, app pool processModel...).
        foreach (var el in doc.Descendants())
        {
            foreach (var attr in el.Attributes())
            {
                if (handled.Contains(attr) || attr.IsNamespaceDeclaration) continue;
                var kind = SecretHeuristics.ClassifyName(attr.Name.LocalName);
                if (kind is null && attr.Name.LocalName == "value") kind = SecretHeuristics.ClassifyName(el.Name.LocalName); // log4net: <connectionString value="..."/>
                if (kind is null) continue;
                if (SecretHeuristics.IsPlaceholder(attr.Value)) continue;
                var location = $"{PathOf(el)}/@{attr.Name.LocalName}";
                if (kind == CredentialKind.ConnectionStringPassword)
                {
                    // sessionState's sqlConnectionString, an NLog target's connectionString...
                    findings.AddRange(FindingFactory.FromConnectionString(Name, ctx, location, attr.Name.LocalName == "value" ? el.Name.LocalName : attr.Name.LocalName, attr.Value));
                    continue;
                }

                if (attr.Value.StartsWith("[enc:", StringComparison.OrdinalIgnoreCase))
                {
                    findings.Add(new Finding
                    {
                        Analyzer = Name, FilePath = ctx.FilePath, Location = location, Name = attr.Name.LocalName,
                        Kind = CredentialKind.ProtectedConfigSection, Value = attr.Value,
                        Metadata = new(StringComparer.OrdinalIgnoreCase) { [FindingKeys.Provider] = attr.Value.Split(':').ElementAtOrDefault(1) ?? "" },
                        Confidence = Confidence.High,
                        Note = "IIS-encrypted attribute. Local administrators on this host can decrypt it, so treat the underlying secret as exposed.",
                    });
                    continue;
                }

                var user = (string?)el.Attribute("userName") ?? (string?)el.Attribute("username") ?? (string?)el.Attribute("user");
                var host = (string?)el.Attribute("host") ?? (string?)el.Attribute("server");
                int? port = int.TryParse((string?)el.Attribute("port"), out var p) ? p : null;
                var service = el.Name.LocalName.Equals("network", StringComparison.OrdinalIgnoreCase) ? "smtp" : null;
                var endpoint = host is not null ? EndpointParser.FromServer(host, port, user, service, ctx.MachineName)
                    : user is not null ? EndpointParser.LoginOnly(user, null) : null;

                var f = FindingFactory.FromSetting(Name, ctx, location, attr.Name.LocalName, attr.Value, endpoint).ToList();
                if (user is not null)
                    f = f.Select(x => x with { Metadata = new(x.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.User] = user } }).ToList();
                findings.AddRange(f);
            }
        }

        AddLinks(ctx, doc);
        return findings;
    }

    /// <summary>
    /// Has the files of &lt;section configSource="..."/&gt; and &lt;appSettings file="..."/&gt; scanned too. They hold the section, and usually have names that say nothing
    /// (connectionStrings.config, secrets.config...). IIS's own configuration names the folders of its sites and their virtual directories.
    /// </summary>
    private static void AddLinks(FileAnalysisContext ctx, XDocument doc)
    {
        if (!ctx.FollowsLinks) return;
        foreach (var el in doc.Descendants())
            // "file" is only a config link on appSettings; elsewhere it can mean anything.
            foreach (var target in new[] { (string?)el.Attribute("configSource"), el.Name.LocalName == "appSettings" ? (string?)el.Attribute("file") : null })
                if (!string.IsNullOrWhiteSpace(target)) ctx.ScanToo(target.Trim().Replace('\\', Path.DirectorySeparatorChar), sameKind: true);

        if (Path.GetFileName(ctx.FilePath).Equals("applicationHost.config", StringComparison.OrdinalIgnoreCase))
            foreach (var folder in IisSites.FoldersHere(doc)) ctx.ScanToo(folder);
    }

    private Finding ProtectedSection(FileAnalysisContext ctx, XElement section)
    {
        var provider = (string?)section.Attribute("configProtectionProvider") ?? "";
        var cipher = section.Descendants().FirstOrDefault(e => e.Name.LocalName == "CipherValue")?.Value;
        return new Finding
        {
            Analyzer = Name,
            FilePath = ctx.FilePath,
            Location = PathOf(section),
            Name = section.Name.LocalName,
            Kind = CredentialKind.ProtectedConfigSection,
            Value = cipher, // ciphertext: identifies the section for de-duplication, not a usable secret by itself
            Metadata = new(StringComparer.OrdinalIgnoreCase) { [FindingKeys.Provider] = provider },
            Confidence = Confidence.High,
            Note = "Encrypted config section. Anyone with admin rights on this host can decrypt it (DPAPI/RSA key container), " +
                   "so every secret inside it needs rotation. Decrypt it on the host (aspnet_regiis -pdf) to inventory the contents.",
        };
    }

    private IEnumerable<Finding> MachineKey(FileAnalysisContext ctx, XElement mk, HashSet<XAttribute> handled)
    {
        var meta = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in new[] { "validation", "decryption", "compatibilityMode", "dataProtectorType", "applicationName" })
            if (mk.Attribute(a) is { } attr) meta[a] = attr.Value;

        foreach (var (attrName, kind) in new[] { ("validationKey", CredentialKind.MachineKeyValidationKey), ("decryptionKey", CredentialKind.MachineKeyDecryptionKey) })
        {
            var attr = mk.Attribute(attrName);
            if (attr is null) continue;
            handled.Add(attr);
            var value = attr.Value.Trim();
            if (value.StartsWith("AutoGenerate", StringComparison.OrdinalIgnoreCase) || SecretHeuristics.IsPlaceholder(value)) continue;
            yield return new Finding
            {
                Analyzer = Name,
                FilePath = ctx.FilePath,
                Location = $"{PathOf(mk)}/@{attrName}",
                Name = attrName,
                Kind = kind,
                Value = value,
                Metadata = new(meta, StringComparer.OrdinalIgnoreCase),
                Confidence = Confidence.High,
                Note = "Explicit machineKey: lets an attacker forge ViewState/forms auth cookies (and can lead to code execution). " +
                       "Generate new keys and deploy them to every server that shares them.",
            };
        }
    }

    private static string PathOf(XElement e) => SafeXml.PathOf(e);
}
