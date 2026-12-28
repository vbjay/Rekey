using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;

namespace CredRemediation.Analyzers;

/// <summary>
/// XML files with logins that aren't .NET configuration: SSIS packages, report data sources, publish profiles, Windows answer files, group policy preferences,
/// Tomcat, Maven, Hibernate and others.
/// </summary>
public sealed partial class XmlFileAnalyzer : IFileAnalyzer
{
    public string Name => "xml";

    public bool CanAnalyze(string filePath)
    {
        var f = Path.GetFileName(filePath).ToLowerInvariant();
        return Path.GetExtension(f) is ".dtsx" or ".dtsconfig" or ".conmgr" or ".params" or ".rds" or ".rdl" or ".rdlc" or ".rsds" or ".pubxml" or ".publishsettings" or ".wxs" or ".jdbc"
               || f.EndsWith(".pubxml.user", StringComparison.Ordinal) || f.EndsWith("unattend.xml", StringComparison.Ordinal) || f.StartsWith("unattend", StringComparison.Ordinal) && f.EndsWith(".xml", StringComparison.Ordinal)
               || f is "sysprep.xml" or "tomcat-users.xml" or "server.xml" or "context.xml" or "settings.xml" or "settings-security.xml" or "persistence.xml" or "hibernate.cfg.xml" or "standalone.xml" or "domain.xml"
                   or "groups.xml" or "scheduledtasks.xml" or "datasources.xml" or "drives.xml" or "services.xml" or "printers.xml" or "filezilla.xml" or "sitemanager.xml" or "recentservers.xml" or "credentials.xml" or "beans.xml" or "applicationcontext.xml";
    }

    public bool Recognizes(string start) => Content().IsMatch(start);

    [GeneratedRegex(@"^\s*(?:<\?xml[^>]{0,200}>\s*)?(?:<!--(?:[^-]|-(?!->)){0,2000}-->\s*){0,5}<(?:DTS:Executable|DTSConfiguration|unattend|tomcat-users|publishData|hibernate-configuration|Context|Server|settings|FileZilla3|Groups|ScheduledTasks|DataSources|Drives|NTServices)[\s>]", RegexOptions.CultureInvariant, 5_000)]
    private static partial Regex Content();

    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx)
    {
        var settings = new List<Setting>();
        foreach (var e in SafeXml.Load(ctx.Content).Descendants())
        {
            var path = SafeXml.PathOf(e);
            var line = (e as IXmlLineInfo)?.LineNumber ?? 0;
            // <property name="password" value="..."/>, <Property Name="Password">...</Property>
            var called = e.Attributes().FirstOrDefault(a => a.Name.LocalName.ToLowerInvariant() is "name" or "key" or "id" or "objectname")?.Value;
            // Attributes and child elements are both ways to write what belongs together.
            foreach (var a in e.Attributes().Where(a => !a.IsNamespaceDeclaration))
            {
                var name = a.Name.LocalName.Equals("value", StringComparison.OrdinalIgnoreCase) && called is not null ? called : a.Name.LocalName;
                settings.Add(new($"{path}/@{a.Name.LocalName}{(name == called ? $" ({called})" : "")}", name, a.Value, name == called && e.Parent is { } p ? Section(p) : Section(e), line));
            }
            if (e.HasElements || string.IsNullOrWhiteSpace(e.Value) || e.Parent is not { } parent) continue;
            var (label, value, section) = (e.Name.LocalName, e.Value.Trim(), parent);
            if (SecretHeuristics.ClassifyName(label) is null && called is not null) label = called;
            if (label == "ConfiguredValue" && LastProperty().Match((string?)parent.Attribute("Path") ?? "") is { Success: true } m) label = m.Groups[1].Value; // SSIS: ...Properties[Password]
            if (label == "Value" && SecretHeuristics.ClassifyName(parent.Name.LocalName) is not null)
            {
                // Windows answer files: <AdministratorPassword><Value>...</Value><PlainText>false</PlainText>. Not plain means base64 with the element's name after the password.
                (label, section) = (parent.Name.LocalName, parent.Parent ?? parent);
                if (SecretPatterns.DecodeBase64(value) is { } text && text.EndsWith(label, StringComparison.Ordinal)) value = text[..^label.Length];
            }
            settings.Add(new($"{path}{(label == called ? $"[{called}]" : "")}", label, value, Section(section), line));
        }
        return SettingList.Findings(Name, ctx, settings).Select(f => f.Name.Equals("cpassword", StringComparison.OrdinalIgnoreCase)
            ? f with { Confidence = Confidence.High, Note = "Group policy password. Microsoft published the key it is encrypted with, so anyone who can read the file has the password." } : f);
    }

    // The same place for an element's own attributes and its children, and another one for its neighbour.
    private static string Section(XElement e) => $"{e.Name.LocalName}:{(e as IXmlLineInfo)?.LineNumber}:{(e as IXmlLineInfo)?.LinePosition}";

    [GeneratedRegex(@"\[([^\[\]]+)\]$")]
    private static partial Regex LastProperty();
}
