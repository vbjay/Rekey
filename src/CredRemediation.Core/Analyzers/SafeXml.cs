using System.Xml;
using System.Xml.Linq;

namespace CredRemediation.Core.Analyzers;

/// <summary>Reads XML from a possibly hostile computer: no DTDs, and nothing is fetched.</summary>
public static class SafeXml
{
    public static XDocument Load(string content)
    {
        try
        {
            using var reader = XmlReader.Create(new StringReader(content), new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null, IgnoreComments = true });
            return XDocument.Load(reader, LoadOptions.SetLineInfo);
        }
        catch (XmlException ex) { throw new FormatException($"Invalid XML: {ex.Message}", ex); }
    }

    /// <summary>The names of an element and those it is in: configuration/system.net/mailSettings.</summary>
    public static string PathOf(XElement e) => string.Join('/', e.AncestorsAndSelf().Reverse().Select(x => x.Name.LocalName));
}
