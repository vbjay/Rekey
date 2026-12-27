using System.Net;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

/// <summary>Scans the Samples folder as it is. No values are written here, so the samples can be changed freely.</summary>
public class SampleFolderTests
{
    [Fact]
    public async Task Findings_in_the_samples_are_what_the_files_say()
    {
        var folder = Path.Combine(AppContext.BaseDirectory, "Samples");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [folder], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.All(bundle.Findings.Where(f => f.Value is not null && f.Kind != CredentialKind.ProtectedConfigSection), f =>
        {
            var text = File.ReadAllText(f.FilePath);
            // Values can be escaped for XML, JSON or an address.
            Assert.True(new[] { text, WebUtility.HtmlDecode(text), Uri.UnescapeDataString(text), text.Replace("\\\\", "\\").Replace("\\\"", "\"") }.Any(t => t.Contains(f.Value!, StringComparison.Ordinal)),
                $"{f.FilePath} doesn't contain the value found at {f.Location}");
        });
    }
}
