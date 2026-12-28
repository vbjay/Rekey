using System.Security.Cryptography;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

public class RegistryTests
{
    [Theory]
    [InlineData("size")]
    [InlineData("parts")]
    [InlineData("findings")]
    public void Bundles_that_unpack_to_too_much_are_refused(string what)
    {
        using var key = System.Security.Cryptography.RSA.Create(3072);
        var bundle = new GatherBundle { Host = new HostInfo { MachineName = "A" } };
        bundle = what switch
        {
            "size" => bundle with { Metadata = new() { ["x"] = new string('a', BundleSerializer.MaxDecompressedBytes) } },
            "parts" => bundle with { Roots = [.. Enumerable.Repeat("", BundleSerializer.MaxJsonTokens)] },
            _ => bundle with { Findings = [.. Enumerable.Repeat(new Finding { Analyzer = "a", FilePath = "f", Location = "l", Name = "n", Kind = CredentialKind.Password }, BundleSerializer.MaxFindings + 1)] },
        };
        // The gatherer says so itself...
        Assert.Contains("Scan fewer folders", Assert.Throws<InvalidDataException>(() => BundleSerializer.Write(bundle, key)).Message);
        // ...and the intake doesn't rely on that.
        var bytes = BundleSerializer.Write(bundle, key, bundle.Host.MachineName, bundle.GatheredAtUtc);
        Assert.True(bytes.Length < 4_000_000);
        Assert.Contains("more than an intake accepts", Assert.Throws<InvalidDataException>(() => BundleSerializer.Read(bytes, key)).Message);
    }

    [Fact]
    public void Default_registry_discovers_built_in_analyzers()
    {
        var names = TestHelpers.Analyzers().Analyzers.Select(a => a.Name).ToList();
        Assert.Contains("web.config", names);
        Assert.Contains("appsettings.json", names);
    }

    private sealed class DummyAnalyzer : IFileAnalyzer
    {
        public string Name => "dummy";
        public bool CanAnalyze(string filePath) => filePath.EndsWith(".dummy", StringComparison.Ordinal);
        public IEnumerable<Finding> Analyze(FileAnalysisContext context) =>
            [new Finding { Analyzer = Name, FilePath = context.FilePath, Location = "all", Name = "content", Kind = CredentialKind.GenericSecret, Value = context.Content }];
    }

    [Fact]
    public async Task Custom_analyzer_can_be_registered_and_used_by_the_scanner()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("x.dummy"), "dummy-secret");
        var registry = new AnalyzerRegistry().Register(new DummyAnalyzer());
        var bundle = await new ConfigScanner(registry).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false });
        Assert.Equal("dummy-secret", Assert.Single(bundle.Findings).Value);
    }

    [Fact]
    public void Duplicate_names_are_rejected() =>
        Assert.Throws<InvalidOperationException>(() => new AnalyzerRegistry().Register(new DummyAnalyzer()).Register(new DummyAnalyzer()));
}

public class ScannerTests
{
    [Fact]
    public async Task Scans_samples_follows_links_and_skips_excluded_folders()
    {
        var bundle = await new ConfigScanner(TestHelpers.Analyzers())
            .ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });

        Assert.DoesNotContain(bundle.Findings, f => f.FilePath.Contains("node_modules"));
        Assert.Contains(bundle.Files, f => f.Path.EndsWith("connectionStrings.config") && f.Analyzer.Contains("linked"));
        Assert.Contains(bundle.Findings, f => f.Name == "PartnerApiKey");
        Assert.Contains(bundle.Findings, f => f.FilePath.EndsWith("appsettings.Production.json"));
        Assert.All(bundle.Files.Where(f => !f.Analyzer.Contains("linked")), f => Assert.NotNull(f.Sha256));
        Assert.Empty(bundle.Errors);
        Assert.Equal(WslName.MachineName, bundle.Host.MachineName);
    }

    [Fact]
    public async Task Records_errors_instead_of_failing()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("web.config"), "<not xml");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers())
            .ScanAsync(new ScanOptions { Roots = [dir.Path, dir.File("missing")], ResolveDns = false });
        Assert.Equal(2, bundle.Errors.Count);
    }

    [Fact]
    public async Task Skips_files_over_the_size_limit()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("appsettings.json"), "{\"ApiKey\":\"" + new string('a', 2000) + "\"}");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers())
            .ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, MaxFileBytes = 100 });
        Assert.Empty(bundle.Findings);
        Assert.Contains("limit", Assert.Single(bundle.Errors).Message);
    }

    [Fact]
    public async Task Resolves_names_with_dns_suffixes()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("appsettings.json"), "{\"ConnectionStrings\":{\"A\":\"Server=localhost;Database=d;User Id=u;Password=FakePw1\",\"B\":\"Server=shortname;Database=d;User Id=u;Password=FakePw2\"}}");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers())
            .ScanAsync(new ScanOptions { Roots = [dir.Path], ExtraDnsSuffixes = ["invalid"], DnsTimeout = TimeSpan.FromSeconds(2) });
        // localhost is local (not looked up); the short name is tried as-is and with the suffix.
        Assert.Contains(bundle.DnsResolutions, d => d.Name == "shortname");
        Assert.Contains(bundle.DnsResolutions, d => d.Name == "shortname.invalid");
        Assert.Contains("invalid", bundle.Host.DnsSuffixes);
    }
}

public class BundleTests
{
    private static GatherBundle Sample() => new()
    {
        Host = new HostInfo { MachineName = "WEB01", IpAddresses = ["10.0.0.9"] },
        Findings = [new Finding { Analyzer = "t", FilePath = "c:\\x\\web.config", Location = "l", Name = "n", Kind = CredentialKind.Password, Value = "FakeSecret1" }],
    };

    [Fact]
    public void Encrypted_round_trip()
    {
        var keys = BundleKeys.Generate("pw");
        using var pub = BundleKeys.LoadPublic(keys.PublicKeyPem);
        var bytes = BundleSerializer.Write(Sample(), pub);
        Assert.DoesNotContain("FakeSecret1", System.Text.Encoding.UTF8.GetString(bytes));

        using var priv = BundleKeys.LoadPrivate(keys.PrivateKeyPem, "pw");
        var back = BundleSerializer.Read(bytes, priv);
        Assert.Equal("FakeSecret1", back.Findings.Single().Value);
        Assert.Equal("WEB01", back.Host.MachineName);
    }

    [Fact]
    public void Wrong_key_and_missing_key_fail()
    {
        var a = BundleKeys.Generate(null);
        var b = BundleKeys.Generate(null);
        using var pubA = BundleKeys.LoadPublic(a.PublicKeyPem);
        var bytes = BundleSerializer.Write(Sample(), pubA);
        using var privB = BundleKeys.LoadPrivate(b.PrivateKeyPem, null);
        Assert.Throws<CryptographicException>(() => BundleSerializer.Read(bytes, privB));
        Assert.Throws<CryptographicException>(() => BundleSerializer.Read(bytes, null));
    }

    [Fact]
    public void Tampered_header_fails()
    {
        var keys = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(keys.PublicKeyPem);
        var text = System.Text.Encoding.UTF8.GetString(BundleSerializer.Write(Sample(), pub)).Replace("WEB01", "WEB02");
        using var priv = BundleKeys.LoadPrivate(keys.PrivateKeyPem, null);
        Assert.ThrowsAny<CryptographicException>(() => BundleSerializer.Read(System.Text.Encoding.UTF8.GetBytes(text), priv));
    }

    [Fact]
    public void Password_protected_private_key_needs_its_password()
    {
        var keys = BundleKeys.Generate("pw");
        Assert.Contains("ENCRYPTED PRIVATE KEY", keys.PrivateKeyPem);
        Assert.Throws<CryptographicException>(() => BundleKeys.LoadPrivate(keys.PrivateKeyPem, null));
        Assert.ThrowsAny<CryptographicException>(() => BundleKeys.LoadPrivate(keys.PrivateKeyPem, "wrong"));
    }

    [Fact]
    public void There_is_no_plaintext_mode()
    {
        Assert.Throws<ArgumentNullException>(() => BundleSerializer.Write(Sample(), null!));
        var plain = System.Text.Encoding.UTF8.GetBytes("{\"format\":\"credrem-bundle\",\"version\":1,\"encryption\":\"none\",\"payload\":\"\"}");
        Assert.Throws<InvalidDataException>(() => BundleSerializer.Read(plain, null));
    }

    [Fact]
    public void Small_keys_are_refused()
    {
        using var small = RSA.Create(2048);
        Assert.Throws<CryptographicException>(() => BundleSerializer.Write(Sample(), small));
    }
}
