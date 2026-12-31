using System.Security.Cryptography;
using Rekey.Core.Analyzers;
using Rekey.Core.Bundles;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Tests;

public class RegistryTests
{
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
        Assert.Empty(bundle.Errors);
        Assert.Equal(WslName.MachineName, bundle.Host.MachineName);
    }

    [Fact]
    public async Task Records_errors_instead_of_failing()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("web.config"), "<not xml");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers())
            .ScanAsync(new ScanOptions { Roots = [dir.Path, dir.File("missing")], ResolveDns = false, EarlierErrors = [new("/etc/nginx", "denied"), new(dir.File("missing"), "reported already")] });
        Assert.Equal(3, bundle.Errors.Count);
        Assert.Contains(new GatherError("/etc/nginx", "denied"), bundle.Errors); // from the search for websites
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
        var f = back.Findings.Single();
        Assert.Equal((null, 11), (f.Value, f.Length));
        Assert.Equal(SecretHash.For(pub).Of("FakeSecret1"), f.Hash);
        Assert.True(SecretHash.Matches(f.Hash!, "FakeSecret1"));
        Assert.False(SecretHash.Matches(f.Hash!, "FakeSecret2"));
        Assert.DoesNotContain("FakeSecret1", System.Text.Json.JsonSerializer.Serialize(Sample(), BundleSerializer.JsonOptions)); // however it is written
        Assert.Equal("WEB01", back.Host.MachineName);
    }

    [Fact]
    public void Hashes_are_slow_differ_between_deployments_and_must_be_made_for_the_intakes_key()
    {
        using var a = RSA.Create(3072);
        using var b = RSA.Create(3072);
        Assert.NotEqual(SecretHash.For(a).Of("same"), SecretHash.For(b).Of("same"));
        Assert.Equal(SecretHash.For(a).Of("same"), SecretHash.For(a).Of("same"));
        using var file = new MemoryStream();
        foreach (var bad in new[] { SecretHash.For(b).Of("x"), "x", "pbkdf2-sha1:1:AAAAAAAAAAAAAAAAAAAAAA==:AAAAAAAAAAAAAAAAAAAAAAAAAAA=", $"pbkdf2-sha512:1:AAAAAAAAAAAAAAAAAAAAAA==:{Convert.ToBase64String(new byte[64])}", SecretHash.For(a).Of("x") + "!" })
        {
            var bundle = Sample() with { Findings = [Sample().Findings[0] with { Value = null, Hash = bad, Length = 1 }] };
            Assert.Contains("wasn't made for this intake's key|malformed".Split('|'), m => Assert.Throws<InvalidDataException>(() => BundleSerializer.Read(BundleSerializer.Write(bundle, a), a)).Message.Contains(m, StringComparison.Ordinal));
        }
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
        using var priv = BundleKeys.LoadPrivate(keys.PrivateKeyPem, null);
        Assert.ThrowsAny<CryptographicException>(() => BundleSerializer.Read(TestHelpers.Header(BundleSerializer.Write(Sample(), pub), "host", "WEB02"), priv));
    }

    private static BundlePart Part(int i) => new() { Finding = new Finding { Analyzer = "a", FilePath = "f" + i, Location = "l", Name = "n", Kind = CredentialKind.Password, Value = Guid.NewGuid().ToString() } };

    [Fact]
    public void A_bundle_is_written_and_read_piece_by_piece()
    {
        using var key = RSA.Create(3072);
        var (made, most) = (0, 40_000);
        using var file = new MemoryStream();
        long writtenHalfway = 0;
        IEnumerable<BundlePart> Findings()
        {
            for (; made < most; made++) { if (made == most / 2) writtenHalfway = file.Length; yield return Part(made); }
        }
        var head = Sample();
        BundleSerializer.Write(file, head, Findings(), key, head.Host.MachineName, head.GatheredAtUtc);
        Assert.InRange(writtenHalfway, file.Length / 3, file.Length * 2 / 3); // not kept until all was there

        file.Position = 0;
        using var reader = BundleSerializer.Open(file, key, BundleSerializer.ReadEnvelope(file));
        using var parts = reader.Parts().GetEnumerator();
        for (var i = 0; i < 100; i++) Assert.True(parts.MoveNext());
        Assert.True(file.Position < file.Length / 5, $"{file.Position} of {file.Length} bytes were read for the first 100 findings");
        var n = 100;
        while (parts.MoveNext()) n++;
        Assert.Equal(most, n);
    }

    [Fact]
    public void Pieces_that_are_missing_swapped_or_changed_are_noticed()
    {
        using var key = RSA.Create(3072);
        var bundle = Sample() with { Findings = [.. Enumerable.Range(0, 8000).Select(i => Part(i).Finding!)] };
        var good = BundleSerializer.Write(bundle, key);
        Assert.Equal(8000, BundleSerializer.Read(good, key).Findings.Count);

        var env = BundleSerializer.ReadEnvelope(good);
        var start = Array.IndexOf(good, (byte)'\n') + 1;
        const int piece = 4 + BundlePieces.Size + BundlePieces.TagSize;
        Assert.True(env.ContentLength > start + 3 * piece);
        var (header, a, b, rest) = (good[..start], good[start..(start + piece)], good[(start + piece)..(start + 2 * piece)], good[(start + 2 * piece)..]);
        byte[] flipped = [.. good];
        flipped[start + piece + 100] ^= 1;
        byte[] last = [.. a]; // says that nothing follows
        last[0] |= 0x80;
        foreach (var bad in new byte[][] { [.. header, .. b, .. a, .. rest], [.. header, .. b, .. rest], [.. header, .. a, .. a, .. b, .. rest], flipped, [.. header, .. last, .. good[(int)env.ContentLength..]] })
            Assert.ThrowsAny<CryptographicException>(() => BundleSerializer.Read(bad, key));
        foreach (var cut in new[] { good[..start], good[..(start + piece)], good[..(start + piece + 500)], good[..(int)env.ContentLength], good[..^1], [.. good, 1] })
            Assert.Throws<InvalidDataException>(() => BundleSerializer.Read(cut, key));

        // Changed after it was checked, with everything in it valid: another bundle in its place.
        using var other = BundleSerializer.Open(new MemoryStream(BundleSerializer.Write(bundle, key)), key, env);
        Assert.Contains("changed while", Assert.Throws<InvalidDataException>(() => other.Parts().Count()).Message);
    }

    [Fact]
    public void One_entry_cant_take_all_the_memory()
    {
        using var key = RSA.Create(3072);
        var bytes = BundleSerializer.Write(Sample() with { Metadata = new() { ["x"] = new string('a', 40 << 20) } }, key);
        Assert.True(bytes.Length < 200_000);
        Assert.Contains("larger than 16 MB", Assert.Throws<InvalidDataException>(() => BundleSerializer.Read(bytes, key)).Message);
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
        var plain = System.Text.Encoding.UTF8.GetBytes("{\"format\":\"rekey-bundle\",\"version\":2,\"encryption\":\"none\"}\n");
        Assert.Throws<InvalidDataException>(() => BundleSerializer.Read(plain, null));
    }

    [Fact]
    public void Small_keys_are_refused()
    {
        using var small = RSA.Create(2048);
        Assert.Throws<CryptographicException>(() => BundleSerializer.Write(Sample(), small));
    }
}
