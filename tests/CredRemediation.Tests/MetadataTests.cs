using System.Text.Json.Nodes;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Metadata;
using CredRemediation.Store;

namespace CredRemediation.Tests;

public class MetadataTests
{
    [Fact]
    public void Providers_are_discovered()
    {
        var names = MetadataCollector.Discover().Select(p => p.Name).ToList();
        Assert.Contains("system", names);
        Assert.Contains("network", names);
        Assert.Contains("gatherer", names);
    }

    [Fact]
    public async Task Bundle_carries_metadata_and_arguments_through_encryption_and_ingest()
    {
        string[] args = ["--root", "/scan", "--config", "gatherer.json"];
        var bundle = await new ConfigScanner(AnalyzerRegistry.CreateDefault())
            .ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false, CommandLine = args, MachineNameOverride = "WEB09" });

        var meta = bundle.Metadata!;
        Assert.Equal(args, meta["gatherer"]!["arguments"]!.AsArray().Select(a => a!.GetValue<string>()));
        Assert.Equal("WEB09", meta["system"]!["reportedMachineName"]!.GetValue<string>());
        Assert.False(string.IsNullOrEmpty(meta["system"]!["hostName"]!.GetValue<string>()));
        Assert.NotEmpty(meta["network"]!["interfaces"]!.AsArray());

        var keys = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(keys.PublicKeyPem);
        using var priv = BundleKeys.LoadPrivate(keys.PrivateKeyPem, null);
        var back = BundleSerializer.Read(BundleSerializer.Write(bundle, pub), priv);
        Assert.Equal("/scan", back.Metadata!["gatherer"]!["arguments"]![1]!.GetValue<string>());

        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(back);
        var stored = JsonNode.Parse(s.BundlesFor("web09").Single().Metadata!)!;
        Assert.Equal("gatherer.json", stored["gatherer"]!["arguments"]![3]!.GetValue<string>());
    }

    private sealed class Broken : IMetadataProvider
    {
        public string Name => "broken";
        public JsonNode Collect(MetadataContext context) => throw new InvalidOperationException("boom");
    }

    [Fact]
    public void A_failing_provider_records_its_error()
    {
        var result = MetadataCollector.Collect([new Broken()], new MetadataContext { CommandLine = [], MachineName = "x" });
        Assert.Equal("boom", result["broken"]!["error"]!.GetValue<string>());
    }
}
