using System.Text.Json;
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
        var bundle = await new ConfigScanner(TestHelpers.Analyzers())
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

    [Fact]
    public async Task Both_sides_say_who_ran_them_and_where()
    {
        var maker = new RunBy("CORP\\ann", "BUILD1", "build1.corp.example.test");
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false, MachineNameOverride = "WEB09", ConfigCreatedBy = maker });
        var here = RunBy.Current;
        Assert.Contains(Environment.UserName, here.User);
        Assert.Equal(here, bundle.Metadata!["gatherer"]!["runBy"].Deserialize<RunBy>(System.Text.Json.JsonSerializerOptions.Web));
        Assert.Equal(maker, bundle.Metadata["gatherer"]!["configCreatedBy"].Deserialize<RunBy>(System.Text.Json.JsonSerializerOptions.Web));

        // The intake writes its own part, whatever the bundle says.
        bundle.Metadata[CredentialStore.IntakeSection] = new JsonObject { ["user"] = "made up" };
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(bundle);
        s.Ingest(new() { Host = new() { MachineName = "OLD" } }); // no metadata at all
        foreach (var host in new[] { "web09", "old" })
        {
            var intake = JsonNode.Parse(s.BundlesFor(host).Single().Metadata!)![CredentialStore.IntakeSection]!;
            Assert.Equal(here, intake.Deserialize<RunBy>(System.Text.Json.JsonSerializerOptions.Web));
            Assert.InRange(DateTimeOffset.Parse(intake["receivedAtUtc"]!.GetValue<string>()), DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(1));
        }
    }

    [Fact]
    public void Names_from_outside_a_container_win_and_sudo_shows_the_person()
    {
        Assert.Equal(new RunBy("ann", "srv1", "srv1.corp.example.test"), RunBy.From(" ann ", "srv1.corp.example.test", "app"));
        Assert.Equal(new RunBy("ann", "srv1", null), RunBy.From("ann", "srv1", "app"));
        Assert.Equal((WslName.MachineName, true), (RunBy.From("", " ", "app").Machine, RunBy.From("", " ", "app").User.EndsWith("app", StringComparison.Ordinal)));
        if (OperatingSystem.IsWindows()) return;
        Assert.Equal("root (sudo by ann)", RunBy.From(null, null, "root", "ann").User);
        Assert.Equal("unknown", RunBy.From(null, null, "").User);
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
