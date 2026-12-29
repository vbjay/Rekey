using System.Text.Json;
using System.Text.Json.Nodes;
using Rekey.Core.Analyzers;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Metadata;
using Rekey.Store;

namespace Rekey.Tests;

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
        Assert.Equal("srv1.corp.example.test", RunBy.NameWithin(Task.FromResult<string?>("srv1.corp.example.test"), TimeSpan.Zero));
        Assert.Null(RunBy.NameWithin(new TaskCompletionSource<string?>().Task, TimeSpan.FromMilliseconds(20))); // DNS doesn't answer
        Assert.Null(RunBy.NameWithin(Task.FromException<string?>(new InvalidOperationException()), TimeSpan.Zero));
    }

    [Fact]
    public void Open_ports_say_what_they_are_registered_for()
    {
        foreach (var (port, text) in new[] { (22, "ssh: The Secure Shell (SSH) Protocol"), (3389, "rdp: Remote Desktop"), (1433, "sql server: Microsoft SQL Server"), (6010, "x11: X Window System"),
            (465, "urd: URL Rendezvous Directory for SSM\nsubmissions: Message Submission over TLS protocol"), (999, "garcon\npuprouter"), (65000, null) })
            Assert.Equal(text, HostPorts.ServicesOf(port));

        var metadata = JsonNode.Parse("""
            { "system": { "a": 1 }, "openPorts": [ { "port": 443, "address": "::", "process": "nginx", "program": "/usr/sbin/nginx" }, { "port": 80, "address": "0.0.0.0", "process": "nginx" },
              { "port": 443, "address": "0.0.0.0", "process": "nginx", "program": "/usr/sbin/nginx" }, { "port": 5432, "address": "127.0.0.1", "process": null }, { "port": 5432, "address": "::1" },
              { "port": 65000, "address": "10.0.0.5" }, { "port": 465, "address": "10.0.0.5" }, { "port": "x" }, { "port": -1 }, { "port": 99999 }, { "port": 81, "address": 5, "process": {} }, 7, null ] }
            """);
        var ports = HostPorts.From(metadata)!;
        Assert.Equal(["80 (http, www, www-http)", "81", "443 (https)", "465 (urd, submissions)", "5432 (postgresql)", "65000"], ports.Select(p => p.Port == 81 ? "81" : p.Label));
        Assert.Equal(("Network", "::, 0.0.0.0", "nginx"), (ports[2].From, ports[2].Addresses, ports[2].By));
        Assert.Equal(("This computer only", "127.0.0.1, ::1", "unknown"), (ports[4].From, ports[4].Addresses, ports[4].By));
        Assert.Equal("Network", ports[1].From); // an unreadable address isn't called safe
        Assert.Equal(["system"], HostPorts.Rest(metadata)!.AsObject().Select(p => p.Key));
        Assert.NotNull(metadata!["openPorts"]); // the bundle's own stays as it is
        foreach (var none in new[] { null, "1", "{}", """{ "openPorts": { "error": "x" } }""" }) Assert.Null(HostPorts.From(none is null ? null : JsonNode.Parse(none)));
    }

    [Fact]
    public void The_gatherer_records_open_ports_without_command_lines()
    {
        using var mine = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        mine.Start();
        var port = ((System.Net.IPEndPoint)mine.LocalEndpoint).Port;
        var all = new OpenPortsMetadata().Collect(new() { CommandLine = [], MachineName = "x" }).AsArray();
        var me = Assert.Single(all, p => p!["port"]!.GetValue<int>() == port)!.AsObject();
        Assert.Equal(["port", "address", "process", "processId", "program"], me.Select(p => p.Key));
        Assert.Equal(("127.0.0.1", Environment.ProcessId), (me["address"]!.GetValue<string>(), me["processId"]!.GetValue<int>()));
        Assert.True(Assert.Single(HostPorts.From(new JsonObject { [OpenPortsMetadata.Section] = all.DeepClone() })!, p => p.Port == port).OnlyLocal);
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
