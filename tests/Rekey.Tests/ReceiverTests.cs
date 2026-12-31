using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Core.Transport;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

/// <summary>As in Docker: one part takes uploads and can't open them, another loads them and can't be reached.</summary>
public class ReceiverTests(DeploymentFixture made) : IClassFixture<DeploymentFixture>
{
    [Fact]
    public async Task What_the_receiver_saw_gets_to_the_part_that_loads_the_bundle()
    {
        var d = made.Deployment;
        Setup.GathererConfigCommand(d.Dir, "split", "https://localhost:8443", null, offline: false);
        var config = GathererConfig.Load(Path.Combine(d.Gatherers, "split.json"));
        using var pub = BundleKeys.LoadPublic(config.PublicKeyPem);
        using var inbox = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var store = db.Open();
        store.AddAllowedHosts(["WEB01"]);
        var key = Receipt.NewKey();
        var asked = new List<string>();

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        IntakeServer.AddLimits(builder.Services);
        await using var app = builder.Build();
        app.Use((http, next) => { http.Connection.RemoteIpAddress = IPAddress.Parse("10.0.0.9"); return next(); });
        IntakeServer.MapEndpoints(app, made.Config, inbox.Path, config.KeyId, key, n => { asked.Add(n); return [IPAddress.Parse("10.0.0.8")]; }, new TestLog().Logger);
        await app.StartAsync();
        using var http = app.GetTestClient();

        var bundle = new GatherBundle { Host = new HostInfo { MachineName = "WEB01", Fqdn = "web01.corp.test", IpAddresses = ["10.0.0.5"], Identity = MachineIdentity.Collect() } };
        Assert.True((await BundleUploader.UploadAsync(config, BundleSerializer.Write(bundle, pub, config.UploadToken), "t", null, attempts: 1, http: http)).Ok);
        // A name in a bundle that wasn't signed with the sender's token is never looked up.
        var forged = bundle with { BundleId = Guid.NewGuid(), Host = bundle.Host with { Fqdn = "elsewhere.corp.test" } };
        Assert.False((await BundleUploader.UploadAsync(config, TestHelpers.Seal(BundleSerializer.Write(forged, pub, config.UploadToken), "signature", "AAAA"), "t", null, attempts: 1, http: http)).Ok);
        Assert.Equal(["web01.corp.test"], asked);

        var cfg = made.Config;
        using (var intake = new Loader(store, cfg, key)) await intake.LoadAsync(inbox.Path);
        using var viewer = new FindingsViewer(store);
        var arrival = (await viewer.BundlesAsync("WEB01"))[0].Metadata!["arrival"]!;
        Assert.Equal("10.0.0.9", (string?)arrival["sentFrom"]);
        Assert.Contains("10.0.0.8", store.ListResolutions().Single().Address);
        Assert.Single((await viewer.WarningsAsync()).Newest.OfType<AddressWarning>());
        Assert.Empty(Directory.GetFiles(inbox.Path, "*.receipt", SearchOption.AllDirectories));
    }

    private sealed class Loader(CredentialStore store, IntakeConfig cfg, byte[] key) : IDisposable
    {
        private readonly Intake _intake = new(store, () => BundleKeys.LoadPrivate(File.ReadAllText(cfg.PrivateKey), File.ReadAllText(cfg.PrivateKeyPasswordFile).Trim()), () => UploadToken.Load(cfg.UploadTokensFile), receiptKey: key);
        public Task LoadAsync(string inbox) => _intake.WatchAsync(inbox, TimeSpan.Zero, once: true, autoLink: false, new TestLog().Logger, default);
        public void Dispose() => _intake.Dispose();
    }
}
