using System.Security.Cryptography;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Transport;
using Rekey.Store;
using Rekey.Tool;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Serilog.Events;

namespace Rekey.Tests;

// Made once for all tests of a class (IClassFixture), because keys and deployments take time to make. Tests that change a deployment make their own.

/// <summary>A key pair for bundles.</summary>
public sealed class KeyPairFixture : IDisposable
{
    private readonly string _privatePem;
    public RSA Public { get; }

    public KeyPairFixture()
    {
        var pair = BundleKeys.Generate(null);
        _privatePem = pair.PrivateKeyPem;
        Public = BundleKeys.LoadPublic(pair.PublicKeyPem);
    }

    /// <summary>An intake that opens this pair's bundles. Without tokens it doesn't check who sent them.</summary>
    internal Intake OpenIntake(CredentialStore store, Func<IReadOnlyList<UploadToken>>? tokens = null) =>
        new(store, () => BundleKeys.LoadPrivate(_privatePem, null), tokens, receiptKey: ReceiptKey);

    internal static readonly byte[] ReceiptKey = Receipt.NewKey();

    public void Dispose() => Public.Dispose();
}

/// <summary>A deployment made by 'rekey setup' without Docker. For reading only.</summary>
public class DeploymentFixture : IDisposable
{
    private readonly TempDir _dir = new();
    public string Dir => _dir.Path;
    internal Deployment Deployment { get; }
    internal IntakeConfig Config => IntakeConfig.Load(Deployment.IntakeConfig);

    public DeploymentFixture() : this("local") { }

    protected DeploymentFixture(string mode)
    {
        TestSetup.Run(Dir, 8443, mode);
        Deployment = new Deployment(Dir);
    }

    public void Dispose()
    {
        _dir.Dispose();
        GC.SuppressFinalize(this);
    }
}

/// <summary>The same, made for Docker.</summary>
public sealed class DockerDeploymentFixture() : DeploymentFixture("docker");

/// <summary>A deployment with one gatherer config, and its intake answering in memory: no port, certificate or running server.</summary>
public sealed class MemoryIntakeFixture : IAsyncLifetime
{
    private readonly DeploymentFixture _deployment = new();
    private WebApplication? _app;
    private CredentialStore? _store;
    private Intake? _intake;
    private HttpClient? _http;

    public TestLog Log { get; } = new(level: LogEventLevel.Verbose);
    public string Dir => _deployment.Dir;
    public string Inbox => _deployment.Deployment.Inbox;
    public GathererConfig Config { get; private set; } = null!;
    public RSA PublicKey { get; private set; } = null!;
    public CredentialStore Store => _store!;
    public HttpClient Http => _http!;
    public string DatabaseKey { get; private set; } = "";
    public string PrivateKeyPassword { get; private set; } = "";

    public async Task InitializeAsync()
    {
        Setup.GathererConfigCommand(Dir, "batch1", "https://localhost:8443", null, offline: false);
        var cfg = _deployment.Config;
        Config = GathererConfig.Load(Path.Combine(_deployment.Deployment.Gatherers, "batch1.json"));
        PublicKey = BundleKeys.LoadPublic(Config.PublicKeyPem);
        DatabaseKey = File.ReadAllText(cfg.DatabaseKeyFile).Trim();
        PrivateKeyPassword = File.ReadAllText(cfg.PrivateKeyPasswordFile).Trim();
        _store = CredentialStore.Open(cfg.Provider, DatabaseTarget.Read(cfg.Database), DatabaseKey, createIfMissing: true);
        _store.HashFor(PublicKey);
        _intake = new Intake(_store, () => BundleKeys.LoadPrivate(File.ReadAllText(cfg.PrivateKey), PrivateKeyPassword), () => UploadToken.Load(cfg.UploadTokensFile), receiptKey: KeyPairFixture.ReceiptKey);

        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        IntakeServer.AddLimits(builder.Services);
        _app = builder.Build();
        IntakeServer.MapEndpoints(_app, cfg, Inbox, Config.KeyId, KeyPairFixture.ReceiptKey, null, Log.Logger);
        await _app.StartAsync();
        _http = _app.GetTestClient();
    }

    public Task CheckInboxAsync() => _intake!.WatchAsync(Inbox, TimeSpan.Zero, once: true, autoLink: false, Log.Logger, default);

    public Task<BundleUploader.UploadResult> SendAsync(GathererConfig config, byte[] bundle) =>
        BundleUploader.UploadAsync(config, bundle, "t", Log.Logger, attempts: 1, http: Http);

    /// <summary>The sample files, scanned, on a computer that may send them.</summary>
    public async Task<Core.Models.GatherBundle> ScanAsync()
    {
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions
        {
            Roots = [TestHelpers.SamplesDir], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, Log = Log.Logger,
        });
        Store.AddAllowedHosts([bundle.Host.MachineName]);
        return bundle;
    }

    public async Task DisposeAsync()
    {
        _http?.Dispose();
        if (_app is not null) await _app.DisposeAsync();
        _intake?.Dispose();
        _store?.Dispose();
        PublicKey?.Dispose();
        _deployment.Dispose();
    }
}
