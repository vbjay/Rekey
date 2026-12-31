using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tool;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;

namespace Rekey.Tests;

/// <summary>An API over a database with the samples in it: in memory, or on a real port with its own certificate.</summary>
internal sealed class TestApi : IAsyncDisposable
{
    public TempDir Dir { get; } = new();
    public TestLog Log { get; } = new();
    public List<UploadToken> Tokens { get; } = [];
    public X509Certificate2 Certificate { get; } = Make("rekey API");
    public CredentialStore Store { get; private set; } = null!;
    public FakeGatherers Gatherers { get; } = new();
    public int Port { get; private set; } = 1;
    private readonly bool _listens;
    private WebApplication _app = null!;
    private readonly List<ApiConnection> _connections = [];

    private TestApi(bool listens) => _listens = listens;

    public static X509Certificate2 Make(string organization) => X509CertificateLoader.LoadPkcs12(Setup.MakeCertificate(["localhost"], "x", organization, "api").Pfx, "x");
    public static string Hash(X509Certificate2 c) => c.GetCertHashString(HashAlgorithmName.SHA256).ToLowerInvariant();

    public static async Task<TestApi> StartAsync(bool listens = false)
    {
        var api = new TestApi(listens);
        api.Store = CredentialStore.Open(api.Dir.File("api.db"), TestDb.Key);
        api.Store.Ingest(await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false, MachineNameOverride = "WEB01" }));
        api.Store.LinkBySecret(dryRun: false);
        await api.StartAppAsync();
        return api;
    }

    private async Task StartAppAsync()
    {
        if (_listens) Port = TestSetup.FreePort();
        _app = await ApiHost.StartAsync(new(IPAddress.Loopback, Port, Certificate, () => Tokens, () => CredentialStore.Open(Dir.File("api.db"), TestDb.Key, createIfMissing: false), Dir.Path, Gatherers, Log.Logger),
            CancellationToken.None, _listens ? null : h => h.UseTestServer());
    }

    public async Task RestartAsync() { await _app.DisposeAsync(); await StartAppAsync(); }

    public ViewerConfig Config(string name = "test", bool readOnly = false, DateTimeOffset? expires = null)
    {
        var token = ViewerConfig.NewToken();
        Tokens.Add(new UploadToken { Name = name, Sha256 = UploadToken.Hash(token), ReadOnly = readOnly, ExpiresAtUtc = expires });
        return new ViewerConfig { Name = name, ApiUrl = $"https://127.0.0.1:{Port}", CertificateSha256 = Hash(Certificate), Token = token };
    }

    /// <summary>Goes on working after a restart of the API.</summary>
    private sealed class Current(TestApi api) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => new HttpMessageInvoker(api._app.GetTestServer().CreateHandler()).SendAsync(request, ct);
    }

    public HttpMessageHandler Handler => new Current(this);

    public ApiConnection Connect(ViewerConfig config)
    {
        var c = new ApiConnection(config, _listens ? null : new Current(this));
        _connections.Add(c);
        return c;
    }

    public IFindings Viewer(ViewerConfig? config = null) => FindingsClient.Create(Connect(config ?? Config()));

    public async ValueTask DisposeAsync()
    {
        foreach (var c in _connections) c.Dispose();
        await _app.DisposeAsync();
        Store.Dispose();
        Certificate.Dispose();
        Dir.Dispose();
    }
}

internal sealed class FakeGatherers : IGatherers
{
    public GathererInfo Info => new(null, "https://intake.example.test:8443");
    public IReadOnlyList<string> Folders { get; private set; } = [];
    public GathererMade Make(string name, string? runtime, string? host, IReadOnlyList<string> folders) { Folders = folders; return new("rekey-scan.exe", $"Built {name} for {runtime} at {host}.", "/gatherers/x"); }
    public string? File { get; set; }
    public IReadOnlyList<SetupGatherer> Existing { get; set; } = [];
    public (string Url, string? Certificate) TimeServer { get; set; } = (SetupScript.Public, null);
    public string? FileFor(string name, string? runtime) => name == "x" ? File : null;
}

/// <summary>What viewers change, in projects and their files.</summary>
public class ApiProjectTests
{
    [Fact]
    public async Task Each_window_has_its_own_undo_and_errors_keep_their_kind()
    {
        await using var api = await TestApi.StartAsync();
        var config = api.Config();
        var (a, b) = (api.Viewer(config), api.Viewer(config));
        await a.SummaryAsync(); await b.SummaryAsync();
        var ids = (await a.CredentialsAsync()).Where(c => c.GroupId is null).Take(2).Select(c => c.Id).ToList();
        await a.LinkAsync(ids, null);
        Assert.NotNull(a.NextUndo);
        await b.SummaryAsync();
        Assert.Null(b.NextUndo);
        Assert.Null(await b.UndoLinkingAsync());
        Assert.NotNull(await a.UndoLinkingAsync());
        Assert.Null(a.NextUndo);
        Assert.All((await b.CredentialsAsync()).Where(c => ids.Contains(c.Id)), c => Assert.Null(c.GroupId));

        await Assert.ThrowsAsync<KeyNotFoundException>(() => a.DetailAsync(-1));
        await Assert.ThrowsAsync<ArgumentException>(() => a.MergeGroupsAsync([1]));
    }

    /// <summary>The credential numbers of one project mean other credentials in the next.</summary>
    [Fact]
    public async Task A_change_never_lands_in_another_project_not_even_after_a_restart()
    {
        await using var api = await TestApi.StartAsync();
        var (a, b) = (api.Viewer(), api.Viewer());
        await a.SummaryAsync(); await b.SummaryAsync();
        var id = (await a.CredentialsAsync())[0].Id;
        await api.RestartAsync();
        await a.SetStatusAsync([id], CredentialStatus.Rotated, null, false); // the same project: goes on

        await b.NewProjectAsync("next", new ProjectOptions { SaveCurrent = true });
        Assert.Equal((0, 1), (a.Generation, b.Generation));
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.RenameProjectAsync("wrong one"));
        await api.RestartAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => a.RenameProjectAsync("wrong one"));
        await a.SummaryAsync();
        Assert.Equal(1, a.Generation);
        await a.RenameProjectAsync("right one");
        Assert.Equal("right one", (await b.SummaryAsync()).Project);
    }

    [Fact]
    public async Task Project_files_go_both_ways_and_no_other_file_can_be_asked_for()
    {
        await using var api = await TestApi.StartAsync();
        var viewer = api.Viewer();
        var before = await viewer.SummaryAsync();
        var path = await viewer.ExportProjectAsync("a-long-enough-password", "a-long-enough-password");
        var copy = new MemoryStream();
        await using (var file = await viewer.OpenProjectFileAsync(Path.GetFileName(path))) await file.CopyToAsync(copy);
        Assert.Equal(await File.ReadAllBytesAsync(path), copy.ToArray());

        await viewer.NewProjectAsync(null, new ProjectOptions { SaveCurrent = false }, CredentialStore.DiscardWord);
        Assert.Equal(0, (await viewer.SummaryAsync()).Credentials);
        copy.Position = 0;
        var name = await viewer.AddProjectFileAsync(@"..\..\my & project.credproj", copy);
        Assert.Equal("my - project.credproj", name);
        Assert.True(File.Exists(Path.Combine(viewer.ProjectsFolder, name)));
        await viewer.ImportProjectAsync(name, "a-long-enough-password", new ProjectOptions { SaveCurrent = false }, CredentialStore.DiscardWord);
        Assert.Equal(before.Credentials, (await viewer.SummaryAsync()).Credentials);

        foreach (var other in new[] { "../api.db", api.Dir.File("api.db"), "api.db", "" })
        {
            await Assert.ThrowsAsync<KeyNotFoundException>(() => viewer.OpenProjectFileAsync(other));
            await Assert.ThrowsAsync<KeyNotFoundException>(() => viewer.ImportProjectAsync(other, null, new ProjectOptions { SaveCurrent = false }, CredentialStore.DiscardWord));
        }
        api.Gatherers.File = api.Dir.File("program");
        await File.WriteAllTextAsync(api.Gatherers.File, "program");
        await using (var g = await viewer.OpenGathererAsync("x", null)) Assert.True(g.ReadByte() >= 0);
        await Assert.ThrowsAsync<KeyNotFoundException>(() => viewer.OpenGathererAsync("y", null));
    }

    /// <summary>'api help': a browser gets in only by its link, and a call only with a token of its own.</summary>
}

public class ApiTests
{
    [Fact]
    public async Task A_read_only_viewer_looks_and_changes_nothing()
    {
        await using var api = await TestApi.StartAsync();
        var viewer = api.Viewer(api.Config("auditor", readOnly: true));
        var one = (await viewer.CredentialsAsync())[0];
        await viewer.DetailAsync(one.Id);
        await viewer.WarningsAsync();
        Assert.Contains("read-only", (await Assert.ThrowsAsync<InvalidOperationException>(() => viewer.SetStatusAsync([one.Id], "rotated", null, false))).Message);
        await Assert.ThrowsAsync<InvalidOperationException>(() => viewer.AddAllowedHostsAsync(["X"]));
        await Assert.ThrowsAsync<InvalidOperationException>(() => viewer.OpenGathererAsync("a", null)); // it holds an upload token
        Assert.Equal(one.Status, (await viewer.CredentialsAsync()).Single(c => c.Id == one.Id).Status);
        Assert.Contains(api.Log.Lines, l => l.Contains("auditor") && l.Contains("read-only"));

        // Nothing that changes something is on the list, whatever it is called.
        var may = ApiContract.Calls.Values.Where(c => FindingsViewer.IsReadOnly(c.Name)).ToList();
        Assert.All(may, c => Assert.Contains(c.Verb, new[] { "GET", "QUERY" }));
        foreach (var no in new[] { "VaultSecrets", "VaultSignIn", "PreviewByDns", "MakeRemediation", "OpenGatherer", "OpenProjectFile", "ExportProject" }) Assert.DoesNotContain(may, c => c.Name == no);
        Assert.Contains(may, c => c.Name == "Credentials");
    }

    /// <summary>An address has only text. Without this, a kind of argument that nobody taught the API to read fails when a viewer first uses it.</summary>
    [Fact]
    public void Every_argument_in_an_address_can_be_read_back()
    {
        var all = ApiContract.Calls.Values.SelectMany(c => c.Parameters.Where(p => c.PlaceOf(p) is ArgumentPlace.Address or ArgumentPlace.Query)).ToList();
        Assert.Contains(all, p => p.ParameterType == typeof(bool));
        Assert.All(all, p =>
        {
            object value = p.ParameterType == typeof(string) ? "a" : p.ParameterType == typeof(bool) ? true : Convert.ChangeType(7, p.ParameterType);
            Assert.Equal(value, ApiCall.Read(p, Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)));
        });
        Assert.Throws<ArgumentException>(() => ApiCall.Read(all.First(p => p.ParameterType == typeof(bool)), "maybe"));
    }

    [Fact]
    public async Task An_expired_viewer_config_stops_working()
    {
        await using var api = await TestApi.StartAsync();
        await api.Viewer(api.Config("soon", expires: DateTimeOffset.UtcNow.AddDays(1))).SummaryAsync();
        Assert.Contains("expired on", (await Assert.ThrowsAsync<ApiException>(() => api.Viewer(api.Config("late", expires: DateTimeOffset.UtcNow.AddMinutes(-1))).SummaryAsync())).Message);
    }

    [Fact]
    public void Configs_for_others_expire_and_the_deployments_own_do_not()
    {
        using var dir = new TempDir();
        TestSetup.Run(dir.Path, 9000);
        var d = new Deployment(dir.Path);
        Viewers.Add(dir.Path, "auditor", null, readOnly: true);
        Viewers.Add(dir.Path, "tool", null, days: 0);
        Assert.Throws<ArgumentException>(() => Viewers.Add(dir.Path, "never", null, days: -1));
        var tokens = UploadToken.Load(d.ApiTokens).ToDictionary(t => t.Name);
        Assert.True(tokens["auditor"].ReadOnly);
        Assert.InRange(tokens["auditor"].ExpiresAtUtc!.Value, DateTimeOffset.UtcNow.AddDays(89), DateTimeOffset.UtcNow.AddDays(91));
        Assert.Equal((false, null), (tokens["tool"].ReadOnly, tokens["tool"].ExpiresAtUtc));
        Assert.Null(tokens[Viewers.Desktop].ExpiresAtUtc);
        Assert.Equal(0, Setup.TokenList(dir.Path, api: true));
    }

    private static string Text(object? o) => JsonSerializer.Serialize(o, ApiContract.Json);

    [Fact]
    public async Task The_queue_is_pushed_to_the_viewer_when_it_changes()
    {
        await using var api = await TestApi.StartAsync();
        using var enough = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var events = api.Viewer().WatchQueueAsync(enough.Token).GetAsyncEnumerator(enough.Token);
        Assert.True(await events.MoveNextAsync());
        Assert.Equal((true, 0), (events.Current.Known, events.Current.Waiting));

        var next = events.MoveNextAsync().AsTask();
        await Task.Delay(500);
        Assert.False(next.IsCompleted); // nothing changed, so nothing is sent
        var began = System.Diagnostics.Stopwatch.StartNew();
        await File.WriteAllTextAsync(api.Dir.File("one.credbundle"), "x");
        Assert.True(await next);
        Assert.Equal(1, events.Current.Waiting);
        Assert.True(began.Elapsed < TimeSpan.FromSeconds(8), "it came with the next look, not with the change");
    }

    [Fact]
    public async Task Every_read_gives_a_viewer_the_same_as_the_database()
    {
        await using var api = await TestApi.StartAsync();
        Directory.CreateDirectory(api.Dir.File("failed"));
        await File.WriteAllTextAsync(api.Dir.File("failed/late.credbundle"), "x");
        api.Store.AddDnsSuffix("corp.example.test");
        api.Store.AddAlias("sql01", "10.0.0.5");
        using var here = new FindingsViewer(api.Store, inbox: api.Dir.Path, gatherers: api.Gatherers);
        var there = api.Viewer();
        var linked = (await here.CredentialsAsync()).First(c => c.GroupId is not null).Id;

        async Task Same<T>(Func<IFindings, Task<T>> ask)
        {
            var (a, b) = (await ask(here), await ask(there));
            Assert.Equal(Text(a), Text(b));
            Assert.True(Text(a).Length > 2, "nothing to compare");
        }
        await Same(v => v.SummaryAsync());
        await Same(v => v.QueueAsync());
        await Same(v => v.CredentialsAsync());
        await Same(v => v.CredentialsAsync(new CredentialFilter { Status = CredentialStatus.All[0] }));
        await Same(v => v.DetailAsync(linked));
        await Same(v => v.GroupsAsync());
        await Same(v => v.GroupNamesAsync());
        foreach (var host in new[] { "FARM1", "FARM2" })
            api.Store.Ingest(new GatherBundle { Host = new HostInfo { MachineName = host }, Findings = [new() { Analyzer = "t", FilePath = "a.json", Location = "Smtp:Password", Name = "Smtp:Password", Kind = CredentialKind.Password, Value = "fake-" + host }] });
        await there.LinkHostsAsync(["FARM1", "FARM2"], "farm");
        Assert.Single(Assert.Single(await there.FarmsAsync()).Differences);
        await Same(v => v.HostsAsync());
        await Same(v => v.FarmsAsync());
        api.Store.Ingest(new GatherBundle { Host = new HostInfo { MachineName = "COPY1" }, Findings = [new() { Analyzer = "t", FilePath = "b.json", Location = "Mail:Password", Name = "Mail:Password", Kind = CredentialKind.Password, Value = "fake-FARM1" }] });
        await Same(v => v.AffectedHostsAsync("FARM1"));
        await Same(v => v.BundlesAsync("WEB01"));
        await Same(v => v.SuffixesAsync());
        await Same(v => v.ResolutionsAsync());
        await Same(v => v.PreviewBySecretAsync());
        await Same(v => v.PreviewBySettingAsync());
        await Same(v => v.PlanRemediationAsync([linked], true));
        await Same(v => v.ProjectHasDataAsync());
        await Same(v => v.GathererAsync());
        await Same(v => v.SetupChoicesAsync());
        await Same(v => v.MakeGathererAsync("x", "win-x64", "h"));

        var (w1, w2) = (await here.WarningsAsync(), await there.WarningsAsync());
        Assert.True(w1.Total > 0 && w1.Same(w2)); // the kinds survive the trip
        Assert.Equal(here.ProjectsFolder, there.ProjectsFolder);
        Assert.Contains(w2.Newest, w => w is HeldUploadWarning);
        Assert.True(await there.CloseWarningAsync(w2.Newest.First(w => w is HeldUploadWarning)));
        Assert.False(File.Exists(api.Dir.File("failed/late.credbundle")));
    }

    /// <summary>A kind without a name for the API would arrive as no warning at all, or fail for everyone.</summary>
    [Fact]
    public void Every_kind_of_warning_has_a_name_in_the_API() =>
        Assert.Equal(typeof(ViewerWarning).Assembly.GetTypes().Where(t => t.IsSubclassOf(typeof(ViewerWarning))).ToHashSet(),
            typeof(ViewerWarning).GetCustomAttributes(typeof(System.Text.Json.Serialization.JsonDerivedTypeAttribute), false).Cast<System.Text.Json.Serialization.JsonDerivedTypeAttribute>().Select(a => a.DerivedType).ToHashSet());

    [Fact]
    public async Task Only_a_viewer_with_a_valid_config_gets_an_answer()
    {
        await using var api = await TestApi.StartAsync();
        var config = api.Config("laptop");
        var viewer = api.Viewer(config);
        Assert.True((await viewer.SummaryAsync()).Credentials > 0);

        var wrong = await Assert.ThrowsAsync<ApiException>(() => api.Viewer(config with { Token = ViewerConfig.NewToken() }).SummaryAsync());
        Assert.Contains("unknown or revoked", wrong.Message);
        api.Tokens.Single().RevokedAtUtc = DateTimeOffset.UtcNow;
        await Assert.ThrowsAsync<ApiException>(viewer.SummaryAsync); // at once, though its window is open
        api.Tokens.Single().RevokedAtUtc = null;

        var http = api.Connect(config).Http;
        async Task<HttpStatusCode> Ask(Action<HttpRequestMessage> change, string path = "/api/v1/credentials", string body = "{}", string verb = Verb.Query)
        {
            using var r = new HttpRequestMessage(new HttpMethod(verb), path) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            r.Headers.Add(ApiContract.SessionHeader, "a");
            change(r);
            using var answer = await http.SendAsync(r);
            if (!answer.IsSuccessStatusCode) Assert.NotNull(await answer.Content.ReadFromJsonAsync<ApiProblem>(ApiContract.Json));
            return answer.StatusCode;
        }
        Assert.Equal(HttpStatusCode.OK, await Ask(_ => { }));
        // Even with a valid token: a web page in a browser on this computer, and a name an attacker points at it.
        Assert.Equal(HttpStatusCode.Forbidden, await Ask(r => r.Headers.Add("Origin", "https://evil.example")));
        Assert.Equal(HttpStatusCode.Forbidden, await Ask(r => r.Headers.Add("Sec-Fetch-Site", "cross-site")));
        Assert.Equal(HttpStatusCode.Forbidden, await Ask(r => r.Headers.Host = "evil.example"));
        foreach (var verb in new[] { "GET", "POST", "DELETE", "query", "HEAD" }) Assert.Equal(HttpStatusCode.MethodNotAllowed, await Ask(_ => { }, verb: verb));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, await Ask(r => r.Content = new StringContent("{}")));
        foreach (var path in new[] { "/", "/api/v1/", "/api/v1/Credentials", "/api/v1/hosts/a/b/c", "/api/v1/x/../credentials/1/2", "/api/v1/get_NextUndo", "/api/v1/Dispose", "/health" }) Assert.Equal(HttpStatusCode.NotFound, await Ask(_ => { }, path));
        Assert.Equal(HttpStatusCode.BadRequest, await Ask(r => r.Headers.Remove(ApiContract.SessionHeader)));
        foreach (var body in new[] { "[]", "not json", "{}", """{"ids":null}""" }) Assert.Equal(HttpStatusCode.BadRequest, await Ask(_ => { }, "/api/v1/groups/unlink", body, Verb.Post));
        http.DefaultRequestHeaders.Remove(ApiContract.VersionHeader);
        Assert.Equal(HttpStatusCode.UpgradeRequired, await Ask(r => r.Headers.Add(ApiContract.VersionHeader, "older")));

        Assert.Contains(api.Log.Lines, l => l.Contains("API call refused", StringComparison.Ordinal));
        Assert.DoesNotContain(api.Log.Lines, l => l.Contains(config.Token, StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_call_returns_or_logs_a_secret()
    {
        await using var api = await TestApi.StartAsync();
        var viewer = api.Viewer(api.Config("laptop"));
        var all = await viewer.CredentialsAsync();
        var secrets = api.Store.SecretsFor().Where(s => s.Length >= 8).ToList();
        Assert.NotEmpty(secrets);
        var lists = Text(all) + Text(await viewer.GroupsAsync()) + Text(await viewer.DetailAsync(all[0].Id)) + Text(await viewer.WarningsAsync());
        Assert.All(secrets, s => Assert.DoesNotContain(s, lists));
        Assert.DoesNotContain(typeof(IFindings).GetMethods(), m => m.Name.Contains("reveal", StringComparison.OrdinalIgnoreCase));
        // New passwords for the scripts aren't kept or logged.
        var entry = new RemediationEntry([all.First(c => c.GroupId is null).Id], "x", "fake-new-value-123");
        await viewer.MakeRemediationAsync([entry]);
        Assert.DoesNotContain(api.Log.Lines, l => l.Contains("fake-new-value-123", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_help_page_passes_calls_on_but_never_lends_a_token()
    {
        await using var api = await TestApi.StartAsync();
        var config = api.Config("dev");
        var (app, url) = await ApiHelp.StartAsync(config, CancellationToken.None, h => h.UseTestServer(), api.Handler);
        await using var _ = app;
        using var browser = app.GetTestServer().CreateClient();
        browser.BaseAddress = new Uri("http://localhost");
        foreach (var path in new[] { "/api", "/openapi.json", "/api/v1/summary", "/?token=wrong" }) Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync(path)).StatusCode);

        var entered = await browser.GetAsync("/?token=" + url.Split("token=")[1]);
        var cookie = entered.Headers.GetValues("Set-Cookie").Single();
        Assert.Contains("httponly", cookie);
        Assert.Contains("samesite=strict", cookie);
        browser.DefaultRequestHeaders.Add("Cookie", cookie.Split(';')[0]);

        var page = await browser.GetAsync("/api/");
        var html = await page.Content.ReadAsStringAsync();
        Assert.True(page.IsSuccessStatusCode, html);
        Assert.DoesNotContain(config.Token, html);
        Assert.DoesNotContain("https://", html); // nothing from elsewhere, and the policy says so too
        Assert.Contains("connect-src 'self'", page.Headers.GetValues("Content-Security-Policy").Single());

        Task<HttpResponseMessage> Call(string? token, string call = "summary", string? origin = null)
        {
            var r = new HttpRequestMessage(HttpMethod.Get, ApiContract.Path + call);
            if (token is not null) r.Headers.Authorization = new("Bearer", token);
            if (origin is not null) r.Headers.Add("Origin", origin);
            return browser.SendAsync(r);
        }
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(null)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call("cra_wrong")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(config.Token, origin: "https://evil.example")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Call(config.Token, "Dispose")).StatusCode);
        var good = await Call(config.Token, origin: "http://localhost");
        Assert.True((await good.Content.ReadFromJsonAsync<SummaryView>(ApiContract.Json))!.Credentials > 0);
        Assert.True(good.Headers.Contains(ApiContract.StateHeader));
        using (var r = new HttpRequestMessage(new HttpMethod(Verb.Query), ApiContract.Path + "credentials") { Content = new StringContent("""{"filter":{"host":"none"}}""", Encoding.UTF8, "application/json") })
        {
            r.Headers.Authorization = new("Bearer", config.Token);
            Assert.Equal("[]", await (await browser.SendAsync(r)).Content.ReadAsStringAsync()); // the body gets through
        }
        api.Tokens.Single().RevokedAtUtc = DateTimeOffset.UtcNow;
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(config.Token)).StatusCode);
    }

    [Fact]
    public void Every_call_is_described()
    {
        var paths = ApiHelp.Describe()["paths"]!.AsObject();
        var described = paths.SelectMany(p => p.Value!.AsObject().Select(v => (Call: $"{v.Key} {p.Key}", v.Value))).ToList();
        Assert.Equal(ApiContract.Calls.Count, described.Count);
        Assert.All(described, d => Assert.False(string.IsNullOrEmpty((string?)d.Value!["description"]) || d.Value["tags"]![0] is null, d.Call));
        Assert.DoesNotContain("$ref", paths.ToJsonString()); // it would point into the wrong place
        Assert.Equal(["ids", "status", "wholeGroup"], paths[ApiContract.Path + "credentials"]!["patch"]!["requestBody"]!["content"]!["application/json"]!["schema"]!["required"]!.AsArray().Select(r => (string)r!));
    }

    /// <summary>The verb says what a call can do, and no address can be taken for another one.</summary>
    [Fact]
    public void Verbs_and_addresses_fit_the_calls()
    {
        var calls = ApiContract.Calls.Values.ToList();
        Assert.All(calls, c => Assert.Single(ApiCall.At(ApiContract.Path + c.Address.Replace("{", "").Replace("}", "")), x => x.Call.Verb == c.Verb));
        Assert.All(calls.Where(c => FindingsViewer.IsRead(c.Name)), c => Assert.True(c.OnlyReads, c.Name));
        string[] changes = ["Close", "SetStatus", "SetGroup", "Undo", "Rename", "Merge", "Dissolve", "Link", "Unlink", "Judge", "Add", "Remove", "Apply", "Export", "New", "Import", "Make", "CheckVault"];
        Assert.All(calls, c => Assert.Equal(!changes.Any(w => c.Name.StartsWith(w, StringComparison.Ordinal)), c.OnlyReads));
        Assert.All(calls.Where(c => c.Verb is Verb.Get or Verb.Delete), c => Assert.False(c.HasBody, c.Name)); // many programs on the way drop it
        // New secrets never go into an address, which ends up in logs.
        Assert.All(calls.SelectMany(c => c.Parameters.Where(p => c.PlaceOf(p) is ArgumentPlace.Address or ArgumentPlace.Query)), p => Assert.DoesNotContain("password", p.Name, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Names_with_any_character_reach_the_right_call()
    {
        await using var api = await TestApi.StartAsync(listens: true); // the server in memory changes addresses
        var viewer = api.Viewer();
        foreach (var host in new[] { "FARM1", "FARM2" }) api.Store.Ingest(new GatherBundle { Host = new HostInfo { MachineName = host }, Findings = [] });
        var name = await viewer.LinkHostsAsync(["FARM1", "FARM2"], "a/b %2F?c=d&e#f \u00e4+");
        Assert.Equal("a/b %2F?c=d&e#f \u00e4+", name);
        Assert.Equal("../x", await viewer.RenameFarmAsync(name, "../x"));
        Assert.Equal("done", await viewer.RenameFarmAsync("../x", "done"));
        await viewer.AddGathererFoldersAsync(["/srv/a & b/c+d"]);
        Assert.True(await viewer.RemoveGathererFolderAsync("/srv/a & b/c+d"));
        // The API says what is wrong with an empty or odd name, as beside the database.
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddAliasAsync("", "x"));
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddSuffixAsync(""));
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddSuffixAsync(".."));
        Assert.False(await viewer.RemoveSuffixAsync("nothing.example.test"));
    }

    [Fact]
    public void A_viewer_config_keeps_its_token_until_it_is_revoked()
    {
        using var dir = new TempDir();
        TestSetup.Run(dir.Path, 9000);
        var d = new Deployment(dir.Path);
        var first = ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop));
        Assert.Equal(($"https://127.0.0.1:{IntakeConfig.Load(d.IntakeConfig).ApiPortInUse}", File.ReadAllText(d.ApiCertificateHash)), (first.ApiUrl, first.CertificateSha256));
        Assert.NotEqual(File.ReadAllText(d.CertificateHash), first.CertificateSha256); // not the intake's
        Assert.DoesNotContain(first.Token, File.ReadAllText(d.ApiTokens));
        TestSetup.Run(dir.Path, 9000);
        Assert.Equal(first, ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop)));
        Viewers.Ensure(d, Viewers.Desktop, "https://127.0.0.1:9999");
        Assert.Equal(first with { ApiUrl = "https://127.0.0.1:9999" }, ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop)));

        Assert.Equal(0, Viewers.Add(dir.Path, "laptop", null));
        Assert.Throws<ArgumentException>(() => Viewers.Add(dir.Path, "laptop", null));
        Assert.Throws<ArgumentException>(() => Viewers.Add(dir.Path, "../x", null));
        Assert.Equal(0, Setup.TokenRevoke(dir.Path, "desktop", api: true));
        Assert.Null(UploadToken.Match(UploadToken.Load(d.ApiTokens), first.Token));
        Assert.NotNull(UploadToken.Match(UploadToken.Load(d.ApiTokens), ViewerConfig.Load(Viewers.FileOf(d, "laptop")).Token));
        Assert.Null(UploadToken.Match(UploadToken.Load(d.Tokens), first.Token)); // no upload token
        Viewers.Ensure(d, Viewers.Desktop, first.ApiUrl);
        Assert.NotEqual(first.Token, ViewerConfig.Load(Viewers.FileOf(d, Viewers.Desktop)).Token);
        Assert.Throws<InvalidDataException>(() => ViewerConfig.Load(d.IntakeConfig));
        Assert.Throws<InvalidDataException>(() => new ApiConnection(first with { ApiUrl = "http://127.0.0.1:1" }));
    }

    // ---------------------------------------------------------------- the connection itself

    /// <summary>Between a viewer and the API, as an antivirus program is: opens the connection with a certificate of its own. Or it isn't the API at all.</summary>
    private sealed class Middle : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        public X509Certificate2 Certificate { get; } = TestApi.Make("wrapper");
        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
        public System.Collections.Concurrent.ConcurrentQueue<string> Seen { get; } = new();

        /// <param name="to">The API's port; null: something else that answers "200" to anything.</param>
        public Middle(int? to)
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (!_stop.IsCancellationRequested)
                {
                    var c = await _listener.AcceptTcpClientAsync(_stop.Token);
                    _ = Task.Run(async () => { try { await ServeAsync(c, to); } catch (Exception ex) when (ex is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException) { } });
                }
            });
        }

        private async Task ServeAsync(TcpClient c, int? to)
        {
            using var _ = c;
            await using var near = new SslStream(c.GetStream());
            await near.AuthenticateAsServerAsync(Certificate);
            var buffer = new byte[16384];
            if (to is null)
            {
                while (await near.ReadAsync(buffer, _stop.Token) is > 0 and var n)
                {
                    Seen.Enqueue(Encoding.ASCII.GetString(buffer, 0, n));
                    await near.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nAAA\nB"u8.ToArray(), _stop.Token);
                }
                return;
            }
            using var api = new TcpClient();
            await api.ConnectAsync(IPAddress.Loopback, to.Value, _stop.Token);
            await using var far = new SslStream(api.GetStream(), false, (_, _, _, _) => true);
            await far.AuthenticateAsClientAsync("localhost");
            var back = far.CopyToAsync(near, _stop.Token);
            while (await near.ReadAsync(buffer, _stop.Token) is > 0 and var n) { Seen.Enqueue(Encoding.ASCII.GetString(buffer, 0, n)); await far.WriteAsync(buffer.AsMemory(0, n), _stop.Token); }
            await back;
        }

        public void Dispose() { _stop.Cancel(); _listener.Dispose(); }
    }

    /// <summary>On a computer with an antivirus program, that one may be in between as well.</summary>
    [Fact]
    [Trait("Category", "Integration")]
    public async Task Connects_to_the_right_certificate_and_no_other()
    {
        await using var api = await TestApi.StartAsync(listens: true);
        Assert.True((await api.Viewer().SummaryAsync()).Credentials > 0);
        using var other = TestApi.Make("other");
        await Assert.ThrowsAsync<ApiException>(() => api.Viewer(api.Config() with { CertificateSha256 = TestApi.Hash(other) }).SummaryAsync());
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task A_wrapped_connection_works_once_the_API_has_proved_itself_and_gives_nothing_away_before()
    {
        await using var api = await TestApi.StartAsync(listens: true);
        var config = api.Config();
        using var wrapper = new Middle(api.Port);
        using (var c = new ApiConnection(config with { ApiUrl = $"https://127.0.0.1:{wrapper.Port}" }, knownHere: (_, _) => true))
        {
            Assert.True((await FindingsClient.Create(c).SummaryAsync()).Credentials > 0);
            Assert.NotNull(c.Wrapper);
        }
        Assert.DoesNotContain("cra_", wrapper.Seen.First()); // the proof comes first

        // Nobody installed that wrapper here.
        var seen = wrapper.Seen.Count;
        using (var c = new ApiConnection(config with { ApiUrl = $"https://127.0.0.1:{wrapper.Port}" }, knownHere: (_, _) => false))
            Assert.Contains("another certificate", (await Assert.ThrowsAsync<ApiException>(() => FindingsClient.Create(c).SummaryAsync())).Message);
        Assert.Equal(seen, wrapper.Seen.Count);

        // A wrapper known here, but another program behind it.
        using var stranger = new Middle(null);
        using (var c = new ApiConnection(config with { ApiUrl = $"https://127.0.0.1:{stranger.Port}" }, knownHere: (_, _) => true))
            Assert.Contains("could not prove", (await Assert.ThrowsAsync<ApiException>(() => FindingsClient.Create(c).SummaryAsync())).Message);
        Assert.DoesNotContain(stranger.Seen, s => s.Contains(config.Token, StringComparison.Ordinal));

        using (var c = new ApiConnection(config with { ApiUrl = $"https://127.0.0.1:{TestSetup.FreePort()}" }))
            Assert.Contains("isn't answering", (await Assert.ThrowsAsync<ApiException>(() => FindingsClient.Create(c).SummaryAsync())).Message);
    }
}
