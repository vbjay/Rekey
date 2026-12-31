using Microsoft.AspNetCore.TestHost;
using System.Net;
using System.Net.Sockets;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

internal static class ViewerFixture
{
    public static async Task<(TempDir Dir, FindingsViewer Viewer)> CreateAsync(IGatherers? gatherers = null)
    {
        var dir = new TempDir();
        var store = CredentialStore.Open(dir.File("viewer.db"), TestDb.Key);
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false, MachineNameOverride = "WEB01" });
        store.Ingest(bundle);
        store.LinkBySecret(dryRun: false);
        var audit = new TestLog();
        return (dir, new FindingsViewer(store, audit.Logger, gatherers: gatherers));
    }
}

public class FindingsViewerTests
{
    [Fact]
    public async Task Lists_details_without_secrets_and_sets_status_for_group()
    {
        using var dir = new TempDir();
        var audit = new TestLog();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.Ingest(await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false }));
        store.LinkBySecret(dryRun: false);
        using var viewer = new FindingsViewer(store, audit.Logger);

        var summary = await viewer.SummaryAsync();
        Assert.True(summary.Credentials > 5);
        var all = await viewer.CredentialsAsync();
        Assert.DoesNotContain(all, c => c.Masked.Contains("FakeP@ss", StringComparison.Ordinal)); // list never carries raw secrets

        var linked = all.First(c => c.GroupId is not null);
        var detail = await viewer.DetailAsync(linked.Id);
        Assert.NotEmpty(detail.Findings);
        Assert.NotEmpty(detail.Members);

        Assert.All(detail.Findings, f => Assert.NotNull(f.FileChanged));
        var secrets = store.SecretsFor().Where(v => v.Length >= 6).ToList();
        Assert.Contains(audit.Lines, a => a.Contains($"#{linked.Id}", StringComparison.Ordinal) || a.Contains(linked.Id.ToString(), StringComparison.Ordinal));
        Assert.DoesNotContain(audit.Lines, a => secrets.Any(v => a.Contains(v, StringComparison.Ordinal))); // the audit line never holds the value

        var changed = await viewer.SetStatusAsync([linked.Id], CredentialStatus.Rotated, "ticket 1", wholeGroup: true);
        Assert.True(changed.Count >= 2);
        var after = await viewer.CredentialsAsync(new CredentialFilter { Status = CredentialStatus.Rotated });
        Assert.All(detail.Members, m => Assert.Contains(after, a => a.Id == m.Credential.Id));
    }
}

public class CredentialGroupingTests
{
    private static CredentialView Cred(long id, string kind, string hosts, string? server = null, string status = CredentialStatus.NeedsRotation, long? group = null) =>
        new(id, kind, "n", $"cred {id}", "***", null, server, null, null, null, status, null, null, group, "High", "", "", 1, hosts.Split(',').Length, hosts);

    private static readonly CredentialView[] All =
    [
        Cred(1, "Password", "WEB02,WEB01", "sql01", CredentialStatus.Rotated, 7),
        Cred(2, "ApiKey", "WEB01"),
        Cred(3, "Password", "WEB02", "SQL01", group: 7),
    ];

    private static string Show(CredentialGroupBy by, string? host = null) =>
        string.Join(" | ", CredentialGrouping.Group(All, by, host).Select(g => $"{g.Label}: {string.Join(",", g.Credentials.Select(c => c.Id))}"));

    [Theory]
    [InlineData(CredentialGroupBy.None, ": 1,2,3")]
    [InlineData(CredentialGroupBy.Type, "ApiKey: 2 | Password: 1,3")]
    [InlineData(CredentialGroupBy.Host, "WEB01: 1,2 | WEB02: 1,3")]
    [InlineData(CredentialGroupBy.Server, "sql01: 1,3 | (no server): 2")]
    [InlineData(CredentialGroupBy.Status, "needs_rotation: 2,3 | rotated: 1")]
    public void Groups_in_order_with_missing_values_last(CredentialGroupBy by, string expected) => Assert.Equal(expected, Show(by));

    [Fact]
    public void Host_filter_limits_host_groups_to_that_host() => Assert.StartsWith("WEB02: 1,", Show(CredentialGroupBy.Host, "web02"));

    [Fact]
    public void Every_grouping_is_offered() => Assert.Equal(Enum.GetValues<CredentialGroupBy>(), CredentialGrouping.Options.Select(o => o.Value));
}

public class LinkManagementTests
{
    private static async Task<string> Links(FindingsViewer v) =>
        string.Join(" | ", (await v.GroupsAsync()).Select(g => $"{g.GroupId} {g.Label}: {string.Join(",", g.Members.Select(m => m.Id))} ({string.Join("; ", g.Reasons)})"));

    [Fact]
    public async Task Every_linking_change_can_be_undone_in_turn()
    {
        var (dir, viewer) = await ViewerFixture.CreateAsync();
        using var _ = dir;
        using var __ = viewer;
        var free = (await viewer.CredentialsAsync()).Where(c => c.GroupId is null).Select(c => c.Id).ToList();
        var states = new List<string> { await Links(viewer) };

        var a = await viewer.LinkAsync([free[0], free[1], free[2]], null);
        states.Add(await Links(viewer));
        var b = await viewer.LinkAsync([free[3], free[4]], null);
        states.Add(await Links(viewer));
        await viewer.RenameGroupAsync(b, "  Backup job  ");
        Assert.Equal("Backup job", (await viewer.GroupNamesAsync())[b]);
        states.Add(await Links(viewer));
        Assert.Equal(a, await viewer.MergeGroupsAsync([b, a]));
        Assert.Equal(5, (await viewer.GroupsAsync()).Single(g => g.GroupId == a).Members.Count);
        states.Add(await Links(viewer));
        await viewer.UnlinkAsync([free[0], free[4]]);
        Assert.Equal(3, (await viewer.GroupsAsync()).Single(g => g.GroupId == a).Members.Count);
        states.Add(await Links(viewer));
        await viewer.DissolveGroupAsync(a);
        Assert.DoesNotContain(await viewer.GroupsAsync(), g => g.GroupId == a);

        foreach (var expected in Enumerable.Reverse(states))
        {
            Assert.NotNull(await viewer.UndoLinkingAsync());
            Assert.Equal(expected, await Links(viewer));
        }
        Assert.Null(viewer.NextUndo);
        Assert.Null(await viewer.UndoLinkingAsync());
    }

    [Fact]
    public async Task Only_the_chosen_proposals_are_linked()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        Core.Models.Finding F(string server, string login, string value) => new()
        {
            Analyzer = "t", FilePath = server + login, Location = "L", Name = "N", Kind = Core.Models.CredentialKind.Password, Value = value,
            Scope = $"sql|{server}|{login}", Endpoint = new() { Host = server, Login = login, Service = "sqlserver" },
        };
        store.Ingest(new Core.Models.GatherBundle
        {
            Host = new() { MachineName = "WEB01" },
            Findings = [F("s1", "app", "v1"), F("s2", "app", "v1"), F("s3", "app", "v1"), F("s1", "job", "v2"), F("s2", "job", "v2"), F("s1", "other", "v2")],
        });
        using var viewer = new FindingsViewer(store);
        var preview = await viewer.PreviewBySecretAsync();
        var app = preview.Single(p => p.Reason.Contains("login app"));
        Assert.Equal(3, app.CredentialIds.Count); // one login, one value, three servers
        Assert.False(preview.Single(p => p.Result == "reuse").CanApply);

        Assert.Equal(1, await viewer.ApplyProposalsAsync([app]));
        Assert.Equal(app.CredentialIds, Assert.Single(await viewer.GroupsAsync()).Members.Select(m => m.Id));
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.ApplyProposalsAsync([preview.Single(p => p.Result == "reuse")]));
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.ApplyProposalsAsync([]));
        await viewer.UndoLinkingAsync();
        Assert.Empty(await viewer.GroupsAsync());
    }

    [Fact]
    public async Task Undo_refuses_when_the_links_changed_again_elsewhere()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.Ingest(await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false }));
        using var viewer = new FindingsViewer(store);
        var ids = (await viewer.CredentialsAsync()).Where(c => c.GroupId is null).Select(c => c.Id).ToList();
        var g = await viewer.LinkAsync(ids[..3], null);
        store.Unlink(ids[0]); // for example 'rekey unlink'
        await Assert.ThrowsAsync<InvalidOperationException>(viewer.UndoLinkingAsync);
        Assert.Equal(ids[1..3], store.GroupMembers(g));
    }

    [Fact]
    public async Task Group_status_covers_every_member_and_previews_are_not_undoable()
    {
        var (dir, viewer) = await ViewerFixture.CreateAsync();
        using var _ = dir;
        using var __ = viewer;
        await viewer.PreviewByDnsAsync(live: false);
        Assert.Null(viewer.NextUndo);
        var g = (await viewer.GroupsAsync())[0];
        await viewer.SetGroupStatusAsync(g.GroupId, CredentialStatus.FalsePositive);
        Assert.All((await viewer.GroupsAsync())[0].Members, m => Assert.Equal(CredentialStatus.FalsePositive, m.Status));
        await Assert.ThrowsAsync<KeyNotFoundException>(() => viewer.RenameGroupAsync(9999, "x"));
    }
}

public class WebViewerTests
{
    [Fact]
    public Task Requires_the_token_then_serves_the_page_with_a_cookie() => Check(inMemory: true);

    [Fact]
    [Trait("Category", "Integration")]
    public Task Does_the_same_on_a_real_port() => Check(inMemory: false);

    private sealed class Kept : Serilog.Core.ILogEventSink
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Lines { get; } = new();
        public void Emit(Serilog.Events.LogEvent e) => Lines.Enqueue($"{e.Level} {e.RenderMessage()} {e.Exception?.Message}");
    }

    /// <summary>A browser still has the cookies of the viewer that ran before on the same port.</summary>
    [Fact]
    public async Task A_restart_logs_no_errors_about_cookies_of_the_last_run()
    {
        var (dir, viewer) = await ViewerFixture.CreateAsync();
        using var _ = dir;
        using var __ = viewer;
        var jar = new CookieContainer();
        var kept = new Kept();
        using var log = new Serilog.LoggerConfiguration().MinimumLevel.Warning().WriteTo.Sink(kept).CreateLogger();
        for (var run = 0; run < 2; run++)
        {
            var links = new OneTimeLinks();
            var (app, _) = await WebUiHost.StartAsync(() => viewer, IPAddress.Loopback, 1, null, links, CancellationToken.None, log: log, listener: h => h.UseTestServer());
            await using var ___ = app;
            using var http = new HttpClient(new Cookies(app.GetTestServer().CreateHandler(), jar)) { BaseAddress = new Uri("http://127.0.0.1:1") };
            Assert.Equal(HttpStatusCode.Redirect, (await http.GetAsync(links.New("/"))).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/")).StatusCode);
            Assert.Contains(jar.GetAllCookies(), c => c.Name == "rekey_form_1");
            await app.StopAsync();
        }
        Assert.Empty(kept.Lines);
    }

    private sealed class Clock : TimeProvider
    {
        public DateTimeOffset Now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public async Task A_link_works_once_and_not_for_long_and_get_viewer_always_has_a_new_one()
    {
        var clock = new Clock();
        var links = new OneTimeLinks(clock);
        static string Id(string link) => link.Split("?link=")[1];
        var (first, second) = (Id(links.New("http://x/")), Id(links.New("http://x/")));
        Assert.True(links.Use(first));
        Assert.False(links.Use(first));
        clock.Now += OneTimeLinks.Valid;
        Assert.False(links.Use(second));

        using var dir = new TempDir();
        using var stop = new CancellationTokenSource();
        var keeping = links.KeepAsync(dir.File("link"), "http://x/", stop.Token);
        var shown = await ViewerLink.ReadAsync(dir.File("link"), TimeSpan.FromSeconds(10));
        Assert.True(links.Use(Id(shown)));
        for (var i = 0; i < 100 && await ViewerLink.ReadAsync(dir.File("link"), TimeSpan.Zero) == shown; i++) await Task.Delay(50);
        Assert.True(links.Use(Id(await ViewerLink.ReadAsync(dir.File("link"), TimeSpan.Zero))));
        await stop.CancelAsync();
        await keeping;
    }

    [Fact]
    public async Task A_browser_that_nobody_uses_is_let_out_and_the_others_stay()
    {
        var (dir, viewer) = await ViewerFixture.CreateAsync();
        using var _ = dir;
        using var __ = viewer;
        var clock = new Clock();
        var secrets = new Rekey.Core.Logging.KnownSecrets();
        var links = new OneTimeLinks(clock, secrets);
        var (app, _) = await WebUiHost.StartAsync(() => viewer, IPAddress.Loopback, 1, null, links, CancellationToken.None, listener: h => h.UseTestServer());
        await using var ___ = app;
        async Task<(HttpClient Http, string Token)> Open()
        {
            var http = new HttpClient(new Cookies(app.GetTestServer().CreateHandler())) { BaseAddress = new Uri("http://127.0.0.1:1") };
            var login = await http.GetAsync(links.New("/"));
            return (http, login.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("rekey_viewer_", StringComparison.Ordinal)).Split('=', 2)[1].Split(';')[0]);
        }
        var ((left, leftToken), (used, usedToken)) = (await Open(), await Open());
        Assert.NotEqual(leftToken, usedToken);
        Assert.DoesNotContain(leftToken, secrets.Mask("cookie " + leftToken));
        var ended = links.Sessions.Find(leftToken)!.Ended;

        clock.Now += WebSessions.Idle / 2;
        Assert.Equal(HttpStatusCode.NoContent, (await used.PostAsync("/alive", null)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await left.GetAsync("/app.js")).StatusCode); // nobody clicked for that
        clock.Now += WebSessions.Idle / 2;
        Assert.Equal(HttpStatusCode.Unauthorized, (await left.GetAsync("/app.js")).StatusCode);
        Assert.True(ended.IsCancellationRequested); // closes what its pages still had open
        Assert.Equal(HttpStatusCode.Unauthorized, (await left.PostAsync("/alive", null)).StatusCode); // too late
        Assert.Equal(HttpStatusCode.OK, (await used.GetAsync("/app.js")).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await left.GetAsync(links.New("/"))).StatusCode); // a new link lets it in again
        Assert.Equal(HttpStatusCode.OK, (await left.GetAsync("/app.js")).StatusCode);
    }

    [Fact]
    public async Task A_session_ends_by_itself()
    {
        var sessions = new WebSessions(null, idle: TimeSpan.FromSeconds(1));
        var (token, session) = sessions.Open();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Task.Delay(TimeSpan.FromSeconds(30), session.Ended));
        Assert.Null(sessions.Find(token));
    }

    [Fact]
    public void The_command_that_starts_the_viewer_again()
    {
        Assert.Equal(@"cd C:\work; & 'C:\Program Files\it''s\rekey.exe' serve --config C:\d\intake.json", Relaunch.Text(true, @"C:\work", [@"C:\Program Files\it's\rekey.exe", "serve", "--config", @"C:\d\intake.json"]));
        Assert.Equal(@"cd '/my $dir' && /opt/rekey serve --config 'it'\''s.json'", Relaunch.Text(false, "/my $dir", ["/opt/rekey", "serve", "--config", "it's.json"]));
        string Web(bool inConfig, params string[] args) => string.Join(' ', Relaunch.WithWeb(args, inConfig));
        Assert.Equal("serve --config a --gui web", Web(false, "serve", "--config", "a")); // opened later, with 'gui'
        Assert.Equal("serve --config a", Web(true, "serve", "--config", "a"));
        Assert.Equal("serve --gui web --config a", Web(true, "serve", "--gui", "desktop", "--config", "a"));
        Assert.Equal("serve --gui web --config a", Web(false, "serve", "--gui", "--config", "a"));
        Assert.Equal("serve --gui web --gui-port 9000", Web(false, "serve", "--gui=none", "--gui-port", "9000"));
        Assert.Null(Relaunch.Current(true).Command); // a test isn't 'rekey serve'
    }

    /// <summary>The in-memory server has no cookie jar of its own.</summary>
    private sealed class Cookies(HttpMessageHandler inner, CookieContainer? jar = null) : DelegatingHandler(inner)
    {
        private readonly CookieContainer _jar = jar ?? new();
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (_jar.GetCookieHeader(request.RequestUri!) is { Length: > 0 } cookies) request.Headers.Add("Cookie", cookies);
            var response = await base.SendAsync(request, ct);
            if (response.Headers.TryGetValues("Set-Cookie", out var set)) foreach (var c in set) _jar.SetCookies(request.RequestUri!, c);
            return response;
        }
    }

    private static async Task Check(bool inMemory)
    {
        var gatherers = new FakeGatherers();
        var (dir, viewer) = await ViewerFixture.CreateAsync(gatherers);
        using var _ = dir;
        using var __ = viewer;
        var port = inMemory ? 1 : TestSetup.FreePort();
        var links = new OneTimeLinks();
        gatherers.File = dir.File("program");
        await File.WriteAllTextAsync(gatherers.File, "program");
        var (app, url) = await WebUiHost.StartAsync(() => viewer, IPAddress.Loopback, port, null, links, CancellationToken.None,
            listener: inMemory ? h => h.UseTestServer() : null, relaunch: new Relaunch("cd C:\\x; & rekey.exe serve <b>"));
        try
        {
            Assert.Equal($"http://127.0.0.1:{port}/", url);
            var link = links.New(url);
            using HttpMessageHandler handler = inMemory ? new Cookies(app.GetTestServer().CreateHandler())
                : new HttpClientHandler { AllowAutoRedirect = false, UseCookies = true, CookieContainer = new CookieContainer() };
            using var http = new HttpClient(handler) { BaseAddress = new Uri($"http://127.0.0.1:{port}") };

            Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("/")).StatusCode);
            foreach (var wrong in new[] { "link=wrong", "link=", "token=wrong" }) Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("/?" + wrong)).StatusCode);
            string[] files = ["app.css", "app.js", "dock.js", "favicon.svg", "lib/dockview-core.min.js", "_framework/blazor.web.js"];
            foreach (var f in files) Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("/" + f)).StatusCode);

            Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync("/gatherer/a")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync($"/details/{Guid.NewGuid()}")).StatusCode);
            foreach (var panel in new[] { "remediation", "project", "linking" }) Assert.Equal(HttpStatusCode.Unauthorized, (await http.GetAsync($"/{panel}/{Guid.NewGuid()}")).StatusCode);

            var login = await http.GetAsync(link);
            Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
            var cookie = Assert.Single(login.Headers.GetValues("Set-Cookie"), c => c.StartsWith("rekey_viewer_", StringComparison.Ordinal));
            Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
            Assert.False(links.Use(link.Split("link=")[1])); // it was good for one browser
            var token = cookie.Split('=', 2)[1].Split(';')[0];
            Assert.DoesNotContain(token, link);
            foreach (var wrong in new[] { "link=" + Uri.EscapeDataString(token), "token=" + Uri.EscapeDataString(token) })
            {
                using var other = new HttpClient(inMemory ? app.GetTestServer().CreateHandler() : new HttpClientHandler { AllowAutoRedirect = false }) { BaseAddress = http.BaseAddress };
                Assert.Equal(HttpStatusCode.Unauthorized, (await other.GetAsync("/?" + wrong)).StatusCode);
            }
            Assert.Equal(HttpStatusCode.Redirect, (await http.GetAsync(link)).StatusCode); // and that one is in already
            // Blazor's connection has an 'id' of its own, and must reach Blazor.
            var negotiated = System.Text.Json.Nodes.JsonNode.Parse(await (await http.PostAsync("/_blazor/negotiate?negotiateVersion=1", null)).Content.ReadAsStringAsync())!;
            Assert.NotEqual(HttpStatusCode.Redirect, (await http.PostAsync($"/_blazor?id={negotiated["connectionToken"]}&link=x", new StringContent(""))).StatusCode);

            var page = await http.GetAsync("/");
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            var html = await page.Content.ReadAsStringAsync();
            Assert.Contains("<h1>Rekey</h1>", html);
            Assert.Contains("frame-ancestors 'none'", page.Headers.GetValues("Content-Security-Policy").Single());

            Assert.Contains("id=\"components-reconnect-modal\"", html);
            Assert.Contains("cd C:\\x; &amp; rekey.exe serve &lt;b&gt;", html); // shown as text
            Assert.Contains("Get gatherer", html);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"/details/{Guid.NewGuid()}")).StatusCode);
            foreach (var panel in new[] { "remediation", "project", "linking" }) Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"/{panel}/{Guid.NewGuid()}")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/favicon.svg")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/dock.js")).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await http.GetAsync("/lib/dockview-core.min.js")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/details/x")).StatusCode);
            Assert.Equal("program", await http.GetStringAsync("/gatherer/x"));
            Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/gatherer/b")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/gatherer/..%2Fgatherers%2Fa")).StatusCode);

            // A request from another site is refused even with the cookie.
            using var cross = new HttpRequestMessage(HttpMethod.Get, "/");
            cross.Headers.Add("Origin", "https://evil.example");
            Assert.Equal(HttpStatusCode.Forbidden, (await http.SendAsync(cross)).StatusCode);
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }
}


public class MarkdownReportTests
{
    [Fact]
    public void Formatted_markdown_shows_hostile_text_literally()
    {
        const string evil = "a|b [x](javascript:alert(1)) <img src=x onerror=alert(1)> ![i](http://evil.test/p.png) http://evil.test **b** `c`";
        var html = MarkdownView.ToHtml($"## {MarkdownReport.Esc(evil)}\n\n- **Status:** {MarkdownReport.Esc(evil)}\n\n| A | B |\n|---|---|\n| {MarkdownReport.Esc(evil)} | `C:\\x` |\n");
        Assert.Contains("<h2>", html);
        Assert.Contains("<strong>Status:</strong>", html);
        Assert.Contains("<code>C:\\x</code>", html);
        Assert.Equal(2, html.Split("<td>").Length - 1);
        Assert.Contains("&lt;img src=x", html);
        Assert.DoesNotContain("<img", html);
        Assert.DoesNotContain("<a ", html);

        // Even Markdown that wasn't escaped can't bring in HTML or a live link.
        html = MarkdownView.ToHtml("<script>alert(1)</script>\n\n[x](javascript:alert(1)) ![i](http://evil.test/p.png)");
        Assert.DoesNotContain("<script", html);
        Assert.DoesNotContain("javascript:", html);
        Assert.DoesNotContain("evil.test", html);
    }

    [Fact]
    public async Task Report_masks_secrets_and_escapes_host_text()
    {
        var (dir, viewer) = await ViewerFixture.CreateAsync();
        using var _ = dir;
        using var __ = viewer;
        var all = await viewer.CredentialsAsync();
        var md = await MarkdownReport.FullAsync(viewer);
        Assert.StartsWith("# Rekey report", md);
        Assert.Contains("## Summary", md);
        Assert.Contains("## Linked groups", md);
        foreach (var c in all) Assert.Contains($"### #{c.Id} ", md);
        var scan = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });
        Assert.All(scan.Findings.Select(f => f.Value).OfType<string>().Where(v => v.Length >= 6), v => Assert.DoesNotContain(v, md));

        var one = MarkdownReport.Credential(await viewer.DetailAsync(all[0].Id));
        Assert.StartsWith($"## #{all[0].Id} ", one);
        Assert.Contains("(masked)", one);

        Assert.Equal("a\\|b \\[x\\]\\(javascript:1\\) &lt;img&gt; \\*", MarkdownReport.Esc("a|b [x](javascript:1) <img>\n*"));
    }
}
