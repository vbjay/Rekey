using System.Net;
using System.Text.Json.Nodes;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class SeqSetupTests
{
    private static Setup.Options Docker(TempDir dir, DeploymentInfo? before = null, int? seqPort = null, bool noSeq = false, string? url = null, string? key = null, bool force = false) =>
        SetupDefaults.Options(dir.Path, before, null, null, ["localhost"], null, "docker", [], force, null, _ => true, null, seqPort, noSeq, url, key);

    [Fact]
    public void Docker_setup_makes_the_key_once_and_points_everything_at_it()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        Setup.Run(Docker(dir));
        string Seq(string name) => File.ReadAllText(Path.Combine(d.Secrets, "seq", name + ".txt"));
        var (key, password) = (Seq("api_key"), Seq("admin_password"));
        Assert.Equal(40, key.Length);

        var cfg = IntakeConfig.Load(d.IntakeConfig);
        Assert.Equal(("http://seq", "http://localhost:8545"), (cfg.SeqUrl, cfg.SeqLocalUrl));
        Assert.Equal(key, File.ReadAllText(IntakeConfigHost.MapPath(d.IntakeConfig, cfg.SeqApiKeyFile!))); // as the desktop viewer finds it
        foreach (var f in new[] { d.IntakeConfig, d.Info, dir.File(".env"), dir.File("docker-compose.yml") })
        {
            Assert.DoesNotContain(key, File.ReadAllText(f));
            Assert.DoesNotContain(password, File.ReadAllText(f));
        }
        Assert.Equal(["admin_password.txt", "api_key.txt"], Directory.GetFiles(Path.Combine(d.Secrets, "seq")).Select(Path.GetFileName).Order()!); // Seq's container sees this folder
        var shown = ViewerLink.LogViewer(cfg, Path.Combine(d.Secrets, "seq", "admin_password.txt"))!;
        Assert.Contains("http://localhost:8545", shown);
        Assert.Contains("Password: " + password, shown);
        Assert.DoesNotContain(key, shown);
        Assert.Contains("admin_password.txt", ViewerLink.LogViewer(cfg, dir.File("missing"))); // says where to look instead

        Setup.Run(Docker(dir, SetupDefaults.Before(d), seqPort: 9545, force: true));
        Assert.Equal((key, password), (Seq("api_key"), Seq("admin_password")));
        Assert.Equal("http://localhost:9545", IntakeConfig.Load(d.IntakeConfig).SeqLocalUrl);
        Assert.Contains("SEQ_PORT=9545", File.ReadAllLines(dir.File(".env")));
    }

    [Fact]
    public void Seq_can_be_left_out_or_be_one_that_runs_elsewhere_and_that_stays()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        IntakeConfig Again(bool noSeq = false, string? url = null, string? key = null, int? port = null)
        {
            Setup.Run(Docker(dir, SetupDefaults.Before(d), port, noSeq, url, key));
            return IntakeConfig.Load(d.IntakeConfig);
        }

        Assert.Null(Again(noSeq: true).SeqUrl);
        Assert.Empty(Directory.GetFiles(Path.Combine(d.Secrets, "seq"))); // the folder itself is there: the API's container gets it
        Assert.Null(ViewerLink.LogViewer(Again()));
        Assert.Contains("SEQ_REPLICAS=0", File.ReadAllLines(dir.File(".env")));

        File.WriteAllText(dir.File("k"), "fake-external-key\n");
        var external = Again(url: "http://10.1.2.3:5341", key: dir.File("k"));
        Assert.Equal(("http://10.1.2.3:5341", (string?)null), (external.SeqUrl, external.SeqLocalUrl));
        Assert.Equal("fake-external-key", File.ReadAllText(IntakeConfigHost.MapPath(d.IntakeConfig, external.SeqApiKeyFile!)));
        Assert.Equal(external.SeqApiKeyFile, Again().SeqApiKeyFile);
        Assert.Contains("SEQ_REPLICAS=0", File.ReadAllLines(dir.File(".env")));
        Assert.Contains("10.1.2.3", ViewerLink.LogViewer(external));
        Assert.Null(Again(url: "http://10.1.2.4").SeqApiKeyFile); // another server doesn't get the first one's key

        Assert.Equal("http://seq", Again(port: 8545).SeqUrl);
        Assert.Contains("SEQ_REPLICAS=1", File.ReadAllLines(dir.File(".env")));

        Assert.ThrowsAny<IOException>(() => Again(url: "http://203.0.113.9"));
        Assert.Contains("the container itself", Assert.Throws<ArgumentException>(() => Again(url: "http://localhost:5341")).Message);
        Assert.Throws<ArgumentException>(() => Again(noSeq: true, port: 9000));
    }

    [Fact]
    public void Setting_up_again_keeps_settings_it_does_not_decide()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        Setup.Run(Docker(dir));
        (IntakeConfig.Load(d.IntakeConfig) with { AutoLink = true, MaxBundleMegabytes = 12 }).Save(d.IntakeConfig);
        File.WriteAllText(dir.File(".env"), File.ReadAllText(dir.File(".env")).Replace("INTAKE_GUI=web", "INTAKE_GUI=none") + "MY_OWN=1\n");
        Setup.Run(Docker(dir, SetupDefaults.Before(d)));
        var cfg = IntakeConfig.Load(d.IntakeConfig);
        Assert.Equal((true, 12), (cfg.AutoLink, cfg.MaxBundleMegabytes));
        var env = File.ReadAllLines(dir.File(".env"));
        Assert.Contains("INTAKE_GUI=none", env);
        Assert.Contains("MY_OWN=1", env);
        Assert.Equal(env.Length, env.Select(l => l.Split('=')[0]).Distinct().Count());
    }

    /// <summary>Answers like Seq does, as seen on the real one.</summary>
    private sealed class Seq(string password)
    {
        public string? Key { get; private set; }
        public string? Permissions { get; private set; }
        public int Unhealthy { get; set; }
        public bool RequiresKey { get; set; } = true;
        public List<string> Asked { get; } = [];

        public HttpClient Client() => new(new FakeConnection((r, body) =>
        {
            var path = r.RequestUri!.AbsolutePath.Trim('/');
            Asked.Add(path);
            static HttpResponseMessage Say(HttpStatusCode code, string json = "{}") => new(code) { Content = new StringContent(json) };
            switch (path)
            {
                case "health": return Unhealthy-- > 0 ? throw new HttpRequestException("starting") : Say(HttpStatusCode.OK);
                case "api/events/raw": return Say(!RequiresKey || (Key is not null && r.Headers.TryGetValues("X-Seq-ApiKey", out var with) && with.Single() == Key) ? HttpStatusCode.Created : HttpStatusCode.Unauthorized);
                case "api/users/login": return (string?)JsonNode.Parse(body)!["Password"] == password ? Say(HttpStatusCode.OK, """{"CsrfToken":"csrf"}""") : Say(HttpStatusCode.Unauthorized);
                case "api/settings/setting-requireapikeyforwritingevents":
                    if (r.Method == HttpMethod.Get) return Say(HttpStatusCode.OK, $$"""{"Name":"requireapikeyforwritingevents","Value":{{(RequiresKey ? "true" : "false")}}}""");
                    if (!r.Headers.TryGetValues("X-Seq-CsrfToken", out var token) || token.Single() != "csrf") return Say(HttpStatusCode.Unauthorized);
                    RequiresKey = (bool)JsonNode.Parse(body)!["Value"]!;
                    return Say(HttpStatusCode.OK);
                case "api/apikeys/template": return Say(HttpStatusCode.OK, """{"Title":null,"Token":null,"AssignedPermissions":["Ingest"]}""");
                case "api/apikeys":
                    if (!r.Headers.TryGetValues("X-Seq-CsrfToken", out var csrf) || csrf.Single() != "csrf") return Say(HttpStatusCode.Unauthorized);
                    var made = JsonNode.Parse(body)!;
                    (Key, Permissions) = ((string?)made["Token"], made["AssignedPermissions"]!.ToJsonString());
                    return Say(HttpStatusCode.Created);
                default: return Say(HttpStatusCode.NotFound);
            }
        })) { BaseAddress = new Uri("http://seq") };
    }

    [Fact]
    public async Task The_key_is_registered_once_and_can_only_add_logs()
    {
        var seq = new Seq("fake-pw") { Unhealthy = 1 };
        using var http = seq.Client();
        Assert.Contains("now takes logs", await SeqKey.RegisterAsync(http, "fake-pw", "fake-key", TimeSpan.FromSeconds(20)));
        Assert.Equal(("fake-key", """["Ingest"]"""), (seq.Key, seq.Permissions));
        seq.Asked.Clear();
        Assert.Contains("already", await SeqKey.RegisterAsync(http, "changed since", "fake-key", TimeSpan.Zero));
        Assert.DoesNotContain("api/users/login", seq.Asked);
    }

    [Theory]
    [InlineData(false, "now takes logs")] // an open Seq takes any key, so it would look as if this one was known
    [InlineData(true, "already")]
    public async Task Seq_never_stays_open_for_logs_without_a_key(bool known, string says)
    {
        var seq = new Seq("fake-pw");
        using var http = seq.Client();
        if (known) await SeqKey.RegisterAsync(http, "fake-pw", "fake-key", TimeSpan.Zero);
        seq.RequiresKey = false;
        var said = await SeqKey.RegisterAsync(http, "fake-pw", "fake-key", TimeSpan.Zero);
        Assert.Contains(says, said);
        Assert.Contains("switched off now", said);
        Assert.Equal((true, "fake-key"), (seq.RequiresKey, seq.Key));
    }

    [Fact]
    public async Task Problems_are_explained_without_the_password_or_key()
    {
        using var other = new Seq("another").Client();
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => SeqKey.RegisterAsync(other, "fake-pw", "fake-key", TimeSpan.Zero));
        Assert.Contains("an earlier setup", ex.Message);
        Assert.DoesNotContain("fake-", ex.Message);
        using var down = new Seq("x") { Unhealthy = 99 }.Client();
        Assert.Contains("didn't start", (await Assert.ThrowsAsync<InvalidOperationException>(() => SeqKey.RegisterAsync(down, "x", "k", TimeSpan.Zero))).Message);
    }
}
