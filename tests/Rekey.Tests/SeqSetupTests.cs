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
        TestSetup.Make(Docker(dir));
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
        Assert.Equal("management_key.txt", Path.GetFileName(Assert.Single(Directory.GetFiles(Path.Combine(d.Secrets, "seq-admin"))))); // and this one only the container that sets it up
        var management = File.ReadAllText(Path.Combine(d.Secrets, "seq-admin", "management_key.txt"));
        Assert.Equal(40, management.Length);
        Assert.NotEqual(key, management);
        var shown = ViewerLink.LogViewer(cfg, Path.Combine(d.Secrets, "seq", "admin_password.txt"))!;
        Assert.Contains("http://localhost:8545", shown);
        Assert.Contains("Password: " + password, shown);
        Assert.DoesNotContain(key, shown);
        Assert.DoesNotContain(management, shown);
        Assert.Contains("can only read", shown);
        Assert.Contains("viewer", shown);
        Assert.Contains("admin_password.txt", ViewerLink.LogViewer(cfg, dir.File("missing"))); // says where to look instead

        TestSetup.Make(Docker(dir, SetupDefaults.Before(d), seqPort: 9545, force: true));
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
            TestSetup.Make(Docker(dir, SetupDefaults.Before(d), port, noSeq, url, key));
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
        TestSetup.Make(Docker(dir));
        (IntakeConfig.Load(d.IntakeConfig) with { AutoLink = true, MaxBundleMegabytes = 12 }).Save(d.IntakeConfig);
        File.WriteAllText(dir.File(".env"), File.ReadAllText(dir.File(".env")).Replace("INTAKE_GUI=web", "INTAKE_GUI=none") + "MY_OWN=1\n");
        TestSetup.Make(Docker(dir, SetupDefaults.Before(d)));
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
        public Dictionary<string, string[]> Keys { get; } = [];
        public string Role { get; set; } = "role-administrator";
        public string User { get; set; } = "admin";
        public int Unhealthy { get; set; }
        public bool RequiresKey { get; set; } = true;
        public List<string> Asked { get; } = [];
        public List<JsonObject> Signals { get; } = [];
        public bool BreaksOnSignals { get; init; }

        public HttpClient Client() => new(new FakeConnection((r, body) =>
        {
            var path = r.RequestUri!.AbsolutePath.Trim('/');
            Asked.Add(path);
            static HttpResponseMessage Say(HttpStatusCode code, string json = "{}") => new(code) { Content = new StringContent(json) };
            var key = r.Headers.TryGetValues("X-Seq-ApiKey", out var k) ? k.Single() : null;
            var session = r.Headers.TryGetValues("X-Seq-CsrfToken", out var t) && t.Single() == "csrf";
            var may = key is not null && Keys.TryGetValue(key, out var has) ? has : session ? Role == "role-ro" ? ["Read"] : ["Read", "Write", "Ingest", "Project", "Organization", "System"] : [];
            var changes = r.Method != HttpMethod.Get;
            HttpResponseMessage If(string permission, Func<HttpResponseMessage> then) => may.Contains(permission) ? then() : Say(may.Length == 0 ? HttpStatusCode.Unauthorized : HttpStatusCode.Forbidden);
            switch (path)
            {
                case "health": return Unhealthy-- > 0 ? throw new HttpRequestException("starting") : Say(HttpStatusCode.OK);
                case "api/events/raw": return RequiresKey ? If("Ingest", () => Say(HttpStatusCode.Created)) : Say(HttpStatusCode.Created);
                case "api/users/login": return JsonNode.Parse(body)! is var who && ((string?)who["Username"], (string?)who["Password"]) == (User, password) ? Say(HttpStatusCode.OK, """{"CsrfToken":"csrf"}""") : Say(HttpStatusCode.BadRequest);
                case "api/settings/setting-requireapikeyforwritingevents":
                    return If("Project", () =>
                    {
                        if (changes) RequiresKey = (bool)JsonNode.Parse(body)!["Value"]!;
                        return Say(HttpStatusCode.OK, $$"""{"Name":"requireapikeyforwritingevents","Value":{{(RequiresKey ? "true" : "false")}}}""");
                    });
                case "api/users/user-admin":
                    return If(changes ? "System" : "Read", () =>
                    {
                        if (changes) (User, Role) = ((string)JsonNode.Parse(body)!["Username"]!, (string)JsonNode.Parse(body)!["RoleIds"]![0]!);
                        return Say(HttpStatusCode.OK, $$"""{"Username":"{{User}}","RoleIds":["{{Role}}"]}""");
                    });
                case "api/apikeys/template": return If("Read", () => Say(HttpStatusCode.OK, """{"Title":null,"Token":null,"AssignedPermissions":["Ingest"]}"""));
                case "api/apikeys":
                    return If("Write", () =>
                    {
                        var made = JsonNode.Parse(body)!;
                        Keys[(string)made["Token"]!] = [.. made["AssignedPermissions"]!.AsArray().Select(p => (string)p!)];
                        return Say(HttpStatusCode.Created);
                    });
                case "api/signals/template": return If("Read", () => Say(HttpStatusCode.OK, """{"Title":"New Signal","Filters":[],"Grouping":"Inferred","ExplicitGroupName":null,"OwnerId":null}"""));
                case "api/signals":
                    return BreaksOnSignals ? Say(HttpStatusCode.InternalServerError) : If(changes ? "Write" : "Read", () =>
                    {
                        if (!changes) return Say(HttpStatusCode.OK, new JsonArray([.. Signals.Select(s => s.DeepClone())]).ToJsonString());
                        Signals.Add(JsonNode.Parse(body)!.AsObject());
                        return Say(HttpStatusCode.Created);
                    });
                default: return Say(HttpStatusCode.NotFound);
            }
        })) { BaseAddress = new Uri("http://seq") };
    }

    private static readonly SeqKey.Keys Made = new("fake-pw", "fake-key", "fake-management");
    private static Task<string> Register(HttpClient http, SeqKey.Keys? keys = null, bool admin = false, int seconds = 0) => SeqKey.RegisterAsync(http, keys ?? Made, admin, TimeSpan.FromSeconds(seconds));

    [Fact]
    public async Task Seq_gets_a_key_that_only_adds_logs_and_a_login_that_only_reads()
    {
        var seq = new Seq("fake-pw") { Unhealthy = 1 };
        using var http = seq.Client();
        Assert.Contains("can only read", await Register(http, seconds: 20));
        Assert.Equal(["Ingest"], seq.Keys["fake-key"]);
        Assert.Equal(("viewer", "role-ro", 2), (seq.User, seq.Role, seq.Keys.Count));

        // The next start needs no login, and changes nothing.
        seq.Asked.Clear();
        await Register(http, Made with { Password = "changed since" });
        Assert.DoesNotContain("api/users/login", seq.Asked);
        Assert.DoesNotContain("api/apikeys", seq.Asked);
    }

    [Fact]
    public async Task Seq_gets_a_filter_for_each_part_once()
    {
        var seq = new Seq("fake-pw");
        using var http = seq.Client();
        seq.Signals.Add(new JsonObject { ["Title"] = "API", ["ExplicitGroupName"] = "mine" });
        await Register(http);
        string Filter(string title) => (string)Assert.Single(seq.Signals, s => (string?)s["Title"] == title && (string?)s["ExplicitGroupName"] == SeqKey.FilterGroup)["Filters"]![0]!["Filter"]!;
        Assert.Equal("Part = 'API'", Filter("API"));
        Assert.Equal("Part = 'desktop viewer'", Filter("desktop viewer"));
        Assert.Equal("Part = 'firewall'", Filter("firewall"));
        Assert.Equal("From = 'gatherer'", Filter("gatherer"));

        // What somebody changed stays, and one that is gone comes back.
        var count = seq.Signals.Count;
        seq.Signals.Single(s => (string?)s["Title"] == "intake")["Filters"]![0]!["Filter"] = "changed";
        seq.Signals.RemoveAll(s => (string?)s["Title"] == "builder");
        await Register(http);
        Assert.Equal(("changed", "Part = 'builder'", count), (Filter("intake"), Filter("builder"), seq.Signals.Count));
    }

    [Fact]
    public async Task Rekey_starts_when_the_filters_can_not_be_saved()
    {
        using var http = new Seq("fake-pw") { BreaksOnSignals = true }.Client();
        var said = await Register(http);
        Assert.Contains("can only read", said);
        Assert.Contains("could not be saved", said);
    }

    [Fact]
    public async Task The_login_can_manage_Seq_only_until_the_next_start()
    {
        var seq = new Seq("fake-pw");
        using var http = seq.Client();
        await Register(http);
        Assert.Contains("until", await Register(http, admin: true));
        Assert.Equal("role-administrator", seq.Role);
        await Register(http);
        Assert.Equal("role-ro", seq.Role);
        seq.User = "admin"; // as in a deployment where it still had that name
        await Register(http);
        Assert.Equal("viewer", seq.User);
    }

    [Theory]
    [InlineData(false)] // an open Seq takes any key, so it would look as if this one was known
    [InlineData(true)]
    public async Task Seq_never_stays_open_for_logs_without_a_key(bool known)
    {
        var seq = new Seq("fake-pw");
        using var http = seq.Client();
        if (known) await Register(http);
        seq.RequiresKey = false;
        Assert.Contains("switched off now", await Register(http));
        Assert.True(seq.RequiresKey);
        Assert.Equal(["Ingest"], seq.Keys["fake-key"]);
    }

    [Fact]
    public async Task Problems_are_explained_without_the_password_or_key()
    {
        async Task<string> Fails(HttpClient http, SeqKey.Keys? keys = null) => (await Assert.ThrowsAsync<InvalidOperationException>(() => Register(http, keys))).Message;
        using var other = new Seq("another").Client();
        var wrong = await Fails(other);
        Assert.Contains("an earlier setup", wrong);
        using var seq = new Seq("fake-pw").Client();
        await Register(seq);
        var lost = await Fails(seq, Made with { Management = "fake-other" }); // a read-only login can't make a new one
        Assert.Contains("management_key.txt", lost);
        Assert.All(new[] { wrong, lost }, m => Assert.DoesNotContain("fake-", m));
        using var down = new Seq("x") { Unhealthy = 99 }.Client();
        Assert.Contains("didn't start", await Fails(down));
    }

    [Fact]
    public void The_container_with_a_way_out_stays_away_from_Seq()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Rekey.slnx"))) root = Path.GetDirectoryName(root)!;
        var services = File.ReadAllText(Path.Combine(root, "docker-compose.yml")).ReplaceLineEndings("\n").Split("\n\n");
        var firewall = Assert.Single(services, s => s.Contains("\n  firewall:\n"));
        Assert.Contains("internet: {}", firewall);
        Assert.DoesNotContain("logs: {}", firewall);
        Assert.DoesNotContain("source: config", firewall);
        var sender = Assert.Single(services, s => s.Contains("\n  log-sender:\n"));
        Assert.Contains("networks: [logs]", sender);
        Assert.Contains("log-firewall:/logs/firewall:ro", sender);
        Assert.DoesNotContain("source: config", sender);
        Assert.Contains("open-logs:/run/secrets/seq:ro", sender); // only the key that adds logs, not Seq's password
        // Its entries are what the filter in Seq looks for.
        Assert.Contains($".Part = \"{Rekey.Core.Logging.Parts.Firewall}\"", File.ReadAllText(Path.Combine(root, "docker", "firewall", "vector.yaml")));
    }

    [Fact]
    public void The_container_that_other_computers_reach_has_no_network_with_another()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Rekey.slnx"))) root = Path.GetDirectoryName(root)!;
        var compose = File.ReadAllText(Path.Combine(root, "docker-compose.yml")).ReplaceLineEndings("\n");
        var services = System.Text.RegularExpressions.Regex.Split(compose[compose.IndexOf("\nservices:\n", StringComparison.Ordinal)..], @"\n(?=  [a-z][a-z0-9-]*:\n)").Skip(1)
            .ToDictionary(s => s.TrimStart().Split(':')[0], s => string.Join("\n", s.Split('\n').Where(l => !l.TrimStart().StartsWith('#'))));
        static string[] Networks(string service) => System.Text.RegularExpressions.Regex.Match(service, @"\n    networks:(?: \[(?<n>[^\]]*)\]|(?:\n      (?<n>[a-z-]+):[^\n]*)+)") is { Success: true } m
            ? [.. m.Groups["n"].Captures.SelectMany(c => c.Value.Split(',', StringSplitOptions.TrimEntries))] : [];
        Assert.Equal(["front", "demo"], Networks(services["receiver"]));
        Assert.Contains("logs", Networks(services["api"])); // both ways to write it are read
        Assert.Contains("logs", Networks(services["intake"]));
        Assert.All(services.Where(s => s.Key != "receiver"), s => Assert.Empty(Networks(s.Value).Intersect(["front", "demo"])));
        // Nor Seq's key: its log goes through a file in memory.
        Assert.DoesNotContain("/seq", services["receiver"]);
        Assert.Contains("REKEY_LOG_FILE: /log/log.clef", services["receiver"]);
        Assert.Contains("log-receiver:/logs/receiver:ro", services["log-sender"]);
        Assert.DoesNotContain("seq", File.ReadLines(Path.Combine(root, "scripts", "seal.sh")).Single(l => l.StartsWith("receiver ", StringComparison.Ordinal)));
    }

    [Fact]
    public void Only_the_container_that_sets_Seq_up_sees_the_key_that_manages_it()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "Rekey.slnx"))) root = Path.GetDirectoryName(root)!;
        var compose = File.ReadAllText(Path.Combine(root, "docker-compose.yml")).ReplaceLineEndings("\n");
        Assert.Single(compose.Split('\n'), l => l.Contains("subpath: secrets/seq-admin"));
        // The intake gets the folder above it, so that has to be covered there.
        var all = Assert.Single(compose.Split("\n\n"), service => service.Contains("subpath: secrets,"));
        Assert.Contains("tmpfs: [/tmp, /run/secrets/seq-admin, \"/run/secrets/services:mode=755\"]", all);
        // It also runs when Seq is turned off, and then does nothing.
        Assert.DoesNotContain("SEQ_REPLICAS", Assert.Single(compose.Split("\n\n"), service => service.Contains("\n  seq-key:\n")));
        // Its first log lines would come before Seq knows the key.
        Assert.Contains("seq-key: { condition: service_completed_successfully }", all);
    }
}
