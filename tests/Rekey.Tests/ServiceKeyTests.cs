using System.Net;
using Rekey.Core.Vaults;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

/// <summary>The containers that work for others answer only who has their key, and each container gets only the keys it needs.</summary>
public class ServiceKeyTests
{
    [Theory]
    [InlineData(ServiceKeys.Builder)]
    [InlineData(ServiceKeys.Analyzers)]
    [InlineData(ServiceKeys.Azure)]
    public async Task Without_the_key_nothing_is_done(string service)
    {
        const string key = "the-right-key-of-this-container-123456";
        var (log, asked) = (new TestLog(), false);
        await using var app = service switch
        {
            ServiceKeys.Builder => BuilderService.Create(_ => { asked = true; return (null, "", "no"); }, key, log.Logger, new(), k => k.Listen(IPAddress.Loopback, 0)),
            ServiceKeys.Analyzers => AnalyzerBuilder.Create(_ => { asked = true; return new([], null); }, () => { asked = true; return []; }, key, log.Logger, k => k.Listen(IPAddress.Loopback, 0)),
            _ => VaultService.Create(new VaultLookup(VaultLookup.Azure, (_, _) => { asked = true; return Task.FromResult((0, "[]", "")); }), key, log.Logger, k => k.Listen(IPAddress.Loopback, 0)),
        };
        await app.StartAsync();
        var address = new Uri(app.Urls.First());
        foreach (var given in new[] { null, "Bearer", "Bearer the-right-key-of-this-container-12345", "Bearer THE-RIGHT-KEY-OF-THIS-CONTAINER-123456", $"Basic {key}", key })
        {
            using var http = new HttpClient { BaseAddress = address };
            if (given is not null) http.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", given);
            using var get = await http.GetAsync("/");
            using var post = await http.PostAsync("/", new StringContent("""{"name":"x","service":"azure-key-vault","where":"shop"}"""));
            Assert.Equal((HttpStatusCode.Unauthorized, HttpStatusCode.Unauthorized), (get.StatusCode, post.StatusCode));
            Assert.Equal("ready", await http.GetStringAsync(ServiceKeys.ReadyPath)); // Docker's health check
        }
        Assert.False(asked);
        Assert.DoesNotContain(key, string.Join("\n", log.Lines));
        using var right = new HttpClient { BaseAddress = address }.With(key);
        using var answer = await right.PostAsync("/", new StringContent("nonsense"));
        Assert.Equal(HttpStatusCode.UnprocessableEntity, answer.StatusCode); // it got through
    }

    [Fact]
    public void A_missing_or_short_key_is_an_error()
    {
        using var dir = new TempDir();
        Assert.Contains("can't be read", Assert.Throws<InvalidOperationException>(() => ServiceKeys.Read(ServiceKeys.Builder, dir.Path)).Message);
        File.WriteAllText(dir.File("builder.txt"), " \n"); // an empty one would let everyone in
        Assert.Contains("too short", Assert.Throws<InvalidOperationException>(() => ServiceKeys.Read(ServiceKeys.Builder, dir.Path)).Message);
    }

    [Fact]
    public void Every_container_has_the_same_limits()
    {
        var root = GathererBuilder.FindSource(AppContext.BaseDirectory)!;
        var compose = File.ReadAllText(Path.Combine(root, "docker-compose.yml")).ReplaceLineEndings("\n");
        var services = System.Text.RegularExpressions.Regex.Split(compose[compose.IndexOf("\nservices:\n", StringComparison.Ordinal)..], @"\n(?=  [a-z][a-z0-9-]*:\n)").Skip(1).ToList();
        services.Add(compose[compose.IndexOf("x-demo-host:", StringComparison.Ordinal)..compose.IndexOf("\nnetworks:\n", StringComparison.Ordinal)]);
        Assert.True(services.Count > 15);
        string? Value(string s, string name) => System.Text.RegularExpressions.Regex.Match(s, $@"\n +{name}: (\S+)") is { Success: true } m ? m.Groups[1].Value : null;
        foreach (var s in services.Where(s => !s.Contains("<<: *demo-host")))
        {
            Assert.Contains("<<: *limits", s); // no crash dumps, not too many processes
            Assert.NotNull(Value(s, "mem_limit"));
            Assert.Equal(Value(s, "mem_limit"), Value(s, "memswap_limit")); // no swap
            foreach (var part in new[] { "read_only: true\n", "no-new-privileges:true", "cap_drop: [ALL]" }) Assert.Contains(part, s);
        }
        // Where this computer has no address, or for a network that isn't closed to the internet: no names are looked up unless that is needed.
        foreach (var s in services.Where(s => s.Contains("networks: [viewers]") || s.Contains("seq-port]"))) Assert.Contains("dns: 127.0.0.1", s);
    }

    [Fact]
    public void Each_container_gets_only_the_keys_it_needs()
    {
        var root = GathererBuilder.FindSource(AppContext.BaseDirectory)!;
        var services = File.ReadAllText(Path.Combine(root, "docker-compose.yml")).ReplaceLineEndings("\n");
        services = services[services.IndexOf("\nservices:\n", StringComparison.Ordinal)..];
        var of = System.Text.RegularExpressions.Regex.Split(services, @"\n(?=  [a-z][a-z0-9-]*:\n)").Skip(1).ToDictionary(s => s.TrimStart().Split(':')[0],
            s => string.Join(' ', System.Text.RegularExpressions.Regex.Matches(s, @"subpath: secrets/services(?:/(\w+)\.txt)?,").Select(m => m.Groups[1].Success ? m.Groups[1].Value : "all")));
        Assert.Equal(new() { ["intake"] = "builder", ["api"] = "all", ["builder"] = "builder", ["analyzers"] = "analyzers", ["azure"] = "azure", ["aws"] = "aws", ["setup-gatherer"] = "builder", ["demo"] = "builder analyzers" },
            of.Where(s => s.Value.Length > 0).ToDictionary());
        // The container that others can reach has nothing that opens a bundle or the database.
        var receiver = services[services.IndexOf("\n  receiver:\n", StringComparison.Ordinal)..services.IndexOf("\n  intake:\n", StringComparison.Ordinal)];
        Assert.Equal(["config", "inbox", "keys/rekey.pub.pem", "secrets/receipt_key.txt", "secrets/seq", "secrets/tls_password.txt", "tls/intake.pfx"],
            System.Text.RegularExpressions.Regex.Matches(receiver, @"subpath: ([^,]+),").Select(m => m.Groups[1].Value).Order(StringComparer.Ordinal));
        Assert.DoesNotContain("backend", receiver);
        Assert.DoesNotContain("8443\"", services[services.IndexOf("\n  intake:\n", StringComparison.Ordinal)..services.IndexOf("\n  api:\n", StringComparison.Ordinal)]);
        Assert.Contains("\"/run/secrets/services:mode=755\"]", services); // the intake has the folder above it: this hides the others
    }
}
