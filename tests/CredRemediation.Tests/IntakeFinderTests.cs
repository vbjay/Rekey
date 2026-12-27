using System.Net;
using CredRemediation.Core.Transport;

namespace CredRemediation.Tests;

/// <summary>credrem serve on one side of WSL or Docker, the gatherer on the other.</summary>
public class IntakeFinderTests
{
    private static readonly IPAddress Gateway = IPAddress.Parse("172.24.112.1");
    private static IntakeFinder.Here At(string place) => place switch
    {
        "windows" => new("PC01", false, false, null),
        "wsl" => new("PC01", true, false, Gateway),
        "docker in wsl" => new("PC01", true, true, Gateway), // host network, as in docker-compose.yml: it has the computer's name
        "bridged" => new("d10a37189091", false, true, Gateway),
        _ => throw new ArgumentException(place),
    };

    [Theory]
    // The intake is on the other side: in WSL or Docker for a gatherer in Windows, in Windows for the others.
    [InlineData("windows", "https://pc01.localdomain:8443", "localhost")]
    [InlineData("wsl", "https://localhost:8443", "172.24.112.1")]
    [InlineData("wsl", "https://127.0.0.1:8443", "localhost 172.24.112.1")]
    [InlineData("wsl", "https://PC01.corp.example:8443", "localhost 172.24.112.1")]
    [InlineData("docker in wsl", "https://PC01:8443", "localhost host.docker.internal 172.24.112.1")]
    [InlineData("bridged", "https://PC01:8443", "host.docker.internal 172.24.112.1")]
    [InlineData("bridged", "https://localhost:8443", "host.docker.internal 172.24.112.1")]
    // Somewhere else: no other address.
    [InlineData("windows", "https://localhost:8443", "")]
    [InlineData("windows", "https://intake.corp.example:8443", "")]
    [InlineData("wsl", "https://intake.corp.example:8443", "")]
    [InlineData("wsl", "https://10.0.0.5:8443", "")]
    public void Knows_what_else_can_mean_this_computer(string place, string configured, string others)
    {
        var c = IntakeFinder.Candidates(new Uri(configured), At(place));
        Assert.Equal(new Uri(configured), c[0]);
        Assert.Equal(others, string.Join(' ', c.Skip(1).Select(u => u.Host)));
        Assert.All(c, u => Assert.Equal(("https", 8443), (u.Scheme, u.Port)));
    }

    [Fact]
    public void Never_tries_a_gateway_on_the_internet() =>
        Assert.DoesNotContain(IntakeFinder.Candidates(new Uri("https://localhost:8443"), At("wsl") with { Gateway = IPAddress.Parse("203.0.113.1") }), u => u.Host == "203.0.113.1");

    [Fact]
    public async Task Uses_the_first_address_that_answers_and_shows_the_token_to_none()
    {
        var cfg = new GathererConfig { IntakeUrl = "https://localhost:8443", UploadToken = "crt_test", ServerCertificateSha256 = new string('0', 64), PublicKeyPem = "", KeyId = "" };
        async Task<(string? Url, int AlsoTried, string Asked)> Find(string? answers, string? opened = null)
        {
            var asked = new List<string>();
            using var http = new HttpClient(new FakeConnection((r, _) =>
            {
                Assert.Null(r.Headers.Authorization);
                Assert.Equal("/api/v1/health", r.RequestUri!.AbsolutePath);
                asked.Add(r.RequestUri.Host);
                return r.RequestUri.Host == answers ? new HttpResponseMessage(HttpStatusCode.OK) : throw new HttpRequestException("refused", r.RequestUri.Host == opened ? new System.Security.Authentication.AuthenticationException("other certificate") : null);
            }));
            var (found, tried) = await IntakeFinder.FindAsync(cfg, At("wsl"), null, http, CancellationToken.None);
            return (found.IntakeUrl, tried.Count, string.Join(' ', asked));
        }
        Assert.Equal((cfg.IntakeUrl, 0, "localhost"), await Find("localhost"));
        Assert.Equal(("https://172.24.112.1:8443", 0, "localhost 172.24.112.1"), await Find("172.24.112.1"));
        Assert.Equal((cfg.IntakeUrl, 1, "localhost 172.24.112.1"), await Find(null)); // the upload then says what is wrong
        Assert.Equal(("https://172.24.112.1:8443", 0, "localhost 172.24.112.1"), await Find(null, opened: "172.24.112.1")); // and names the antivirus that is in between
        Assert.Equal(("https://172.24.112.1:8443", 0, "localhost 172.24.112.1"), await Find("172.24.112.1", opened: "localhost"));
    }

    [Fact]
    public void Reads_the_default_gateway()
    {
        const string head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask";
        Assert.Equal(Gateway, IntakeFinder.ParseGateway([head, "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF", "eth0\t00000000\t017018AC\t0003\t0\t0\t0\t00000000"]));
        Assert.Null(IntakeFinder.ParseGateway([head, "eth0\t00000000\t00000000\t0001"]));
        Assert.Null(IntakeFinder.ParseGateway([]));
    }
}
