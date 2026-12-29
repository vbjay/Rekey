using System.Net;
using System.Net.Sockets;
using System.Text;
using Rekey.Tool;

namespace Rekey.Tests;

public class NugetTests
{
    private static NugetFeeds Read(string xml) => NugetFeeds.Read(new MemoryStream(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(xml)).ToArray()));

    [Fact]
    public void Only_feeds_are_taken_from_a_config()
    {
        var feeds = Read("""
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <packageSources>
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
                <add key="Acme Feed" value="https://builder:Made-Up-Url-1@nuget.acme.test:8443/v3/index.json?key=Made-Up-Query-2" />
                <add key="Old" value="https://old.acme.test/index.json" />
                <add key="Plain" value="http://plain.acme.test/index.json" />
                <add key="Local" value="C:\packages" />
              </packageSources>
              <disabledPackageSources><add key="Old" value="true" /></disabledPackageSources>
              <packageSourceCredentials><Acme_x0020_Feed><add key="Username" value="builder" /><add key="ClearTextPassword" value="Made-Up-Password-3" /></Acme_x0020_Feed></packageSourceCredentials>
              <apikeys><add key="https://nuget.acme.test" value="Made-Up-Key-4" /></apikeys>
              <config><add key="http_proxy.password" value="Made-Up-Proxy-5" /></config>
              <packageSourceMapping>
                <packageSource key="Acme Feed"><package pattern="Acme.*" /></packageSource>
                <packageSource key="Old"><package pattern="*" /></packageSource>
              </packageSourceMapping>
            </configuration>
            """);

        Assert.Equal("api.nuget.org,nuget.acme.test:8443", feeds.Hosts);
        Assert.Contains("""<add key="Acme_Feed" value="https://nuget.acme.test:8443/v3/index.json" />""", feeds.Config);
        Assert.Contains("""<package pattern="Acme.*" />""", feeds.Config); // or a package of theirs could come from another feed
        Assert.Contains("<clear />", feeds.Config);
        Assert.Contains(NugetFeeds.Mark, feeds.Config);
        foreach (var secret in new[] { "Made-Up", "builder", "Credentials", "old.acme", "plain.acme", "packages\"" }) Assert.DoesNotContain(secret, feeds.Config);
        Assert.DoesNotContain(feeds.Notes, n => n.Contains("Made-Up"));
        Assert.Contains(feeds.Notes, n => n.Contains("needs a login") && n.EndsWith("NuGetPackageSourceCredentials_Acme_Feed"));
        Assert.Equal(5, feeds.Notes.Count); // turned off, not https, a folder, the address's login, the login
    }

    [Theory]
    [InlineData("not xml")]
    [InlineData("<configuration><packageSources /></configuration>")]
    [InlineData("""<!DOCTYPE x [<!ENTITY a "b">]><configuration>&a;</configuration>""")]
    public void A_file_without_feeds_is_refused(string xml) => Assert.Throws<InvalidDataException>(() => Read(xml));

    [Fact]
    public void Logins_become_the_variables_that_NuGet_reads()
    {
        var logins = NugetFeeds.Logins("Acme_Feed=Username=u;Password=a=b\n\nnonsense\n");
        Assert.Equal("Username=u;Password=a=b", Assert.Single(logins).Value);
        Assert.Equal("NuGetPackageSourceCredentials_Acme_Feed", logins.Single().Key);
    }

    [Theory]
    [InlineData(null, "api.nuget.org", 443, true)]
    [InlineData("", "API.nuget.org", 443, true)]
    [InlineData(null, "api.nuget.org", 80, false)]
    [InlineData(null, "api.nuget.org.example.com", 443, false)]
    [InlineData("none", "api.nuget.org", 443, false)]
    [InlineData("nuget.acme.test:8443", "nuget.acme.test", 8443, true)]
    [InlineData("nuget.acme.test:8443", "nuget.acme.test", 443, false)]
    [InlineData("nuget.acme.test", "api.nuget.org", 443, false)]
    [InlineData("*.blob.acme.test", "x1.blob.acme.test", 443, true)]
    [InlineData("*.blob.acme.test", "blob.acme.test", 443, false)]
    [InlineData("*.blob.acme.test", "evilblob.acme.test", 443, false)]
    public void Only_the_named_servers_are_allowed(string? setting, string host, int port, bool allowed) => Assert.Equal(allowed, NugetGate.IsAllowed(NugetGate.Parse(setting), host, port));

    [Theory]
    [InlineData("*")]
    [InlineData("*.com")]
    [InlineData("https://nuget.acme.test")]
    [InlineData("a b")]
    [InlineData("a:0")]
    public void A_setting_that_would_open_too_much_or_is_wrong_is_refused(string setting) => Assert.Throws<ArgumentException>(() => NugetGate.Parse(setting));

    [Fact]
    public async Task The_gate_passes_on_what_is_allowed_and_refuses_the_rest()
    {
        using var stop = new CancellationTokenSource();
        var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        var reached = new List<string>();
        var log = new TestLog();
        var gate = new NugetGate(NugetGate.Parse("nuget.acme.test"), log.Logger, async (host, port, ct) =>
        {
            lock (reached) reached.Add($"{host}:{port}");
            var c = new TcpClient();
            await c.ConnectAsync((IPEndPoint)server.LocalEndpoint, ct);
            return c.GetStream();
        });
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serving = gate.ServeAsync(listener, stop.Token);
        async Task<(TcpClient, string)> Ask(string request)
        {
            var c = new TcpClient();
            await c.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            await c.GetStream().WriteAsync(Encoding.ASCII.GetBytes(request + "\r\nHost: x\r\n\r\n"));
            var buffer = new byte[200];
            return (c, Encoding.ASCII.GetString(buffer, 0, await c.GetStream().ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(20))));
        }

        foreach (var (request, status) in new[]
        {
            ("CONNECT evil.example:443 HTTP/1.1", "403"), ("CONNECT nuget.acme.test:22 HTTP/1.1", "403"), ("CONNECT 169.254.169.254:80 HTTP/1.1", "403"),
            ("GET http://nuget.acme.test/ HTTP/1.1", "405"), ("CONNECT [::1]:443 HTTP/1.1", "405"), ("GET / HTTP/1.1", "200"),
        })
        {
            var (c, answer) = await Ask(request);
            using (c) Assert.StartsWith("HTTP/1.1 " + status, answer);
        }
        Assert.Empty(reached);
        Assert.Contains(log.Events, e => e.RenderMessage().Contains("refused \"evil.example:443\""));

        var (client, said) = await Ask("CONNECT NuGet.acme.test:443 HTTP/1.1");
        using (client)
        {
            Assert.StartsWith("HTTP/1.1 200", said);
            using var other = await server.AcceptTcpClientAsync();
            await client.GetStream().WriteAsync("ping"u8.ToArray());
            var got = new byte[4];
            await other.GetStream().ReadExactlyAsync(got);
            await other.GetStream().WriteAsync("pong"u8.ToArray());
            await client.GetStream().ReadExactlyAsync(got);
            Assert.Equal("pong", Encoding.ASCII.GetString(got));
        }
        Assert.Equal(["nuget.acme.test:443"], reached);
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving);
    }

    [Fact]
    public void Packages_of_a_project_are_read_without_evaluating_it()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("a.csproj"), """
            <Project><ItemGroup><PackageReference Include="Acme.One" Version="1.0.0" /><PackageReference Include="Acme.Two"><Version>2.0.0</Version></PackageReference>
            <PackageReference Include="Acme.Var" Version="$(V)" /><PackageReference Include="Acme.None" /></ItemGroup></Project>
            """);
        Assert.Equal([("Acme.One", "1.0.0"), ("Acme.Two", "2.0.0")], AnalyzerBuilder.PackagesOf(dir.File("a.csproj"), dir.File("missing.csproj")));
    }
}
