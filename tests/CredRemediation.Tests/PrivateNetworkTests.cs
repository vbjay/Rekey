using System.Net;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Transport;
using CredRemediation.Tool;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace CredRemediation.Tests;

/// <summary>Credentials never cross the internet: the gatherer won't send there and the intake won't answer there.</summary>
public class PrivateNetworkTests
{
    [Theory]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.255", true)]
    [InlineData("172.32.0.1", false)]
    [InlineData("192.168.1.5", true)]
    [InlineData("192.169.1.5", false)]
    [InlineData("127.0.0.1", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("100.128.0.1", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::1", true)]
    [InlineData("fd12::1", true)]
    [InlineData("fe80::1%5", true)]
    [InlineData("2001:4860:4860::8888", false)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("::ffff:8.8.8.8", false)]
    [InlineData("64:ff9b::a00:1", false)]
    public void Only_known_private_addresses_are_private(string address, bool expected) =>
        Assert.Equal(expected, PrivateNetwork.IsPrivate(IPAddress.Parse(address)));

    [Theory]
    [InlineData("203.0.113.9")]
    [InlineData("[2001:db8::1]")]
    public async Task Upload_to_an_internet_address_is_refused_without_connecting_or_retrying(string host)
    {
        await Assert.ThrowsAsync<InternetAddressException>(() => PrivateNetwork.CheckHostAsync(host));
        var cfg = new GathererConfig { IntakeUrl = $"https://{host}:8443", UploadToken = "t", ServerCertificateSha256 = new string('0', 64), PublicKeyPem = "", KeyId = "" };
        var retries = new TestLog();
        var r = await BundleUploader.UploadAsync(cfg, [1], "x", retries.Logger);
        Assert.False(r.Ok);
        Assert.Contains("is an internet address", r.Message);
        Assert.Empty(retries.Lines);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("203.0.113.9", false)]
    [Trait("Category", "Integration")]
    public async Task Listener_drops_connections_from_internet_addresses(string from, bool answered)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, l =>
        {
            l.Use(next => c => { c.RemoteEndPoint = new IPEndPoint(IPAddress.Parse(from), 5000); return next(c); });
            l.OnlyPrivateNetworks();
        }));
        await using var app = builder.Build();
        app.MapGet("/", () => "ok");
        await app.StartAsync();
        using var http = new HttpClient();
        if (answered) Assert.Equal("ok", await http.GetStringAsync(app.Urls.First()));
        else await Assert.ThrowsAnyAsync<Exception>(() => http.GetStringAsync(app.Urls.First()));
    }

    [Theory]
    [InlineData(@"\\server\share\a.config", true)]
    [InlineData("//server/share/a.config", true)]
    [InlineData(@"\\?\UNC\server\share\a.config", true)]
    [InlineData(@"\\?\C:\a.config", false)]
    [InlineData(@"C:\a.config", false)]
    public void Network_paths_are_recognised(string path, bool expected) => Assert.Equal(expected, PrivateNetwork.IsNetworkPath(path));

    [Fact]
    public void Config_links_to_another_computer_are_not_opened()
    {
        if (!OperatingSystem.IsWindows()) return;
        var opened = new List<string>();
        _ = new XmlConfigAnalyzer().Analyze(new FileAnalysisContext
        {
            FilePath = @"C:\site\web.config", Content = """<configuration><appSettings file="\\server.example\s\a.config"/><connectionStrings configSource="local.config"/></configuration>""",
            ReadLinkedFile = p => { opened.Add(p); return null; },
        }).ToList();
        Assert.Equal([@"C:\site\local.config"], opened);
    }
}
