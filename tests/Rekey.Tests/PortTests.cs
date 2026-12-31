using System.Net;
using System.Net.Sockets;
using Rekey.Store;
using Rekey.Tool;
using Xunit;

namespace Rekey.Tests;

/// <summary>The web viewer and the intake that gatherers upload to must never share a port.</summary>
public class PortTests(DeploymentFixture setup) : IClassFixture<DeploymentFixture>
{
    [Fact]
    public void Defaults_differ()
    {
        var c = new IntakeConfig { Database = "", DatabaseKeyFile = "", PrivateKey = "", PrivateKeyPasswordFile = "", PublicKey = "", Inbox = "", TlsCertificate = "", TlsCertificatePasswordFile = "", UploadTokensFile = "" };
        Assert.NotEqual(c.Port, c.GuiPort);
    }

    [Theory]
    [InlineData(8443, 8444)]
    [InlineData(8444, 8445)]
    [InlineData(8445, 8444)]
    public void Local_setup_gives_the_viewer_another_port_also_when_the_intake_moves(int port, int viewerPort)
    {
        using var dir = new TempDir();
        var file = new Deployment(dir.Path).IntakeConfig;
        TestSetup.Run(dir.Path, 8443, "local");
        TestSetup.Run(dir.Path, port, "local"); // running setup again moves the intake
        var c = IntakeConfig.Load(file);
        Assert.Equal((port, viewerPort), (c.Port, c.GuiPort));
    }

    [Theory]
    [InlineData(8543, 8544)]
    [InlineData(8544, 8545)]
    [InlineData(8443, 8544)]
    public void Docker_setup_publishes_two_ports_and_keeps_the_ones_inside_the_container(int port, int viewerPort)
    {
        using var dir = new TempDir();
        TestSetup.Run(dir.Path, port, "docker");
        var env = File.ReadAllLines(dir.File(".env"));
        Assert.Contains($"INTAKE_PORT={port}", env);
        Assert.Contains($"GUI_PORT={viewerPort}", env);
        var c = IntakeConfig.Load(new Deployment(dir.Path).IntakeConfig);
        Assert.Equal((8443, 8444), (c.Port, c.GuiPort));
        var compose = File.ReadAllText(dir.File("docker-compose.yml"));
        Assert.Contains($":{c.Port}\"", compose);
        Assert.Contains($":{c.GuiPort}\"", compose);
        Assert.Contains("- ./keys:/keys:ro", compose); // it uses the folder it is in, not a volume

        // An older compose file is replaced, because the config belongs to the new one, and kept beside it.
        File.WriteAllText(dir.File("docker-compose.yml"), "old");
        TestSetup.Run(dir.Path, port, "docker");
        Assert.Equal((compose, "old"), (File.ReadAllText(dir.File("docker-compose.yml")), File.ReadAllText(dir.File("docker-compose.yml.old"))));
    }

    [Fact]
    public async Task Viewer_link_waits_for_the_intake_and_says_when_the_viewer_is_off()
    {
        using var dir = new TempDir();
        var file = dir.File("link");
        await Assert.ThrowsAsync<InvalidOperationException>(() => ViewerLink.ReadAsync(file, TimeSpan.Zero));
        var waiting = ViewerLink.ReadAsync(file, TimeSpan.FromSeconds(20));
        ViewerLink.Save(file, "http://127.0.0.1:1/?token=a");
        Assert.Equal("http://127.0.0.1:1/?token=a", await waiting);
        ViewerLink.Save(file, "http://127.0.0.1:1/?token=b"); // started again
        Assert.Equal("http://127.0.0.1:1/?token=b", await ViewerLink.ReadAsync(file, TimeSpan.Zero));
        ViewerLink.Save(file, null);
        // Next to each other, each system names its own command and the other's.
        Assert.Equal("docker compose exec intake get-viewer", ComposeCommand.GetViewer(demo: false));
        Assert.EndsWith("docker compose --env-file .env.demo exec intake get-viewer", ComposeCommand.Other(demo: false));
        Assert.EndsWith("\n  docker compose exec intake get-viewer", ComposeCommand.Other(demo: true));
        Assert.Contains("desktop-wsl.sh --demo", ViewerLink.DesktopHelp(demo: true));
        Assert.Equal(("http://localhost:8545", "http://127.0.0.1:8555"), (ViewerLink.SeqAddress("http://localhost:8545", false), ViewerLink.SeqAddress("http://localhost:8555", true)));
        Assert.Contains("is off", (await Assert.ThrowsAsync<InvalidOperationException>(() => ViewerLink.ReadAsync(file, TimeSpan.Zero))).Message);
    }

    [Fact]
    public void Docker_and_local_setups_use_different_ports_by_default()
    {
        Setup.Options Plain(string mode, DeploymentInfo? before = null) => SetupDefaults.Options("x", before, null, null, [], null, mode, [], false, null, _ => true);
        var (docker, local) = (Plain("docker").Port, Plain("local").Port);
        Assert.Equal(4, new[] { docker, IntakeConfig.DockerGuiPortBeside(docker), local, IntakeConfig.GuiPortBeside(local) }.Distinct().Count());
        Assert.Equal(8543, Plain("docker", new DeploymentInfo { Mode = "local", Port = 8444 }).Port); // switching to Docker doesn't bring the old port along
        Assert.Equal(9000, Plain("docker", new DeploymentInfo { Mode = "docker", Port = 9000 }).Port);
    }

    [Theory]
    [InlineData("docker", 8543, 8544)]
    [InlineData("local", 8443, 8444)]
    public void Setup_takes_both_ports_keeps_them_and_has_defaults(string mode, int port, int viewer)
    {
        Setup.Options Opt(DeploymentInfo? before = null, int? p = null, int? g = null) => SetupDefaults.Options("x", before, null, null, [], p, mode, [], false, null, _ => true, g);
        (int, int) Ports(Setup.Options o) => (o.Port, o.ViewerPort);
        Assert.Equal((port, viewer), Ports(Opt()));
        Assert.Equal((9000, viewer), Ports(Opt(p: 9000)));
        Assert.Equal((port, 9001), Ports(Opt(g: 9001)));
        Assert.Equal(port, Opt(g: port).ViewerPort); // the viewer gets what was asked, the intake moves
        Assert.NotEqual(port, Opt(g: port).Port);

        var before = new DeploymentInfo { Mode = mode, Port = 9000, GuiPort = 9001 };
        Assert.Equal((9000, 9001), Ports(Opt(before)));
        Assert.Equal((9002, 9001), Ports(Opt(before, p: 9002)));
        Assert.Equal((9001, viewer), Ports(Opt(before, p: 9001)));

        using var dir = new TempDir();
        Assert.Throws<ArgumentException>(() => Setup.Run(Opt(p: 9000, g: 9000) with { Dir = dir.Path }));
        Assert.Throws<ArgumentException>(() => Setup.Run(Opt(p: 70000) with { Dir = dir.Path }));
        Assert.Empty(Directory.GetFileSystemEntries(dir.Path)); // refused before anything is written
        TestSetup.Make(Opt(p: 9000, g: 9001) with { Dir = dir.Path, PublicHosts = ["localhost"] });
        Assert.Equal(9001, SetupDefaults.Before(new Deployment(dir.Path))!.GuiPort);
        if (mode == "docker") Assert.Contains("GUI_PORT=9001", File.ReadAllLines(dir.File(".env")));
        else Assert.Equal(9001, IntakeConfig.Load(new Deployment(dir.Path).IntakeConfig).GuiPort);
    }

    [Theory]
    [InlineData(null, null, null, 8543, 8544, 8545)]
    [InlineData(8544, null, null, 8544, 8545, 8546)]
    [InlineData(8545, null, null, 8545, 8544, 8546)]
    [InlineData(null, 8543, null, 8546, 8543, 8545)]
    [InlineData(null, null, 8544, 8543, 8545, 8544)]
    [InlineData(null, 8545, 8543, 8546, 8545, 8543)]
    public void Seq_never_shares_a_port_and_stays_off_its_usual_one(int? port, int? gui, int? seq, int intake, int viewer, int logs)
    {
        Setup.Options Opt(DeploymentInfo? before, int? p, int? g, int? s) => SetupDefaults.Options("x", before, null, null, [], p, "docker", [], false, null, _ => true, g, s);
        var o = Opt(null, port, gui, seq);
        Assert.Equal((intake, viewer, logs), (o.Port, o.ViewerPort, o.LogPort));
        Assert.DoesNotContain(5341, new[] { o.Port, o.ViewerPort, o.LogPort });
        // Run again without options: the same three.
        var again = Opt(new DeploymentInfo { Mode = "docker", Port = o.Port, GuiPort = o.GuiPort, SeqPort = o.SeqPort, Seq = o.Seq }, null, null, null);
        Assert.Equal((intake, viewer, logs), (again.Port, again.ViewerPort, again.LogPort));
        // The intake moves onto Seq's port: Seq makes way.
        Assert.Equal(3, new[] { Opt(new DeploymentInfo { Mode = "docker", Port = o.Port, GuiPort = o.GuiPort, SeqPort = o.SeqPort }, o.LogPort, null, null) }.SelectMany(x => new[] { x.Port, x.ViewerPort, x.LogPort }).Distinct().Count());
        using var dir = new TempDir();
        Assert.Contains("Seq can't use", Assert.Throws<ArgumentException>(() => Setup.Run(Opt(null, 9000, 9001, 9000) with { Dir = dir.Path })).Message);
        Assert.Empty(Directory.GetFileSystemEntries(dir.Path));
    }

    [Fact]
    public async Task Serve_refuses_a_shared_port_only_when_the_web_viewer_is_on()
    {
        var c = setup.Config with { Port = 8444, GuiPort = 8444 }; // what --gui-port or an edited intake.json does
        var read = false;
        string Read(string f) { read = true; throw new IOException("stop here"); }

        var ex = await Assert.ThrowsAsync<ArgumentException>(() => IntakeServer.RunAsync(c, Read, CancellationToken.None, webGui: true, openBrowser: false));
        Assert.Contains("can't both use port 8444", ex.Message);
        Assert.Contains("--gui-port 8445", ex.Message);
        Assert.False(read); // before any key is read
        await Assert.ThrowsAsync<IOException>(() => IntakeServer.RunAsync(c, Read, CancellationToken.None, webGui: false));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public async Task Intake_and_web_viewer_run_side_by_side()
    {
        using var dir = new TempDir();
        using var a = new TcpListener(IPAddress.Loopback, 0);
        using var b = new TcpListener(IPAddress.Loopback, 0);
        a.Start(); b.Start(); // both held at once, so they differ
        var (port, viewerPort) = (((IPEndPoint)a.LocalEndpoint).Port, ((IPEndPoint)b.LocalEndpoint).Port);
        a.Stop(); b.Stop();
        TestSetup.Run(dir.Path, port, "local");
        using var cts = new CancellationTokenSource();
        var server = IntakeServer.RunAsync(IntakeConfig.Load(new Deployment(dir.Path).IntakeConfig) with { GuiPort = viewerPort, ApiPort = TestSetup.FreePort() }, f => File.ReadAllText(f).Trim(), cts.Token, webGui: true, openBrowser: false);
        using var http = new HttpClient(new HttpClientHandler { ServerCertificateCustomValidationCallback = (_, _, _, _) => true });
        async Task<HttpResponseMessage> Get(string url)
        {
            for (var i = 0; ; i++)
            {
                try { return await http.GetAsync(url); }
                catch (HttpRequestException) when (i < 50 && !server.IsCompleted) { await Task.Delay(200); }
            }
        }
        Assert.Equal("ok", await (await Get($"https://localhost:{port}/api/v1/health")).Content.ReadAsStringAsync());
        using var viewer = await Get($"http://127.0.0.1:{viewerPort}/");
        Assert.NotEqual("ok", await viewer.Content.ReadAsStringAsync());
        Assert.NotEqual(HttpStatusCode.NotFound, viewer.StatusCode);
        await cts.CancelAsync();
        await server;
    }
}
