using System.Net;
using System.Net.Sockets;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Metadata;
using CredRemediation.Gatherer;
using static CredRemediation.Tests.NewAnalyzerTests;

namespace CredRemediation.Tests;

/// <summary>Where credgather looks when no folder is named, on a made-up computer in a temporary folder.</summary>
public class WebSiteTests
{
    private static readonly Serilog.ILogger Log = Serilog.Core.Logger.None;

    private static void Write(string root, string path, string text)
    {
        var file = root + path;
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, text);
    }

    private static string[] Names(string root, IEnumerable<string> found) => found.Select(f => f[Path.GetFullPath(root).Length..].Replace('\\', '/')).Order(StringComparer.Ordinal).ToArray();

    [Fact]
    public void Linux_sites_come_from_the_configuration_of_what_is_installed()
    {
        using var pc = new TempDir();
        Assert.Empty(WebSites.OnLinux(Log, pc.Path)); // nothing there, nothing guessed
        Write(pc.Path, "/etc/systemd/system/ssh.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n");
        Assert.Empty(WebSites.OnLinux(Log, pc.Path)); // no site either

        Write(pc.Path, "/etc/nginx/sites-enabled/shop", "server {\n  root /srv/shop/public;\n  location /x { alias \"/data/my files\"; }\n  root $other;\n  location /y { root /; }\n}");
        Write(pc.Path, "/etc/apache2/sites-available/blog.conf", "Define BLOG /opt/blog\nDocumentRoot \"${BLOG}/web\"\nAlias /d /usr/share/doc\nWSGIScriptAlias / /opt/py/app/wsgi.py\nDocumentRoot /home/someone\n");
        Write(pc.Path, "/etc/systemd/system/api.service", "[Service]\nWorkingDirectory=/opt/api\nEnvironmentFile=-/opt/secrets/api.env\nExecStart=/usr/bin/dotnet /opt/run/Api.dll --urls http://localhost:5000\nEnvironment=\"CATALINA_BASE=/opt/cat\"\n");
        Write(pc.Path, "/etc/supervisor/conf.d/w.conf", "[program:w]\ndirectory=/opt/worker\ncommand=/opt/worker/venv/bin/gunicorn x\n");
        foreach (var d in new[] { "/srv/shop/public", "/data/my files", "/opt/blog/web", "/opt/py/app", "/opt/api", "/opt/run", "/opt/cat", "/opt/worker/venv/bin", "/opt/tomcat9/conf", "/opt/tomcat9/webapps", "/var/www/html", "/home/someone", "/opt/other" })
            Directory.CreateDirectory(pc.Path + d);
        Write(pc.Path, "/opt/secrets/api.env", "DB_PASSWORD=x");
        Write(pc.Path, "/opt/py/app/wsgi.py", "");
        Assert.Equal(["/data/my files", "/etc/apache2", "/etc/nginx", "/etc/supervisor", "/etc/systemd/system", "/opt/api", "/opt/blog", "/opt/cat", "/opt/py/app/wsgi.py", "/opt/run", "/opt/secrets/api.env",
            "/opt/tomcat9/conf", "/opt/tomcat9/webapps", "/opt/worker", "/opt/worker/venv/bin", "/srv/shop", "/var/www"], Names(pc.Path, WebSites.OnLinux(Log, pc.Path)).Where(n => n != "/usr/share/doc"));
    }

    [Fact]
    public void A_program_behind_a_web_port_shows_a_site_started_by_hand()
    {
        using var pc = new TempDir();
        foreach (var d in new[] { "/home/me/app", "/srv/java/base", "/var/lib/postgresql", "/opt/tool" }) Directory.CreateDirectory(pc.Path + d);
        Listeners.Program P(string folder, string command) => new(8080, 1, "/usr/bin/x", folder, command);
        var found = WebSites.OnLinux(Log, pc.Path, [P("/home/me/app", "node server.js"), P("/", "java -Dcatalina.base=/srv/java/base x"), P("/var/lib/postgresql", "db"), P("/home/me", "python /opt/tool/a.py")]);
        Assert.Equal(["/home/me/app", "/opt/tool", "/srv/java/base"], Names(pc.Path, found));
    }

    [Fact]
    public void Bundles_and_servers_on_windows()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var pc = new TempDir();
        var other = pc.Path.Replace('\\', '/') + "/sites/app";
        Write(pc.Path, "/wamp64/bin/apache/apache2.4.62/conf/extra/httpd-vhosts.conf", $"Define INSTALL_DIR \"{pc.Path.Replace('\\', '/')}/wamp64\"\nDocumentRoot \"${{INSTALL_DIR}}/more\"\nDocumentRoot {other}/public\nDocumentRoot C:/Windows\nDocumentRoot C:/\nDocumentRoot \"${{UNKNOWN}}/x\"");
        Write(pc.Path, "/wamp64/bin/mysql/mysql9/my.ini", "[client]\npassword=x");
        Write(pc.Path, "/wamp64/apps/phpmyadmin5.2/config.inc.php", "");
        Write(pc.Path, "/nginx/conf/nginx.conf", "root html;\nroot pages;");
        foreach (var d in new[] { "/wamp64/www", "/wamp64/more", "/wamp64/tmp", "/sites/app/public", "/nginx/html", "/nginx/pages" }) Directory.CreateDirectory(pc.Path + d);
        Assert.Equal(["/nginx/conf", "/nginx/html", "/nginx/pages", "/sites/app", "/wamp64/apps/phpmyadmin5.2/config.inc.php", "/wamp64/bin/apache/apache2.4.62/conf", "/wamp64/bin/mysql/mysql9/my.ini", "/wamp64/more", "/wamp64/www"],
            Names(pc.Path, WebSites.InHomes([pc.Path + "/wamp64", pc.Path + "/nginx", pc.Path + "/xampp"], Log)).Where(n => n != "/nginx"));
        WebSites.OnWindows(Log); // on this computer, whatever it has
    }

    [Theory]
    [InlineData("\"C:\\Apache24\\bin\\httpd.exe\" -k runservice", "C:\\Apache24")]
    [InlineData("D:\\web\\nginx\\nginx.exe", "D:\\web\\nginx")]
    [InlineData("\"C:\\Program Files\\Apache Software Foundation\\Tomcat 10.1\\bin\\Tomcat10.exe\" //RS//Tomcat10", "C:\\Program Files\\Apache Software Foundation\\Tomcat 10.1")]
    [InlineData("C:\\Windows\\System32\\svchost.exe -k x", null)]
    public void A_web_servers_folder_from_its_service(string command, string? home) => Assert.Equal(home, WebSites.HomeOf(command));

    [Fact]
    public void A_program_counts_as_a_site_when_it_has_settings()
    {
        using var dir = new TempDir();
        Assert.Null(WebSites.AppOf(dir.File("Shop.exe")));
        Assert.Null(WebSites.AppOf(null));
        File.WriteAllText(dir.File("appsettings.json"), "{}");
        Assert.Equal(dir.Path, WebSites.AppOf(dir.File("Shop.exe")));
    }

    [Fact]
    public void The_systems_table_tells_who_listens()
    {
        const string table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 4242 1 0\n   1: 0100007F:0050 0100007F:9999 01 00000000:00000000 00:00000000 00000000  1000        0 4243 1 0\n";
        Assert.Equal([("127.0.0.1", 8080, "4242")], Listeners.Parse(table));
        const string six = "  sl  local_address rem_address\n   0: 00000000000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 0:0 00:0 0 0 0 77 1 0\n   1: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0:0 00:0 0 0 0 78 1 0\n";
        Assert.Equal([("::1", 443, "77"), ("::", 80, "78")], Listeners.Parse(six));
        Assert.True(Listeners.IsWebPort(443) && Listeners.IsWebPort(8080) && !Listeners.IsWebPort(22) && !Listeners.IsWebPort(5432));

        using var mine = new TcpListener(IPAddress.Loopback, 0);
        mine.Start();
        var port = ((IPEndPoint)mine.LocalEndpoint).Port;
        if (OperatingSystem.IsMacOS()) return;
        var me = Assert.Single(Listeners.All(), p => p.Port == port);
        Assert.Equal((Environment.ProcessId, Environment.ProcessPath), (me.Id, me.File));
        Assert.Equal("127.0.0.1", me.Address);
        Listeners.OnWebPorts();
    }

    [Fact]
    public void Settings_in_the_code_of_a_site()
    {
        var wp = In("wp-config.php", "<?php\ndefine( 'DB_NAME', 'blog' );\ndefine( 'DB_USER', 'wp' );\ndefine( 'DB_PASSWORD', 'Fake\\'Pw1' );\ndefine( 'DB_HOST', 'db1.example.test:3307' );\ndefine('AUTH_KEY', 'put your unique phrase here');\ndefine('NONCE_SALT', getenv('X'));\n");
        var f = Assert.Single(wp);
        Assert.Equal(("DB_PASSWORD", "Fake'Pw1", "wp", "db1.example.test", 3307, "4"), (f.Name, f.Value, f.Endpoint!.Login, f.Endpoint.Host, f.Endpoint.Port, f.Metadata["line"]));
        var laravel = In("database.php", "<?php return ['a' => ['username' => 'one', 'password' => 'FakePw2'], 'b' => ['username' => 'two', 'password' => 'FakePw3'], 'c' => ['password' => env('DB_PASSWORD', '')]];");
        Assert.Equal([("FakePw2", "one"), ("FakePw3", "two")], laravel.Select(x => (x.Value!, x.Endpoint!.Login!)));
        Assert.Equal("FakePw4", One("settings.py", "DATABASES = {'default': {'USER': 'app', 'PASSWORD': 'FakePw4', 'HOST': 'pg1'}}").Value);
        Assert.Equal("FakePw5", One("config.inc.php", "<?php $cfg['Servers'][$i]['password'] = 'FakePw5';").Value);
        Assert.Equal("FakePw6", One("db.config.js", "module.exports = { password: \"FakePw6\" }").Value);
        Assert.Empty(In("LoginController.php", "<?php $rules = ['password' => 'required|min:8']; $labels = ['password' => 'Password', 'pwd' => 'Enter your password']; $password = \"$input\"; $password = $_POST['password'];"));
        Assert.Equal(("FakePw7", CredRemediation.Core.Models.Confidence.Low), One("view.js", "x = { password: 'FakePw7' }") is var guess ? (guess.Value, guess.Confidence) : default); // ordinary code: only its name says so
        Assert.Empty(In(Path.Combine("vendor", "test.php"), "<?php $password = 'FakePw8';"));
        Assert.Empty(In("getty.service", "[Service]\nImportCredential=agetty.*\nLoadCredential=db.password\n"));
        Assert.Equal("FakePw9", One(Path.Combine("sysconfig", "myapp"), "DB_PASSWORD=FakePw9").Value);
    }

    [Fact]
    public async Task Empty_files_are_not_opened_and_names_that_differ_in_case_are_two_files_on_linux()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("a.env"), "");
        File.WriteAllText(dir.File("App.env"), "API_SECRET=FakePw1");
        if (!OperatingSystem.IsWindows())
        {
            File.WriteAllText(dir.File("app.env"), "API_SECRET=FakePw2");
            using var p = System.Diagnostics.Process.Start("mkfifo", dir.File("pipe.log")); // opening it would wait forever
            p.WaitForExit();
        }
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off }).WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(OperatingSystem.IsWindows() ? 1 : 2, b.Findings.Count);
        Assert.Empty(b.Errors);
    }

    [Fact]
    public void Less_common_forms_of_settings_and_addresses()
    {
        Assert.Equal("FakePw1", One("web.config", "<configuration><applicationSettings><App.Settings><setting name=\"DbPassword\" serializeAs=\"String\"><value>FakePw1</value></setting><setting name=\"x\"/></App.Settings></applicationSettings></configuration>").Value);
        Assert.Contains(In("applicationHost.config", "<configuration><applicationPools><add name=\"a\"><processModel userName=\"u\" password=\"[enc:IISWASOnlyAesProvider:abc:enc]\" /></add></applicationPools></configuration>"),
            f => f.Kind == CredRemediation.Core.Models.CredentialKind.ProtectedConfigSection && f.Metadata["provider"] == "IISWASOnlyAesProvider");
        Assert.Equal("FakePw2", One("broken.yaml", "a: [\n\"password\": FakePw2\n").Value);

        var six = CredRemediation.Core.Detection.ConnectionStringParser.Parse("postgres://app:Fake%40Pw@[fd00::1]:6543/shop?ssl=true")!;
        Assert.Equal(("app", "Fake@Pw", "fd00::1", 6543, "shop", "postgres"), (six.UserName, six.Password, six.Server, six.Port, six.Database, six.Service));
        foreach (var (uri, service) in new[] { ("mongodb+srv", "mongodb"), ("mysql", "mysql"), ("rediss", "redis"), ("amqps", "amqp"), ("mssql", "sqlserver"), ("ftp", "ftp"), ("sftp", "sftp"), ("ssh", "ssh"), ("ldap", "ldap"), ("ldaps", "ldaps"), ("smtps", "smtp"), ("http", "http"), ("https", "https"), ("nats", "nats") })
        {
            Assert.True(CredRemediation.Core.Detection.UriCredentialParser.TryParse($"{uri}://u:p@h1:99,h2:99/x", out var c), uri);
            Assert.Equal((service, "h1", 99), (c.Service, c.Host, c.Port));
        }
        foreach (var none in new[] { "http://u@h/", "http://u:@h/", "http://h/", "http://u:p@/x" }) Assert.False(CredRemediation.Core.Detection.UriCredentialParser.TryParse(none, out _), none);
    }

    [Fact]
    public async Task Every_common_encoding_is_read()
    {
        using var dir = new TempDir();
        const string text = "DB_PASSWORD=FakeP\u00e4ss1\nNOTE=just some more ordinary text here\n";
        System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);
        var all = new (string Name, byte[] Bytes)[]
        {
            ("utf32le", new System.Text.UTF32Encoding(false, false).GetBytes(text)), ("utf32be", new System.Text.UTF32Encoding(true, false).GetBytes(text)),
            ("utf32bom", [.. new System.Text.UTF32Encoding(false, true).GetPreamble(), .. new System.Text.UTF32Encoding(false, true).GetBytes(text)]),
            ("utf16be", new System.Text.UnicodeEncoding(true, false).GetBytes(text)), ("utf16le", new System.Text.UnicodeEncoding(false, false).GetBytes(text)),
            ("utf8bom", [.. System.Text.Encoding.UTF8.GetPreamble(), .. System.Text.Encoding.UTF8.GetBytes(text)]),
            ("dos850", System.Text.Encoding.GetEncoding(850).GetBytes("# charset=ibm850\n" + text)),
            ("wrongname", System.Text.Encoding.Latin1.GetBytes("# charset=no-such-thing\n" + text)),
        };
        foreach (var (name, bytes) in all) File.WriteAllBytes(dir.File(name + ".env"), bytes);
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        foreach (var (name, _) in all)
            Assert.Equal(name + " FakeP\u00e4ss1", name + " " + b.Findings.FirstOrDefault(f => Path.GetFileName(f.FilePath) == name + ".env")?.Value);
    }
}
