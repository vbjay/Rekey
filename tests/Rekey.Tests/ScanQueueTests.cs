using System.Collections.Concurrent;
using System.Xml.Linq;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Tests;

public class ScanQueueTests
{
    private static async Task<GatherBundle> ScanAsync(AnalyzerRegistry with, params string[] roots) =>
        await new ConfigScanner(with).ScanAsync(new ScanOptions { Roots = [.. roots], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });

    private static string Write(TempDir dir, string name, string content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(dir.File(name))!);
        File.WriteAllText(dir.File(name), content);
        return Path.GetFullPath(dir.File(name));
    }

    /// <summary>Runs beside the others, so it gets every text file that is read, as often as it is read. Lines "see x" in a .see file name others.</summary>
    private sealed class Reader : IFileAnalyzer
    {
        public ConcurrentBag<string> Read { get; } = [];
        public string Name => "reader";
        public bool RunsAlongside => true;
        public bool CanAnalyze(string filePath) => true;
        public IEnumerable<Finding> Analyze(FileAnalysisContext context)
        {
            Read.Add(Path.GetFileName(context.FilePath));
            if (context.FilePath.EndsWith(".see", StringComparison.Ordinal))
                foreach (var line in context.Content.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) context.ScanToo(line);
            return [];
        }
    }

    private const string Shared = "<connectionStrings><add name=\"Main\" connectionString=\"Server=sql1;Database=d;User Id=app;Password=FakePw1\" /></connectionStrings>";

    [Fact]
    public async Task A_file_that_many_name_is_read_once()
    {
        using var dir = new TempDir();
        var shared = Write(dir, "shared/db.settings", Shared);
        foreach (var site in new[] { "a", "b", "c" }) Write(dir, $"sites/{site}/web.config", "<configuration><connectionStrings configSource=\"../../shared/db.settings\" /></configuration>");
        var reader = new Reader();
        var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), dir.File("sites"), dir.File("shared"));
        Assert.Equal(["db.settings", "web.config", "web.config", "web.config"], reader.Read.Order());
        var f = Assert.Single(b.Findings);
        Assert.Equal((shared, "web.config", "FakePw1"), (f.FilePath, f.Analyzer, f.Value));
        Assert.EndsWith("web.config", f.Metadata[FindingKeys.LinkedFrom]);
        Assert.Single(b.Files, x => x.Path == shared);
        Assert.Empty(b.Errors);
    }

    /// <summary>It is first read for its own name. The web.config that names it then only says where it is used.</summary>
    [Fact]
    public async Task It_says_who_names_a_file_that_was_read_before()
    {
        using var dir = new TempDir();
        Write(dir, "1/web.db.config", Shared);
        var site = Write(dir, "2/web.config", "<configuration><connectionStrings configSource=\"../1/web.db.config\" /></configuration>");
        var reader = new Reader();
        var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), dir.File("1"), dir.File("2"));
        Assert.Equal(2, reader.Read.Count);
        Assert.Equal(site, Assert.Single(b.Findings).Metadata[FindingKeys.LinkedFrom]);
    }

    [Fact]
    public async Task A_machine_key_counts_when_its_file_was_read_before()
    {
        using var dir = new TempDir();
        var key = Write(dir, "1/web.keys.config", $"<machineKey validationKey=\"{new string('A', 128)}\" decryptionKey=\"{new string('B', 64)}\" />");
        Write(dir, "2/web.config", "<configuration><system.web><machineKey configSource=\"../1/web.keys.config\" /></system.web></configuration>");
        var b = await ScanAsync(TestHelpers.Analyzers(), dir.File("1"), dir.File("2"));
        Assert.Equal(new SiteKey(SiteKey.Set, key), Assert.Single(SiteMachineKeys.Read(b.Metadata!.ToJsonString())).ValidationKey);
    }

    /// <summary>Another analyzer had it for its name. The one that the file is meant for still gets it, and nobody else twice.</summary>
    [Fact]
    public async Task The_analyzer_that_a_file_is_for_always_gets_it()
    {
        using var dir = new TempDir();
        Write(dir, "1/appsettings.json", Shared);
        Write(dir, "2/web.config", "<configuration><connectionStrings configSource=\"../1/appsettings.json\" /></configuration>");
        var reader = new Reader();
        var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), dir.File("1"), dir.File("2"));
        Assert.Equal("FakePw1", Assert.Single(b.Findings, f => f.Analyzer == "web.config").Value);
        Assert.Equal(2, reader.Read.Count);
    }

    [Fact]
    public async Task A_broken_linked_file_does_not_cost_the_others()
    {
        using var dir = new TempDir();
        var broken = Write(dir, "site/db.config", "<connectionStrings><add");
        var gone = Path.GetFullPath(dir.File("site/gone.config"));
        Write(dir, "site/web.config", "<configuration><connectionStrings configSource=\"db.config\" /><appSettings file=\"gone.config\"><add key=\"ApiKey\" value=\"own-key-123456789\" /></appSettings></configuration>");
        var b = await ScanAsync(TestHelpers.Analyzers(), dir.File("site"));
        Assert.Contains(b.Findings, f => f.Value == "own-key-123456789");
        Assert.Equal(new[] { broken, gone }.Order(), b.Errors.Select(e => e.Path).Order());
    }

    [Fact]
    public async Task A_named_folder_is_scanned_once_with_all_below_it()
    {
        using var dir = new TempDir();
        Write(dir, "start/a.see", "../other\n../other\n../other/deep\n../start\n.\n");
        Write(dir, "start/b.txt", "../other");
        Write(dir, "other/one.txt", "nothing");
        Write(dir, "other/deep/two.see", "../../third\n../../start/b.txt");
        Write(dir, "third/three.txt", "nothing");
        var reader = new Reader();
        var b = await ScanAsync(new AnalyzerRegistry().Register(reader), dir.File("start"));
        Assert.Equal(["a.see", "b.txt", "one.txt", "three.txt", "two.see"], reader.Read.Order());
        Assert.Equal([dir.File("start"), Path.GetFullPath(dir.File("other")), Path.GetFullPath(dir.File("third"))], b.Roots);
    }

    /// <summary>The scan leaves such a folder out, unless someone means exactly that one.</summary>
    [Fact]
    public async Task A_named_folder_inside_one_that_is_left_out_is_scanned()
    {
        using var dir = new TempDir();
        Write(dir, "start/a.see", "packages/mine");
        Write(dir, "start/packages/mine/one.txt", "nothing");
        Write(dir, "start/packages/other/two.txt", "nothing");
        var reader = new Reader();
        await ScanAsync(new AnalyzerRegistry().Register(reader), dir.File("start"));
        Assert.Equal(["a.see", "one.txt"], reader.Read.Order());
    }

    [Fact]
    public async Task A_folder_that_is_too_wide_is_not_scanned()
    {
        using var dir = new TempDir();
        var wide = OperatingSystem.IsWindows() ? Environment.GetFolderPath(Environment.SpecialFolder.Windows) : "/usr";
        Write(dir, "a.see", wide);
        var b = await ScanAsync(new AnalyzerRegistry().Register(new Reader()), dir.Path);
        Assert.Equal(wide, Assert.Single(b.Errors).Path);
        Assert.Equal([dir.Path], b.Roots);
    }

    [Theory]
    [InlineData("/", true)]
    [InlineData("/mnt/c", true)]
    [InlineData(@"C:\", true)]
    [InlineData(@"C:\Users", true)]
    [InlineData("/mnt/c/Users/sam/", true)]
    [InlineData(@"C:\Windows\System32", true)]
    [InlineData("/home/sam", true)]
    [InlineData("/home/sam/site", false)]
    [InlineData(@"D:\sites\shop", false)]
    [InlineData("/var/www", false)]
    public void Knows_which_folders_are_too_wide(string path, bool wide) => Assert.Equal(wide, WideFolders.Has(path));

    private static void Link(TempDir dir, string link, string target, bool folder = true)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(dir.File(link))!);
        if (folder) Directory.CreateSymbolicLink(dir.File(link), target);
        else File.CreateSymbolicLink(dir.File(link), target);
    }

    /// <summary>Windows only lets administrators make links, so these run on Linux.</summary>
    [Fact]
    public async Task A_linked_folder_is_scanned_once_by_its_real_place()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        var secret = Write(dir, "shared/config/.env", "DB_PASSWORD=FakeSharedPw1");
        Write(dir, "site/index.txt", "nothing");
        Link(dir, "site/config", "../shared/config");
        Link(dir, "site/again", dir.File("shared/config"));
        Link(dir, "shared/config/loop", dir.File("site"));
        Link(dir, "shared/config/self", ".");
        var reader = new Reader();
        var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), dir.File("site"));
        var f = Assert.Single(b.Findings);
        Assert.Equal(secret, f.FilePath);
        Assert.Contains(f.Metadata[FindingKeys.LinkedFrom], new[] { dir.File("site/config"), dir.File("site/again") });
        Assert.Equal([".env", "index.txt"], reader.Read.Order());
        Assert.Equal([dir.File("site"), dir.File("shared/config")], b.Roots);
        Assert.Empty(b.Errors);
    }

    /// <summary>As Kubernetes mounts its settings: every file is a link through a link to a folder.</summary>
    [Fact]
    public async Task A_linked_file_is_read_once_by_its_real_place()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        var secret = Write(dir, "app/..2024/app.env", "DB_PASSWORD=FakeKubePw1");
        Link(dir, "app/..data", "..2024");
        Link(dir, "app/app.env", "..data/app.env", folder: false);
        var reader = new Reader();
        var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), dir.File("app"));
        Assert.Equal((secret, dir.File("app/app.env")), (Assert.Single(b.Findings).FilePath, b.Findings[0].Metadata[FindingKeys.LinkedFrom]));
        Assert.Single(reader.Read);
    }

    /// <summary>The name of the file says nothing. By that of the link it is known what it is, and a program reads it there too.</summary>
    [Fact]
    public async Task A_link_with_a_better_name_is_read_under_that()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        Write(dir, "site/data/production", "db.example.test:5432:shop:app:FakePgPw1\n");
        Link(dir, "site/.pgpass", "data/production", folder: false);
        var reader = new Reader();
        var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), dir.File("site"));
        Assert.Equal((dir.File("site/.pgpass"), "FakePgPw1"), (Assert.Single(b.Findings).FilePath, b.Findings[0].Value));
        Assert.Single(reader.Read);
    }

    [Fact]
    public async Task Links_that_lead_too_far_or_nowhere_are_only_counted()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        Write(dir, "site/node_modules/x/.env", "DB_PASSWORD=FakeModulePw1");
        Link(dir, "site/wide", "/usr");
        Link(dir, "site/gone", "nowhere");
        Link(dir, "site/round", "round2");
        Link(dir, "site/round2", "round");
        Link(dir, "site/module", "node_modules/x");
        var b = await ScanAsync(TestHelpers.Analyzers(), dir.File("site"));
        Assert.Empty(b.Findings);
        Assert.Empty(b.Errors);
        Assert.Equal([dir.File("site")], b.Roots);
        var why = b.Metadata!["skipped"]!["kinds"]!.AsArray().ToDictionary(k => (string)k!["why"]! + "|" + (string)k["what"]!, k => (long)k!["count"]!);
        Assert.Equal(1, why[SkippedFiles.LinkWide + "|folder"]);
        Assert.Equal(1, why[SkippedFiles.LinkLeftOut + "|folder"]);
        Assert.Equal(3, why[SkippedFiles.LinkBroken + "|link"]);
    }

    [Fact]
    public async Task Links_are_not_followed_when_that_is_off()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        Write(dir, "shared/.env", "DB_PASSWORD=FakeSharedPw1");
        Link(dir, "site/config", dir.File("shared"));
        Link(dir, "site/.env", dir.File("shared/.env"), folder: false);
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.File("site")], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, FollowLinkedFiles = false });
        Assert.Empty(b.Findings);
        Assert.Equal(2, (long)b.Metadata!["skipped"]!["total"]!);
    }

    /// <summary>The newest release is behind a link, and its secrets are kept beside that link.</summary>
    [Fact]
    public async Task A_path_is_also_tried_from_where_the_link_is()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        Write(dir, "releases/5/web.config", "<configuration><appSettings file=\"../secrets.config\" /></configuration>");
        Write(dir, "shop/secrets.config", "<appSettings><add key=\"ApiKey\" value=\"beside-key-123456789\" /></appSettings>");
        Link(dir, "shop/current", "../releases/5");
        var b = await ScanAsync(TestHelpers.Analyzers(), dir.File("shop/current"));
        Assert.Equal(("beside-key-123456789", dir.File("shop/secrets.config")), (Assert.Single(b.Findings).Value, b.Findings[0].FilePath));
        Assert.Empty(b.Errors);
        // And from where the file really is, as the system itself goes.
        Write(dir, "shop/secrets.config", "<appSettings />");
        File.Delete(dir.File("shop/secrets.config"));
        Write(dir, "releases/secrets.config", "<appSettings><add key=\"ApiKey\" value=\"real-key-123456789\" /></appSettings>");
        Assert.Equal("real-key-123456789", Assert.Single((await ScanAsync(TestHelpers.Analyzers(), dir.File("shop/current"))).Findings).Value);
    }

    /// <summary>Tomorrow it leads to another release. The findings have to be at the same place then, or a new password there isn't seen as a new one.</summary>
    [Fact]
    public async Task A_folder_that_is_named_keeps_its_name_and_is_read_once()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        Write(dir, "releases/5/app/web.config", "<configuration><connectionStrings configSource=\"db.config\" /></configuration>");
        Write(dir, "releases/5/app/db.config", Shared);
        Link(dir, "shop/current", "../releases/5");
        var iis = Write(dir, "iis/applicationHost.config", $"<configuration><virtualDirectory path=\"/\" physicalPath=\"{dir.File("shop/current")}\" /></configuration>");
        var reader = new Reader();
        foreach (var roots in new[] { new[] { dir.File("shop/current"), dir.File("releases") }, [dir.File("shop/current"), iis], [iis] })
        {
            reader.Read.Clear();
            var b = await ScanAsync(TestHelpers.Analyzers().Register(reader), roots);
            Assert.Equal((dir.File("shop/current/app/db.config"), dir.File("shop/current/app/web.config")), (Assert.Single(b.Findings).FilePath, b.Findings[0].Metadata[FindingKeys.LinkedFrom]));
            Assert.Equal(["db.config", "web.config"], reader.Read.Where(f => f != "applicationHost.config").Order());
        }
    }

    [Fact]
    public void Real_paths_go_through_every_link()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        Write(dir, "a/b/c.txt", "x");
        Link(dir, "l1", "a");
        Link(dir, "a/l2", "../l1/b");
        Assert.Equal(dir.File("a/b/c.txt"), RealPath.Of(dir.File("l1/l2/c.txt")));
        Assert.Equal(dir.File("a/b/gone/x"), RealPath.Of(dir.File("l1/l2/gone/x")));
        Link(dir, "r1", "r2");
        Link(dir, "r2", "r1");
        Assert.Null(RealPath.Of(dir.File("r1/x")));
    }

    /// <summary>What .NET says about a drive that is mounted in a folder, and about a junction.</summary>
    [Fact]
    public void A_mounted_drive_is_not_a_link()
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.NotNull(RealPath.VolumeOf(@"Volume{12345678-0000-0000-0000-100000000000}\"));
        Assert.NotNull(RealPath.VolumeOf(@"\\?\Volume{12345678-0000-0000-0000-100000000000}\"));
        Assert.Null(RealPath.VolumeOf(@"D:\Volume{1}"));
    }

    /// <summary>Each virtual directory of a site can be anywhere. The same folder is often used by several.</summary>
    [Fact]
    public async Task IIS_sites_and_virtual_directories_are_scanned()
    {
        using var dir = new TempDir();
        foreach (var d in new[] { "shop", "uploads", "api" }) Write(dir, $"{d}/web.config", $"<configuration><appSettings><add key=\"ApiKey\" value=\"{d}-key-123456789\" /></appSettings></configuration>");
        string Folder(string path, string folder) => $"<virtualDirectory path=\"{path}\" physicalPath=\"{dir.File(folder)}\" />";
        var iis = Write(dir, "iis/applicationHost.config", $"""
            <configuration><system.applicationHost><sites><site name="Shop">
              <application path="/">{Folder("/", "shop")}{Folder("/files", "uploads")}</application>
              <application path="/api">{Folder("/", "api")}{Folder("/files", "uploads")}{Folder("/gone", "gone")}<virtualDirectory path="/nas" physicalPath="\\nas.example\web" /></application>
            </site></sites></system.applicationHost></configuration>
            """);
        var b = await ScanAsync(TestHelpers.Analyzers(), iis);
        Assert.Equal(["api-key-123456789", "shop-key-123456789", "uploads-key-123456789"], b.Findings.Select(f => f.Value).Order());
        Assert.Equal(3, b.Roots.Count - 1);
        Assert.Empty(b.Errors);

        var off = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [iis], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, FollowLinkedFiles = false });
        Assert.Empty(off.Findings);
    }

    [Fact]
    public void IIS_paths_are_translated_for_WSL()
    {
        if (OperatingSystem.IsWindows()) return;
        var doc = XDocument.Parse("""<x><virtualDirectory physicalPath="%SystemDrive%\inetpub\wwwroot" /><virtualDirectory physicalPath="D:\sites\shop" /><virtualDirectory physicalPath="d:\Sites\shop" /><virtualDirectory physicalPath="\\nas\web" /></x>""");
        Assert.Equal(["/mnt/c/inetpub/wwwroot", "/mnt/d/sites/shop"], IisSites.FoldersHere(doc));
    }

    /// <summary>They turn up in a scanned folder, such as a server that somebody unpacked somewhere. {0} is the folder of this test.</summary>
    [Theory]
    [InlineData("nginx/conf/nginx.conf", "http {\n server {\n  root {0}/site/public;\n }\n}")]
    [InlineData("nginx/conf/nginx.conf", "http {\n include ../../more/*.conf;\n}", "more/shop.conf", "server { root {0}/site; }")]
    [InlineData("nginx/conf/nginx.conf", "server {\n location / { root ../site; }\n}")]
    [InlineData("apache/conf/httpd.conf", "Define SRV \"{0}\"\nServerRoot \"${SRV}/apache\"\nDocumentRoot \"${SRV}/site/web\"\n")]
    [InlineData("apache/conf/httpd.conf", "ServerRoot \"{0}/apache\"\nInclude ../more/vhosts.conf\n", "more/vhosts.conf", "<VirtualHost *:80>\n DocumentRoot {0}/site\n</VirtualHost>")]
    [InlineData("caddy/Caddyfile", "shop.example {\n root * {0}/site\n file_server\n}")]
    [InlineData("tomcat/conf/server.xml", "<Server><Service><Engine><Host name=\"localhost\" appBase=\"{0}/site\" /></Engine></Service></Server>")]
    [InlineData("tomcat/conf/server.xml", "<Server><Service><Engine><Host name=\"localhost\" appBase=\"webapps\"><Context path=\"/shop\" docBase=\"{0}/site\" /></Host></Engine></Service></Server>")]
    [InlineData("tomcat/conf/Catalina/localhost/shop.xml", "<Context docBase=\"${catalina.base}/../site\" />")]
    public async Task Sites_of_other_web_servers_are_scanned(string file, string content, string? other = null, string otherContent = "")
    {
        using var dir = new TempDir();
        string Filled(string text) => text.Replace("{0}", dir.Path.Replace('\\', '/'));
        Write(dir, "site/.env", "DB_PASSWORD=FakeSitePw1");
        Write(dir, file, Filled(content));
        if (other is not null) Write(dir, other, Filled(otherContent));
        var b = await ScanAsync(TestHelpers.Analyzers(), dir.File(file.Split('/')[0]));
        Assert.Single(b.Findings, f => f.Value == "FakeSitePw1");
        Assert.Empty(b.Errors);
    }

    [Fact]
    public async Task Keys_and_password_files_of_a_web_server_are_read()
    {
        using var dir = new TempDir();
        Write(dir, "private/.htpasswd", "admin:$apr1$FakeSalt$FakeHash\n");
        var key = Write(dir, "private/shop.key", $"-----BEGIN PRIVATE KEY-----\n{Convert.ToBase64String(Enumerable.Range(0, 120).Select(i => (byte)(i * 37)).ToArray())}\n-----END PRIVATE KEY-----\n");
        var conf = Write(dir, "etc/shop.conf", "server {\n  ssl_certificate_key ../private/shop.key;\n  auth_basic_user_file ../private/.htpasswd;\n}\n");
        var b = await ScanAsync(TestHelpers.Analyzers(), dir.File("etc"));
        Assert.Equal(CredentialKind.PrivateKey, Assert.Single(b.Findings, f => f.FilePath == key).Kind);
        Assert.Contains(b.Findings, f => f.Value == "$apr1$FakeSalt$FakeHash");
        Assert.All(b.Findings, f => Assert.Equal(conf, f.Metadata[FindingKeys.LinkedFrom]));
    }

    [Fact]
    public async Task A_conf_of_another_program_adds_no_folders()
    {
        using var dir = new TempDir();
        Write(dir, "data/.env", "DB_PASSWORD=FakeSitePw1");
        Write(dir, "etc/other.conf", $"root {dir.Path}/data\ndirectory = {dir.Path}/data\n");
        Assert.Equal([dir.File("etc")], (await ScanAsync(TestHelpers.Analyzers(), dir.File("etc"))).Roots);
    }

    [Fact]
    public async Task What_an_archive_names_is_not_scanned()
    {
        using var dir = new TempDir();
        Write(dir, "out/one.txt", "nothing");
        Directory.CreateDirectory(dir.File("in"));
        using (var zip = System.IO.Compression.ZipFile.Open(dir.File("in/a.zip"), System.IO.Compression.ZipArchiveMode.Create))
        using (var w = new StreamWriter(zip.CreateEntry("a.see").Open())) w.Write(dir.File("out"));
        var reader = new Reader();
        await ScanAsync(new AnalyzerRegistry().Register(reader), dir.File("in"));
        Assert.Equal(["a.see"], reader.Read);
    }

    [Fact]
    public void Files_can_be_added_from_many_threads()
    {
        var queue = new ScanQueue();
        Parallel.For(0, 10_000, i => queue.AddNamed($"/nowhere/{i % 100}", "/nowhere/from", null));
        var n = 0;
        while (queue.NextFile() is { } file) if (!file.Again) n++;
        Assert.Equal(100, n);
        Assert.False(queue.Full);
    }
}
