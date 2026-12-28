using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Gatherer;
using CredRemediation.Store;

namespace CredRemediation.Tests;

/// <summary>
/// Paths come from Windows, from WSL and from Linux. Only a drive letter is translated; every other Linux path has to come out exactly as it went in.
/// </summary>
public class PathTranslationTests
{
    // ---------------------------------------------------------------- as Windows writes them

    [Theory]
    [InlineData(@"C:\Windows\SomeCompanyConfig", "/mnt/c/Windows/SomeCompanyConfig")]
    [InlineData(@"e:\Apps\", "/mnt/e/Apps")]
    [InlineData(@"E:\", "/mnt/e")]
    [InlineData("E:/Apps/web.config", "/mnt/e/Apps/web.config")]
    [InlineData(@"C:\a/b\\c", "/mnt/c/a/b/c")]
    [InlineData(@"C:\Program Files (x86)\Ünï\a.b", "/mnt/c/Program Files (x86)/Ünï/a.b")]
    [InlineData(@"C:\mnt\d\x", "/mnt/c/mnt/d/x")]
    [InlineData(@"C:\var\somefold", "/mnt/c/var/somefold")] // never /var/somefold
    [InlineData(@"\\?\D:\Long\x", "/mnt/d/Long/x")]
    [InlineData(@"\\files01\Web\app.json", "//files01/Web/app.json")]
    [InlineData(@"\\?\UNC\files01\Web", "//files01/Web")]
    [InlineData(@"\\wsl.localhost\Ubuntu\srv\App", "/srv/App")]
    [InlineData(@"\\WSL$\Ubuntu\srv\App", "/srv/App")]
    [InlineData(@"\\wsl$\Ubuntu\mnt\c\App", "/mnt/c/App")]
    public void From_Windows(string windows, string posix) => Assert.Equal(posix, PathKey.Posix(windows));

    // ---------------------------------------------------------------- as Linux writes them

    public static TheoryData<string> LinuxPaths =>
    [
        "/", "/srv", "/var/somefold", "/etc/nginx/nginx.conf", "/home/Someone/.config/App", "/opt/App/appsettings.json", "/c/Windows", "/C/Windows", "/windows/System32",
        "/mnt", "/mnt/data/config", "/mnt/cd/x", "/mnt/c1/x", "/mnt/C/x", "/MNT/c/x", "/media/c/x", "/srv/mnt/c/x", "/cygdrive/c/x", // look like a drive and aren't one
        @"/srv/odd\name.json", @"/srv/C:\Windows\x", "/srv/c:/x", "/c:/x", "/srv/a:b", "/srv/with space/x", "/srv/ünï/日本", "/srv/%HOME%/$x/~", "/srv/.hidden", "/srv/a..b", "/srv/http://x",
    ];

    [Theory]
    [MemberData(nameof(LinuxPaths))]
    public void A_Linux_path_stays_as_it_is_and_is_nothing_on_Windows(string path)
    {
        Assert.Equal(path.Replace("//", "/"), PathKey.Posix(path).Replace("//", "/"));
        Assert.Equal(PathKey.Posix(path), PathKey.Of(path)); // case counts
        Assert.Null(ExtraFolders.On(path, windows: true));
        Assert.Equal(path, ExtraFolders.Shown(path));
    }

    [Theory]
    [MemberData(nameof(LinuxPaths))]
    public void A_Linux_folder_in_the_list_is_scanned_under_that_very_name_on_Linux(string path)
    {
        var kept = Assert.Single(ExtraFolders.Parse(path));
        Assert.Equal(PathKey.Posix(path), kept);
        Assert.Equal(kept, ExtraFolders.On(kept, windows: false));
    }

    [Theory]
    [InlineData("/mnt/c", @"C:\")]
    [InlineData("/mnt/c/", @"C:\")]
    [InlineData("/mnt/e/Apps", @"E:\Apps")]
    [InlineData("/mnt/c/mnt/d/x", @"C:\mnt\d\x")]
    [InlineData("/mnt/c/srv/App", @"C:\srv\App")]
    public void A_drive_as_WSL_sees_it(string wsl, string windows)
    {
        var kept = Assert.Single(ExtraFolders.Parse(wsl));
        Assert.Equal(windows, ExtraFolders.On(kept, windows: true));
        Assert.Equal(kept, ExtraFolders.On(kept, windows: false));
        Assert.Equal(kept, PathKey.Posix(windows)); // there and back
    }

    [Theory]
    [InlineData(@"\srv\config")] // on Windows: on whichever drive is current. Not the Linux folder /srv/config
    [InlineData(@"\\files01\x")]
    [InlineData(@"\\?\UNC\files01\x")]
    [InlineData(@"\\.\C:\x")]
    [InlineData("srv/config")]
    [InlineData("./config")]
    [InlineData("~/config")]
    [InlineData("$HOME/config")]
    [InlineData("/srv/../etc")]
    [InlineData("/srv/*/config")]
    [InlineData("/proc")]
    [InlineData("/proc/1/environ")]
    [InlineData("/sys/kernel")]
    [InlineData("/dev")]
    [InlineData("/run/secrets")]
    public void Not_taken_as_a_folder(string typed)
    {
        Assert.Contains("Nothing was changed", Assert.Throws<ArgumentException>(() => ExtraFolders.Parse(typed)).Message);
        if (typed[0] == '/') Assert.Null(ExtraFolders.On(typed, windows: false)); // nor from a config made some other way
    }

    [Fact]
    public void Folders_that_only_start_alike_are_fine() => Assert.Equal(["/process/a", "/device", "/system", "/runtime"], ExtraFolders.Parse("/process/a\n/device\n/system\n/runtime"));

    // ---------------------------------------------------------------- comparing

    [Theory]
    [InlineData(@"C:\Site\Web.config", "/mnt/c/site/web.config", true)]
    [InlineData("/mnt/c/Site/Web.config", "/mnt/c/site/web.config", true)] // a Windows disk
    [InlineData(@"\\wsl$\Ubuntu\srv\App", "/srv/App", true)]
    [InlineData(@"\\Files01\Web", @"\\files01\web", true)]
    [InlineData("/srv//App/", "/srv/App", true)]
    [InlineData("/srv/App", "/srv/app", false)]
    [InlineData("/mnt/data/App", "/mnt/data/app", false)]
    [InlineData("/mnt/C/x", "/mnt/c/x", false)]
    [InlineData(@"\\wsl$\Ubuntu\srv\App", "/srv/app", false)]
    [InlineData(@"C:\var\x", "/var/x", false)]
    [InlineData("/c:/x", @"C:\x", false)]
    [InlineData(@"/srv/a\b", "/srv/a/b", false)]
    [InlineData("/srv/a ", "/srv/a", false)]
    public void Two_paths_are_one_file_or_not(string a, string b, bool same)
    {
        Assert.Equal(same, PathKey.Of(a) == PathKey.Of(b));
        Assert.Equal(same, PathKey.Of(b) == PathKey.Of(a));
    }

    private static GatherBundle B(int day, params (string Path, string Value)[] found) => new()
    {
        Host = new() { MachineName = "LNX01" }, GatheredAtUtc = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero).AddDays(day),
        Files = [.. found.Select(f => new ScannedFile { Path = f.Path, Analyzer = "test" })],
        Findings = [.. found.Select(f => new Finding { Analyzer = "test", FilePath = f.Path, Location = "Smtp:Password", Name = "Password", Kind = CredentialKind.Password, Value = f.Value })],
    };

    [Theory]
    [InlineData("/srv/App.json", "/srv/app.json")]
    [InlineData("/mnt/data/App/a.json", "/mnt/data/app/a.json")]
    [InlineData(@"C:\var\a.json", "/var/a.json")]
    public void Different_files_on_one_host_are_not_a_rotation(string one, string other)
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, (one, "fake-value-1")));
        Assert.Equal(0, s.Ingest(B(2, (other, "fake-value-2"))).Rotated);
        Assert.All(s.ListCredentials(), c => Assert.Equal(CredentialStatus.NeedsRotation, c.Status));
        Assert.Equal(2, s.ListCredentials().Count);
        Assert.Equal(1, s.Ingest(B(3, (one, "fake-value-3"))).Rotated); // the same file is
    }

    // ---------------------------------------------------------------- on a real disk

    [Fact]
    public async Task A_folder_from_the_list_is_scanned_and_findings_keep_the_computers_own_path()
    {
        using var dir = new TempDir();
        var file = dir.File("appsettings.json");
        await File.WriteAllTextAsync(file, """{"Smtp":{"Password":"fake-not-real-1"}}""");
        using var log = new Serilog.LoggerConfiguration().CreateLogger();
        var roots = DefaultRoots.Present(ExtraFolders.Parse(dir.Path), log, OperatingSystem.IsWindows());
        var bundle = await new ConfigScanner(AnalyzerRegistry.BuiltInto(typeof(DefaultRoots).Assembly)).ScanAsync(new ScanOptions { Roots = roots, ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Equal(file, Assert.Single(bundle.Findings).FilePath);
    }

    [Fact]
    public void On_Linux_the_folder_with_the_exact_name_is_taken()
    {
        if (OperatingSystem.IsWindows()) return; // names there can't have these characters, or differ only in case
        using var dir = new TempDir();
        using var log = new Serilog.LoggerConfiguration().CreateLogger();
        foreach (var name in new[] { "Config", "config", @"odd\name", "c:", "with space", "ünï" })
        {
            var folder = Directory.CreateDirectory(Path.Combine(dir.Path, name)).FullName;
            Assert.Equal([folder], DefaultRoots.Present(ExtraFolders.Parse(folder), log, windows: false));
        }
        Assert.Empty(DefaultRoots.Present(ExtraFolders.Parse(Path.Combine(dir.Path, "CONFIG")), log, windows: false));
        Assert.Empty(DefaultRoots.Present(["/srv/config"], log, windows: true));
    }
}
