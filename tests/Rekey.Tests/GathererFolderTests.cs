using Rekey.Core.Gathering;
using Rekey.Core.Transport;
using Rekey.Gatherer;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class GathererFolderTests
{
    [Theory]
    [InlineData(@"C:\Windows\SomeCompanyConfig", "/mnt/c/Windows/SomeCompanyConfig", @"C:\Windows\SomeCompanyConfig")]
    [InlineData(@"c:\windows\brc\", "/mnt/c/windows/brc", @"C:\windows\brc")]
    [InlineData("\"D:\\Shared Config\"", "/mnt/d/Shared Config", @"D:\Shared Config")] // Windows' "Copy as path"
    [InlineData("/mnt/c/Windows/SomeCompanyConfig", "/mnt/c/Windows/SomeCompanyConfig", @"C:\Windows\SomeCompanyConfig")]
    [InlineData(@"E:\", "/mnt/e", @"E:\")]
    [InlineData("/srv/Config/", "/srv/Config", null)]
    [InlineData("/mnt/data/config", "/mnt/data/config", null)] // a mounted disk, not a drive letter
    [InlineData(@"\\wsl.localhost\Ubuntu\srv\Config", "/srv/Config", null)]
    public void A_folder_is_kept_as_posix_and_turned_back_on_Windows(string typed, string kept, string? onWindows)
    {
        Assert.Equal([kept], ExtraFolders.Parse(typed));
        Assert.Equal(onWindows, ExtraFolders.On(kept, windows: true));
        Assert.Equal(kept, ExtraFolders.On(kept, windows: false));
    }

    [Theory]
    [InlineData(@"\\files01\config")]
    [InlineData("//files01/config")]
    [InlineData("config")]
    [InlineData("C:config")]
    [InlineData(@"%ProgramData%\x")]
    [InlineData(@"C:\a\..\b")]
    [InlineData(@"C:\a\*.config")]
    [InlineData(@"C:\a:b")]
    public void Anything_but_a_full_local_path_is_refused(string typed)
    {
        Assert.Contains("Nothing was changed", Assert.Throws<ArgumentException>(() => ExtraFolders.Parse("/srv/ok\n" + typed)).Message);
        Assert.Null(ExtraFolders.On("//files01/config", windows: true)); // nor when a config has one
        Assert.Null(ExtraFolders.On("//files01/config", windows: false));
    }

    [Fact]
    public async Task The_list_is_kept_in_the_database_and_given_to_the_builder()
    {
        var gatherers = new FakeGatherers();
        var (dir, viewer) = await ViewerFixture.CreateAsync(gatherers);
        using var _ = dir;
        using var __ = viewer;
        Assert.Empty(await viewer.GathererFoldersAsync());
        Assert.Equal(3, await viewer.AddGathererFoldersAsync(["# ours\r\nC:\\Windows\\SomeCompanyConfig\r\n/srv/Config\n/srv/config"]));
        Assert.Equal(0, await viewer.AddGathererFoldersAsync(["/mnt/c/windows/somecompanyconfig"])); // Windows doesn't mind the case, Linux does
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.AddGathererFoldersAsync(["\n"]));
        Assert.Equal(["/mnt/c/Windows/SomeCompanyConfig", "/srv/Config", "/srv/config"], (await viewer.GathererFoldersAsync()).Order(StringComparer.Ordinal));

        Assert.True(await viewer.RemoveGathererFolderAsync("/srv/config"));
        Assert.False(await viewer.RemoveGathererFolderAsync("/srv/config"));
        await viewer.MakeGathererAsync("x", null, null);
        Assert.Equal(["/mnt/c/Windows/SomeCompanyConfig", "/srv/Config"], gatherers.Folders);
        Assert.True(await viewer.RemoveGathererFolderAsync(@"C:\Windows\SomeCompanyConfig"));
        Assert.Equal(["/srv/Config"], await viewer.GathererFoldersAsync());
    }

    [Fact]
    public void The_command_line_list_goes_into_configs()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        TestSetup.Make(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["10.1.2.3"], 18443, "local", [], false));
        Assert.Null(Setup.SavedFolders(d)); // no database yet
        var (provider, target, key) = IntakeConfigHost.Resolve(d.IntakeConfig);
        CredentialStore.Open(provider, target, key).Dispose();
        Assert.Equal(0, Setup.AddFolders(dir.Path, [@"C:\Windows\SomeCompanyConfig"], []));

        GathererConfig Config(string name) => GathererConfig.Load(Path.Combine(d.Gatherers, name + ".json"));
        Setup.GathererConfigCommand(dir.Path, "a", null, null, offline: false);
        Assert.Equal(["/mnt/c/Windows/SomeCompanyConfig"], Config("a").Folders);

        Setup.AddFolders(dir.Path, ["/srv/config"], []);
        Setup.UpdateFolders(d, "a");
        Assert.Equal(["/mnt/c/Windows/SomeCompanyConfig", "/srv/config"], Config("a").Folders);
        var token = Config("a").UploadToken;
        SetupDefaults.MakeConfig(d, "a", old => old!, "x", null); // without a list it keeps the one it has
        Assert.Equal(2, Config("a").Folders.Count);
        SetupDefaults.MakeConfig(d, "a", old => old!, "x", null, []);
        Assert.Empty(Config("a").Folders);
        Assert.Equal(token, Config("a").UploadToken);
    }

    [Fact]
    public void A_gatherer_scans_the_folders_this_computer_has()
    {
        using var dir = new TempDir();
        var windows = OperatingSystem.IsWindows();
        var here = ExtraFolders.Parse(dir.Path)[0];
        using var log = new Serilog.LoggerConfiguration().CreateLogger();
        var before = DefaultRoots.Problems.Count;
        Assert.Equal([dir.Path], DefaultRoots.Present([here, here + "/missing", "//files01/config"], log, windows));
        Assert.Equal(before, DefaultRoots.Problems.Count); // one list serves all computers, so a missing folder is no error
        Assert.Contains(dir.Path, DefaultRoots.Get(log, [here], []));
        Assert.Contains(dir.Path, DefaultRoots.Get(log, [], [new Knows(() => [dir.Path])]));
    }

    [Fact]
    public void An_analyzer_names_folders_for_every_system_and_user()
    {
        using var log = new Serilog.LoggerConfiguration().CreateLogger();
        Assert.Equal(["/mnt/c/ProgramData/Acme", "/etc/acme", "/home/ann/.acme/conf", "/home/bob/.acme/conf"],
            DefaultRoots.NamedBy(new Knows(() => [@"C:\ProgramData\Acme", " /etc/acme/ ", "/etc/acme", @"~\.acme\conf"]), log, ["/home/ann", "/home/bob"]));
        Assert.Empty(DefaultRoots.NamedBy(new Rekey.Analyzers.IniAnalyzer(), log, ["/home/ann"])); // most name none
    }

    /// <summary>It is somebody's code: what it does wrong is noted, and the other folders are still scanned.</summary>
    [Theory]
    [InlineData("/")]
    [InlineData(@"C:\")]
    [InlineData("~/")]
    [InlineData("~/../../etc")]
    [InlineData("/etc/*")]
    [InlineData("acme")]
    [InlineData(@"\\files01\acme")]
    [InlineData("/proc/1")]
    public void A_folder_that_no_analyzer_may_name_is_noted_and_left_out(string folder)
    {
        using var log = new Serilog.LoggerConfiguration().CreateLogger();
        var name = "knows-" + Guid.NewGuid();
        Assert.Equal(["/etc/acme"], DefaultRoots.NamedBy(new Knows(() => [folder, "/etc/acme"], name), log, ["/home/ann", "/home/bob"]));
        Assert.Contains("not scanned", Assert.Single(DefaultRoots.Problems, p => p.Path == "analyzer " + name).Message);
    }

    [Fact]
    public void An_analyzer_that_fails_to_name_folders_does_not_stop_the_scan()
    {
        using var log = new Serilog.LoggerConfiguration().CreateLogger();
        var name = "knows-" + Guid.NewGuid();
        Assert.Equal(["/etc/acme"], DefaultRoots.NamedBy(new Knows(() => new[] { "/etc/acme", "x" }.Select(f => f == "x" ? throw new InvalidOperationException("made-up-secret") : f), name), log, []));
        Assert.DoesNotContain("made-up", Assert.Single(DefaultRoots.Problems, p => p.Path == "analyzer " + name).Message);
    }

    private sealed class Knows(Func<IEnumerable<string>> folders, string name = "knows") : Rekey.Core.Analyzers.IFileAnalyzer
    {
        public string Name => name;
        public bool CanAnalyze(string filePath) => false;
        public IEnumerable<string> Folders => folders();
        public IEnumerable<Rekey.Core.Models.Finding> Analyze(Rekey.Core.Analyzers.FileAnalysisContext context) => [];
    }
}
