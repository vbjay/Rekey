using System.Diagnostics;
using CredRemediation.Core.Transport;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class SetupScriptTests
{
    private static readonly SetupChoices Some = new("Bob's $HOME `id` \"shop\"", ["/mnt/c/Windows/Some Config", "/srv/config"], ["web01", "sql02.corp.example.com"], ["corp.example.com"],
        [new("oldsql", "10.1.2.3"), new("crm", "crm01.corp.example.com")], [new("default"), new("dmz", "intake.corp.example.com"), new("carried", Offline: true)], SetupScript.Off);

    /// <summary>The credrem commands the script gives, as sh reads them: one word per line.</summary>
    private static List<string[]> Commands(string script)
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("s.sh"), "credrem() { for w in \"$@\"; do printf '%s\\n' \"$w\"; done; printf -- '---\\n'; }\n" + script);
        var psi = new ProcessStartInfo("sh") { ArgumentList = { "s.sh" }, WorkingDirectory = dir.Path, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var (output, errors) = (p.StandardOutput.ReadToEnd(), p.StandardError.ReadToEnd());
        p.WaitForExit();
        Assert.Equal((0, ""), (p.ExitCode, errors));
        return [.. output.Split("---\n")[..^1].Select(c => c.Split('\n', StringSplitOptions.RemoveEmptyEntries))];
    }

    [Fact]
    public void Every_setting_is_a_command_and_the_shell_changes_nothing()
    {
        if (OperatingSystem.IsWindows()) return;
        var commands = Commands(SetupScript.Write(Some, DateTime.Now));
        Assert.Equal(["init", "--if-missing"], commands[0]);
        Assert.Equal(["project", "rename", Some.Project], commands[1]);
        Assert.Contains(commands, c => c.SequenceEqual(["hosts", "add", "web01", "sql02.corp.example.com"]));
        Assert.Contains(commands, c => c.SequenceEqual(["folders", "add", "/mnt/c/Windows/Some Config", "/srv/config"]));
        Assert.Contains(commands, c => c.SequenceEqual(["dns-suffix", "add", "corp.example.com"]));
        Assert.Contains(commands, c => c.SequenceEqual(["alias", "add", "crm", "crm01.corp.example.com"]));
        Assert.Contains(commands, c => c.SequenceEqual(["timestamp", "--off"]));
        Assert.Contains(commands, c => c.SequenceEqual(["gatherer-config", "--name", "carried", "--offline"]));

        // For Windows and Linux, and after everything that goes inside them.
        var builds = commands.SkipWhile(c => c[0] is not ("build-gatherer" or "gatherer-config")).ToList();
        Assert.All(builds, c => Assert.Contains(c[0], new[] { "build-gatherer", "gatherer-config" }));
        foreach (var g in Some.Gatherers)
            Assert.Equal(["win-x64", "linux-x64"], builds.Where(c => c[0] == "build-gatherer" && c[2] == g.Name).Select(c => c[4]));
        Assert.Equal(2, builds.Count(c => c[^2..].SequenceEqual(["--host", "intake.corp.example.com"])));
    }

    [Fact]
    public void An_empty_deployment_still_gets_its_gatherers()
    {
        if (OperatingSystem.IsWindows()) return;
        var commands = Commands(SetupScript.Write(new("", [], [], [], [], [new("default")]), DateTime.Now));
        Assert.Equal(["init", "build-gatherer", "build-gatherer"], commands.Select(c => c[0]));
    }

    [Theory]
    [InlineData("a\ncredrem project new")]
    [InlineData("--discard-current")]
    [InlineData("@file")]
    public void What_would_not_stay_one_value_is_refused(string project) =>
        Assert.Throws<ArgumentException>(() => SetupScript.Write(Some with { Project = project }, DateTime.Now));

    [Fact]
    public void Typed_changes_go_into_the_script_only_and_are_checked()
    {
        var c = Some.With(" Next ", "C:\\Windows\\Other\n", "web09\n# not this\n", "DMZ\nnew1");
        Assert.Equal(("Next", "/mnt/c/Windows/Other", "web09"), (c.Project, Assert.Single(c.Folders), Assert.Single(c.AllowedHosts)));
        Assert.Equal([new("dmz", "intake.corp.example.com"), new("new1")], c.Gatherers);
        Assert.Equal(Some.Aliases, c.Aliases);
        Assert.Throws<ArgumentException>(() => Some.With("", "config", "", ""));
        Assert.Throws<ArgumentException>(() => SetupScript.Write(Some.With("", "", "", "../x"), DateTime.Now));
    }

    [Fact]
    public async Task A_viewer_gets_what_the_deployment_has_now()
    {
        var gatherers = new FakeGatherers { Existing = [new("default"), new("dmz", "10.0.0.5")], TimeServer = ("http://time.example.test/tsa", "ab12") };
        var (dir, viewer) = await ViewerFixture.CreateAsync(gatherers);
        using var _ = dir;
        using var __ = viewer;
        await viewer.RenameProjectAsync("Shop");
        await viewer.AddGathererFoldersAsync([@"C:\Windows\SomeCompanyConfig"]);
        await viewer.AddAllowedHostsAsync(["web01"]);
        await viewer.AddSuffixAsync("corp.example.com");
        await viewer.AddAliasAsync("oldsql", "10.1.2.3");
        await viewer.AddAliasAsync("crm", "crm01");
        var c = await viewer.SetupChoicesAsync();
        Assert.Equal(("Shop", "/mnt/c/Windows/SomeCompanyConfig", "corp.example.com"), (c.Project, Assert.Single(c.Folders), Assert.Single(c.Suffixes)));
        Assert.Contains("web01", c.AllowedHosts);
        Assert.Equal([new("crm", "crm01"), new("oldsql", "10.1.2.3")], c.Aliases);
        Assert.Equal(gatherers.Existing, c.Gatherers);
        Assert.Contains("credrem timestamp --url 'http://time.example.test/tsa' --certificate-sha256 'ab12'", SetupScript.Write(c, DateTime.Now));
    }

    [Fact]
    public void The_command_line_writes_one_without_secrets()
    {
        using var dir = new TempDir();
        var d = new Deployment(dir.Path);
        Setup.Run(new Setup.Options(dir.Path, StoreProvider.Sqlite, null, ["10.1.2.3"], 18443, "local", [], false));
        var (provider, target, key) = IntakeConfigHost.Resolve(d.IntakeConfig);
        CredentialStore.Open(provider, target, key).Dispose();
        Setup.AllowHosts(dir.Path, ["web01"], []);
        Setup.GathererConfigCommand(dir.Path, "a", null, null, offline: false);
        Setup.GathererConfigCommand(dir.Path, "b", null, null, offline: true);
        Assert.Equal(0, Setup.WriteScript(dir.Path, dir.File("known-good.sh")));
        var text = File.ReadAllText(dir.File("known-good.sh"));
        Assert.DoesNotContain('\r', text);
        Assert.Contains("  'web01'\n", text);
        Assert.Contains("credrem build-gatherer --name a --runtime linux-x64 --host '10.1.2.3'\n", text);
        Assert.Contains("credrem gatherer-config --name b --offline\n", text);
        Assert.DoesNotContain("crt_", text);
        foreach (var file in Directory.GetFiles(d.Secrets, "*.txt", SearchOption.AllDirectories)) Assert.DoesNotContain(File.ReadAllText(file).Trim(), text);
        Assert.DoesNotContain(GathererConfig.Load(Path.Combine(d.Gatherers, "a.json")).UploadToken!, text);
    }
}
