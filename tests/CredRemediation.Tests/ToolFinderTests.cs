using System.Diagnostics;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Tests;

public class ToolFinderTests
{
    [Fact]
    public void Planted_programs_are_never_chosen()
    {
        using var planted = new TempDir();
        using var real = new TempDir();
        const string name = "credrem-test-tool.exe";
        File.WriteAllText(planted.File(name), "");
        var beside = Path.Combine(AppContext.BaseDirectory, name);
        File.WriteAllText(beside, "");
        try
        {
            string Join(params string[] p) => string.Join(Path.PathSeparator, p);
            // Current folder and the program's own folder are skipped even when PATH lists them, as are relative entries.
            Assert.Null(ToolFinder.Find(name, Join(planted.Path, planted.Path + Path.DirectorySeparatorChar, AppContext.BaseDirectory, ".", ""), planted.Path));
            File.WriteAllText(real.File(name), "");
            Assert.Equal(real.File(name), ToolFinder.Find(name, Join(".", planted.Path, "\"" + real.Path + "\""), planted.Path));
            Assert.Null(ToolFinder.Find(name, null, planted.Path));
        }
        finally { File.Delete(beside); }
    }

    [Fact]
    public void Dotnet_runs_by_full_path_from_a_system_folder()
    {
        var psi = ToolFinder.Dotnet("--list-sdks")!;
        Assert.True(Path.IsPathFullyQualified(psi.FileName));
        Assert.Equal(ToolFinder.SystemFolder, psi.WorkingDirectory);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Dotnet_sdks_of_this_computer_are_found() => Assert.NotEmpty(EnvironmentProbe.DotnetSdks(TimeSpan.FromSeconds(20)));

    [Fact]
    public void Output_comes_only_from_a_program_that_finished_well_and_in_time()
    {
        Assert.Contains("[", ToolFinder.Run(ToolFinder.Dotnet("--list-sdks")!, TimeSpan.FromSeconds(60)));
        Assert.Null(ToolFinder.Run(ToolFinder.Dotnet("no-such-command-here")!, TimeSpan.FromSeconds(60)));
        // Takes 30 seconds, so it can't be done in time however busy this computer is.
        var slow = OperatingSystem.IsWindows() ? new ProcessStartInfo(Path.Combine(ToolFinder.SystemFolder, "ping.exe"), "-n 30 127.0.0.1") : new ProcessStartInfo("/bin/sleep", "30");
        slow.RedirectStandardOutput = true;
        var clock = Stopwatch.StartNew();
        Assert.Null(ToolFinder.Run(slow, TimeSpan.FromMilliseconds(200)));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), $"stopped after {clock.Elapsed}");
        Assert.Null(ToolFinder.Run(new(Path.Combine(ToolFinder.SystemFolder, "no-such-program")) { RedirectStandardOutput = true }, TimeSpan.FromSeconds(60)));
    }
}
