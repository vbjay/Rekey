using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Acme.Analyzers.Tests;

/// <summary>Use only made-up passwords in tests.</summary>
public class AcmeLoginAnalyzerTests
{
    private static List<Finding> Analyze(string content) =>
        [.. new AcmeLoginAnalyzer().Analyze(new FileAnalysisContext { FilePath = "/srv/app/sync.acmelogin", Content = content })];

    [Fact]
    public void Finds_each_login()
    {
        var found = Analyze("""
            # server | user | password
            files.example.test | uploader | made-up-1
            mail.example.test  | sender   | made-up-2
            """);
        Assert.Equal(["made-up-1", "made-up-2"], found.Select(f => f.Value));
        Assert.Equal(["files.example.test/uploader", "mail.example.test/sender"], found.Select(f => f.Location));
    }

    [Fact]
    public void A_new_password_stays_at_the_same_location() =>
        Assert.Equal(Analyze("files.example.test|uploader|old")[0].Location, Analyze("files.example.test|uploader|new")[0].Location);

    [Fact]
    public void A_login_without_a_password_is_no_finding() => Assert.Empty(Analyze("files.example.test | uploader |"));

    [Fact]
    public void A_broken_file_is_reported_without_what_is_in_it() =>
        Assert.DoesNotContain("made-up", Assert.Throws<FormatException>(() => Analyze("made-up-secret")).Message);

    [Fact]
    public void Names_the_folders_where_its_files_are() => Assert.Contains("/etc/acme", new AcmeLoginAnalyzer().Folders);

    [Theory]
    [InlineData("/srv/app/sync.acmelogin", true)]
    [InlineData(@"C:\app\SYNC.ACMELOGIN", true)]
    [InlineData("/srv/app/acmelogin.txt", false)]
    public void Takes_only_its_own_files(string path, bool taken) => Assert.Equal(taken, new AcmeLoginAnalyzer().CanAnalyze(path));
}
