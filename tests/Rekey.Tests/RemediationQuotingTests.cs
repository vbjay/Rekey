using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

/// <summary>A value that needs quoting is written right, or left to a person when how isn't certain.</summary>
public abstract class RemediationQuoting : RemediationRun
{
    protected static TheoryData<bool, string> With(params string[] values)
    {
        var d = new TheoryData<bool, string>();
        foreach (bool shell in Kinds()) foreach (var value in values) d.Add(shell, value);
        return d;
    }

    protected async Task Check(bool shell, string value)
    {
        using var dir = new TempDir();
        var site = dir.File("site");
        string[] written = [];
        foreach (var (file, text) in AnyFiles)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(site, file))!);
            File.WriteAllText(Path.Combine(site, file), text);
        }
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(site));
        var plan = store.PlanRemediation([.. store.ListCredentials().Select(c => c.Id)], false);
        var script = Assert.Single(store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, value))]));
        var (code, output) = Run(script, dir.File("run"), apply: true, shell);
        Assert.True(!output.Contains("PROBLEM"), output + string.Join("\n", plan.Edits.Select(e => $"{e.File} {e.Location} {e.At}")));
        var scans = new Dictionary<string, GatherBundle>();
        foreach (var folder in plan.Edits.Select(e => Path.GetDirectoryName(e.File)!).Distinct()) scans[folder] = await Scan(folder);
        foreach (var e in plan.Edits)
        {
            var text = File.ReadAllText(e.File);
            var line = text.Split('\n');
            var where = $"{value} in {Path.GetFileName(e.File)}, {e.Location}:\n{text}\n{output}";
            var says = output.Contains($"BY HAND  {e.Label} :", StringComparison.Ordinal);
            var now = scans[Path.GetDirectoryName(e.File)!].Findings.Where(f => f.FilePath == e.File && f.Location == e.Location).Select(f => f.Value).SingleOrDefault();
            if (now?.StartsWith("old-", StringComparison.Ordinal) == true) Assert.True(says, where);
            else written = [.. written, Path.GetFileName(e.File)];
        }
        // XML, JSON and YAML can hold anything, so those are never left to a person.
        Assert.Single(written, f => f == "tomcat-users.xml");
        Assert.Single(written, f => f == "other.json");
        // Read with the programs' own readers, where there are any here.
        if (OperatingSystem.IsWindows()) return;
        static string Sh(string command)
        {
            using var p = Process.Start(new ProcessStartInfo("sh") { ArgumentList = { "-c", command }, RedirectStandardOutput = true })!;
            var o = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            return o;
        }
        var run = File.ReadAllLines(Path.Combine(site, "run.sh"));
        var password = Sh(run[3] + "\nprintf %s \"$PASSWORD\"");
        Assert.True(password == value || password == "old-Sh-63", $"{value}: {password}");
        var argument = Sh("mysqldump() { printf %s \"$2\"; }\n" + run[1]);
        Assert.True(argument == "--password=" + value || argument == "--password=old-Sh-61", $"{value}: {argument}");
        Assert.Equal("", string.Join("", XDocument.Load(Path.Combine(site, "tomcat-users.xml")).Descendants("user").Select(x => (string)x.Attribute("password")!)).Replace(value, ""));
        using var json = JsonDocument.Parse(File.ReadAllText(Path.Combine(site, "other.json")));
        Assert.Equal(value, json.RootElement.GetProperty("service").GetProperty("password").GetString());
    }
}

public class RemediationQuotingQuotesTests : RemediationQuoting
{
    public static TheoryData<bool, string> Values => With("it's", "a\"b", "x&y<z>");

    [Theory, MemberData(nameof(Values))]
    public Task A_value_that_needs_quoting_is_written_right_or_left_to_a_person(bool shell, string value) => Check(shell, value);
}

public class RemediationQuotingShellTests : RemediationQuoting
{
    public static TheoryData<bool, string> Values => With(@"back\slash", "$HOME", "pass word");

    [Theory, MemberData(nameof(Values))]
    public Task A_value_that_needs_quoting_is_written_right_or_left_to_a_person(bool shell, string value) => Check(shell, value);
}

public class RemediationQuotingUrlTests : RemediationQuoting
{
    public static TheoryData<bool, string> Values => With("%41+b@c:d/e#f?g", "a;b=c", "\u00fcn\u20ac");

    [Theory, MemberData(nameof(Values))]
    public Task A_value_that_needs_quoting_is_written_right_or_left_to_a_person(bool shell, string value) => Check(shell, value);
}

public class RemediationQuotingTypeTests : RemediationQuoting
{
    public static TheoryData<bool, string> Values => With("12345", "true");

    [Theory, MemberData(nameof(Values))]
    public Task A_value_that_needs_quoting_is_written_right_or_left_to_a_person(bool shell, string value) => Check(shell, value);
}
