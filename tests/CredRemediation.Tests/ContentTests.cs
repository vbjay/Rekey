using System.Text;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

/// <summary>Files are chosen by what is in them, not by their names, and what is left out is said.</summary>
public class ContentTests
{
    private static Task<GatherBundle> Scan(TempDir dir, TextWriter? list = null) =>
        new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, SkippedList = list });

    private static readonly string Key = "ghp_" + "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5";

    [Theory]
    [InlineData("web.config.bak", "<configuration><appSettings><add key=\"DbPassword\" value=\"FakePw-1\" /></appSettings></configuration>", "web.config")]
    [InlineData("web - Copy.config", "<configuration><appSettings><add key=\"DbPassword\" value=\"FakePw-1\" /></appSettings></configuration>", "web.config")]
    [InlineData("connections.x", "<?xml version=\"1.0\"?>\n<!-- a -->\n<connectionStrings><add name=\"Main\" connectionString=\"Server=s;User Id=u;Password=FakePw-1\" /></connectionStrings>", "web.config")]
    [InlineData("appsettings.json.old", "{ \"Smtp\": { \"Password\": \"FakePw-1\" } }", "appsettings.json")]
    [InlineData("data", "{ \"Smtp\": { \"Password\": \"FakePw-1\" } }", "appsettings.json")]
    [InlineData("deploy", "#!/usr/bin/env bash\nexport DB_PASSWORD=FakePw-1\n", "script")]
    [InlineData("values.20240131", "apiVersion: v1\nkind: ConfigMap\ndata:\n  password: FakePw-1\n", "yaml")]
    [InlineData("server.settings", "# db\n[db]\nhost = db1\npassword = FakePw-1\n", "key-value")]
    [InlineData("logins.txt", "CREATE LOGIN app WITH PASSWORD = 'FakePw-1';\n", "sql")]
    public async Task The_analyzer_is_chosen_by_content(string name, string text, string analyzer)
    {
        using var dir = new TempDir();
        await File.WriteAllTextAsync(dir.File(name), text);
        var b = await Scan(dir);
        var f = Assert.Single(b.Findings);
        Assert.Equal(("FakePw-1", analyzer), (f.Value, f.Analyzer));
        Assert.Empty(b.Errors);
    }

    [Theory]
    [InlineData("notes")]
    [InlineData("app.dll")] // what it is called doesn't matter
    [InlineData("bundle.min.js")]
    [InlineData("x.unknownkind")]
    public async Task Any_text_is_searched_whatever_its_name(string name)
    {
        using var dir = new TempDir();
        foreach (var encoding in new Encoding[] { new UTF8Encoding(false), Encoding.Unicode, new UnicodeEncoding(false, false) })
        {
            await File.WriteAllTextAsync(dir.File(name), $"the key we use is {Key} for now\n", encoding);
            Assert.Equal(Key, Assert.Single((await Scan(dir)).Findings).Value);
        }
    }

    [Fact]
    public async Task What_looked_like_another_kind_is_still_searched_as_text()
    {
        using var dir = new TempDir();
        await File.WriteAllTextAsync(dir.File("a"), $"{{ \"x\": 1, broken {Key}");
        await File.WriteAllTextAsync(dir.File("b"), $"<configuration> broken {Key}2");
        var b = await Scan(dir);
        Assert.Equal(2, b.Findings.Count(f => f.Analyzer == "text"));
        Assert.Empty(b.Errors); // nobody said it was JSON
    }

    [Fact]
    public async Task What_is_left_out_is_counted_and_listed()
    {
        using var dir = new TempDir();
        void Bytes(string name, params byte[] start) => File.WriteAllBytes(dir.File(name), [.. start, .. new byte[5000]]);
        Bytes("a.exe", 0x4D, 0x5A); Bytes("b.exe", 0x4D, 0x5A); Bytes("c.exe", 0x4D, 0x5A); Bytes("d.exe", 0x4D, 0x5A);
        Bytes("notes.txt", 1, 2, 3); // a name proves nothing
        Bytes("old.7z", 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C);
        Directory.CreateDirectory(dir.File("node_modules"));
        await File.WriteAllTextAsync(dir.File("node_modules/x.txt"), Key);
        await File.WriteAllTextAsync(dir.File("after-crash.log"), $"start\n{new string('a', 5000)}\n{Key} \0\0\0\0 end\n"); // a log can have zeros
        await File.WriteAllTextAsync(dir.File("empty"), "");
        var list = new StringWriter();
        var b = await Scan(dir, list);

        Assert.Equal(1, b.Files.Count(f => f.Path.EndsWith("after-crash.log")));
        Assert.Empty(b.Errors);
        var skipped = b.Metadata!["skipped"]!;
        Assert.Equal(7, skipped["total"]!.GetValue<long>());
        var kinds = skipped["kinds"]!.AsArray().ToDictionary(k => (k!["why"]!.GetValue<string>(), k["what"]!.GetValue<string>()), k => k!);
        var programs = kinds[(SkippedFiles.NotText, ".exe")];
        Assert.Equal((4, 4 * 5002, 3), (programs["count"]!.GetValue<long>(), programs["bytes"]!.GetValue<long>(), programs["examples"]!.AsArray().Count));
        Assert.True(kinds.ContainsKey((SkippedFiles.NotText, ".txt")) && kinds.ContainsKey((SkippedFiles.CantOpen, "7z archive")) && kinds.ContainsKey((SkippedFiles.LeftOut, "node_modules")));
        Assert.Equal(7, list.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        Assert.Contains($"{SkippedFiles.NotText}\t{dir.File("d.exe")}", list.ToString());
    }

    [Fact]
    public void Made_up_names_cannot_fill_the_bundle()
    {
        var skipped = new SkippedFiles();
        for (var i = 0; i < 5000; i++) skipped.Add($"/x/f.e{i}", SkippedFiles.NotText);
        var json = skipped.ToJson();
        Assert.Equal(5000, json["total"]!.GetValue<long>());
        Assert.True(json["kinds"]!.AsArray().Count <= 301);
        Assert.Equal(5000, json["kinds"]!.AsArray().Sum(k => k!["count"]!.GetValue<long>()));
    }

    [Fact]
    public async Task A_folder_inside_another_is_scanned_once()
    {
        using var dir = new TempDir();
        Directory.CreateDirectory(dir.File("sub"));
        await File.WriteAllTextAsync(dir.File("sub/notes"), Key);
        await File.WriteAllBytesAsync(dir.File("sub/a.bin"), new byte[100]);
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path, dir.File("sub")], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        Assert.Single(b.Files);
        Assert.Equal(1, b.Metadata!["skipped"]!["total"]!.GetValue<long>());
        Assert.Equal(2, b.Metadata["timings"]!["filesSeen"]!.GetValue<int>());
    }
}
