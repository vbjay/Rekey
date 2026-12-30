using Rekey.Store;

namespace Rekey.Tests;

public class LockedFileTests
{
    private const string Key = "unlock-key-for-tests-0123456789-0123456789";

    private static (string Db, string Password, string KeyFile) Files(TempDir dir)
    {
        File.WriteAllText(dir.File("db_key.txt"), "database-key\n");
        File.WriteAllText(dir.File("key_password.txt"), "key-password");
        File.WriteAllText(dir.File("unlock.key"), Key + "\n");
        return (dir.File("db_key.txt"), dir.File("key_password.txt"), dir.File("unlock.key"));
    }

    [Fact]
    public void Locked_files_open_only_with_the_unlock_key()
    {
        using var dir = new TempDir();
        var (db, password, key) = Files(dir);
        Assert.Equal((0, false), LockedFile.Lock([db, password], first: false, key)); // a key nobody said is kept
        Assert.Equal("database-key", LockedFile.Read(db, dir.File("missing")));

        Assert.Equal((2, true), LockedFile.Lock([db, password], first: true, key));
        Assert.DoesNotContain("database-key", File.ReadAllText(db));
        Assert.Equal(("database-key", "key-password"), (LockedFile.Read(db, key), LockedFile.Read(password, key)));
        Assert.Equal((0, true), LockedFile.Lock([db, password], first: false, key));

        Assert.Contains("docker-up.sh", Assert.Throws<InvalidOperationException>(() => LockedFile.Read(db, dir.File("missing"))).Message);
        File.WriteAllText(dir.File("other"), Key.Replace('u', 'x'));
        Assert.Throws<InvalidOperationException>(() => LockedFile.Read(db, dir.File("other")));
        File.Copy(db, password, overwrite: true); // one in the other's place
        Assert.Throws<InvalidOperationException>(() => LockedFile.Read(password, key));
    }

    [Fact]
    public void A_replaced_file_is_locked_again_but_never_with_another_key()
    {
        using var dir = new TempDir();
        var (db, password, key) = Files(dir);
        LockedFile.Lock([db, password], first: true, key);
        File.WriteAllText(db, "a-new-database-key");
        File.WriteAllText(dir.File("other"), Key.Replace('u', 'x'));
        Assert.Throws<InvalidOperationException>(() => LockedFile.Lock([db, password], first: true, dir.File("other")));
        Assert.False(LockedFile.IsLocked(db));
        Assert.Equal((1, true), LockedFile.Lock([db, password], first: false, key));
        Assert.Equal("a-new-database-key", LockedFile.Read(db, key));
    }

    [Theory]
    [InlineData("/run/secrets/db_key.txt", "secrets/db_key.txt")]
    [InlineData("/deploy/secrets/seq/api_key.txt", "secrets/seq/api_key.txt")]
    [InlineData("/keys/config-signing.key.pem", "keys/config-signing.key.pem")]
    [InlineData("/home/me/config/rekey/viewers/web.json", "viewers/web.json")]
    [InlineData(@"C:\rekey\config\upload-tokens.json", "config/upload-tokens.json")]
    public void A_file_has_the_same_name_in_every_container(string path, string name) => Assert.Equal(name, LockedFile.NameOf(path));

    [Fact]
    public void A_list_opens_the_files_in_it_and_no_others()
    {
        using var dir = new TempDir();
        var (tokens, other, all) = (Path.Combine(dir.Path, "config", "upload-tokens.json"), Path.Combine(dir.Path, "secrets", "db_key.txt"), dir.File("unlock.key"));
        foreach (var f in new[] { tokens, other }) Directory.CreateDirectory(Path.GetDirectoryName(f)!);
        UploadToken.Save(tokens, []);
        File.WriteAllText(other, "database-key");
        File.WriteAllText(all, Key);
        LockedFile.Lock([tokens, other], first: true, all);
        File.WriteAllText(dir.File("list"), $"config/upload-tokens.json {Convert.ToHexStringLower(LockedFile.KeyOf(Key, "config/upload-tokens.json"))}\n");

        Assert.Equal("[]", LockedFile.Read(tokens, dir.File("list")));
        LockedFile.Write(tokens, "[ ]", dir.File("list")); // stays locked
        Assert.True(LockedFile.IsLocked(tokens));
        Assert.Equal("[ ]", LockedFile.Read(tokens, all));
        Assert.Contains("isn't meant to read", Assert.Throws<InvalidOperationException>(() => LockedFile.Read(other, dir.File("list"))).Message);
        Assert.Throws<InvalidOperationException>(() => LockedFile.Write(other, "x", dir.File("list")));
        Assert.Equal("database-key", LockedFile.Read(other, all));
    }

    private static string Root => Rekey.Tool.GathererBuilder.FindSource(AppContext.BaseDirectory)!;

    private static string Sh(params string[] args)
    {
        var start = new System.Diagnostics.ProcessStartInfo("sh") { RedirectStandardOutput = true };
        foreach (var a in args.Prepend(Path.Combine(Root, "scripts", "seal.sh"))) start.ArgumentList.Add(a);
        using var p = System.Diagnostics.Process.Start(start)!;
        var said = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
        return said;
    }

    [Fact]
    public void The_script_makes_the_same_keys_and_only_those_a_container_needs()
    {
        if (OperatingSystem.IsWindows()) return; // it runs on Linux
        using var dir = new TempDir();
        File.WriteAllText(dir.File("key"), Key);
        Sh("lists", dir.Path);
        Assert.Equal($"viewers/web.json {Convert.ToHexStringLower(LockedFile.KeyOf(Key, "viewers/web.json"))}\n", File.ReadAllText(dir.File("web")));
        Assert.Equal(Sh("list"), File.ReadAllText(dir.File("names")));
        Assert.DoesNotContain("management_key", File.ReadAllText(dir.File("intake")) + File.ReadAllText(dir.File("api")));
        Assert.DoesNotContain("key_password", File.ReadAllText(dir.File("api")));
        Assert.All(Directory.GetFiles(dir.Path).Where(f => Path.GetFileName(f) != "key"), f => Assert.DoesNotContain(Key, File.ReadAllText(f)));
    }

    [Fact]
    public void Compose_gives_every_container_its_own_list_and_only_setup_the_unlock_key()
    {
        var compose = File.ReadAllText(Path.Combine(Root, "docker-compose.yml")).ReplaceLineEndings("\n");
        var services = System.Text.RegularExpressions.Regex.Split(compose[compose.IndexOf("\nservices:\n", StringComparison.Ordinal)..], @"\n(?=  [a-z][a-z0-9-]*:\n)").Skip(1);
        var given = services.Select(s => (Name: s.TrimStart().Split(':')[0], Lists: System.Text.RegularExpressions.Regex.Matches(s, @"REKEY_UNLOCK:\+/([\w-]+)\}").Select(m => m.Groups[1].Value).ToList()))
            .Where(s => s.Lists.Count > 0).ToDictionary(s => s.Name, s => Assert.Single(s.Lists));
        Assert.Equal("key", given["setup"]);
        Assert.All(given.Where(g => g.Key != "setup"), g => Assert.Equal(g.Key, g.Value));
        if (OperatingSystem.IsWindows()) return;
        Assert.Equal(Sh("list").Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.Split(' ')[0]).Order(), given.Keys.Where(k => k != "setup").Order());
    }

    [Fact]
    public void Programs_that_cannot_open_a_locked_file_get_theirs_opened()
    {
        using var dir = new TempDir();
        var secrets = Path.Combine(dir.Path, "secrets");
        foreach (var f in new[] { "postgres", "seq" }.Select(f => Path.Combine(secrets, f)).Concat(new[] { "db", "seq", "logs" }.Select(f => Path.Combine(dir.Path, "open", f)))) Directory.CreateDirectory(f);
        var key = Path.Combine(secrets, "seq", "api_key.txt");
        File.WriteAllText(key, "the-log-key");
        File.WriteAllText(dir.File("unlock.key"), Key);
        LockedFile.Lock([key], first: true, dir.File("unlock.key"));
        Rekey.Tool.OpenKeys.Run(secrets, Path.Combine(dir.Path, "open"), dir.File("unlock.key")); // without PostgreSQL's
        Assert.Equal("the-log-key", File.ReadAllText(Path.Combine(dir.Path, "open", "logs", "api_key.txt")));
        Assert.Single(Directory.GetFiles(Path.Combine(dir.Path, "open"), "*", SearchOption.AllDirectories));
    }
}
