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

/// <summary>What the generated scripts do and say, on real files.</summary>
public class RemediationTests : RemediationRun
{
    [Fact]
    public async Task The_shell_script_ignores_python_files_in_the_folder_it_runs_from()
    {
        if (OperatingSystem.IsWindows() || Python is null) return;
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        File.WriteAllText(Path.Combine(site, "appsettings.json"), """{ "A": { "Password": "old-value-1" } }""");
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.Ingest(await Scan(site));
        var script = Assert.Single(store.MakeRemediation([store.ListCredentials().Single().Id], false, null));
        var run = Directory.CreateDirectory(dir.File("run")).FullName;
        File.WriteAllText(Path.Combine(run, script.FileName), script.Content);
        File.WriteAllText(Path.Combine(run, "json.py"), "raise SystemExit('the stray file was used')\n");
        foreach (var path in new[] { "", run })
        {
            var psi = new ProcessStartInfo("sh") { ArgumentList = { "./" + script.FileName, "--no-such-option" }, WorkingDirectory = run, RedirectStandardError = true, RedirectStandardOutput = true, Environment = { ["PYTHONPATH"] = path } };
            using var p = Process.Start(psi)!;
            var output = await p.StandardError.ReadToEndAsync() + await p.StandardOutput.ReadToEndAsync();
            await p.WaitForExitAsync();
            Assert.DoesNotContain("stray file", output);
            Assert.Contains("--no-such-option", output);
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task What_no_script_can_change_is_listed_with_its_folder_and_an_editor(bool shell)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("it's here")).FullName;
        File.WriteAllText(Path.Combine(site, "site.pem"), "-----BEGIN RSA " + "PRIVATE KEY-----\nabc\n-----END RSA " + "PRIVATE KEY-----\n");
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(site));
        var plan = store.PlanRemediation([.. store.ListCredentials().Select(c => c.Id)], false);
        var script = Assert.Single(store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, null))]));
        var bin = Directory.CreateDirectory(dir.File("bin")).FullName;
        File.WriteAllText(Path.Combine(bin, "nano"), "");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(Path.Combine(bin, "nano"), UnixFileMode.UserRead | UnixFileMode.UserExecute);
            _environment = new() { ["PATH"] = bin + ":" + Environment.GetEnvironmentVariable("PATH") };
        }
        var (code, output) = Run(script, dir.File("run"), apply: false, shell);
        Assert.True(code == 0, output);
        Assert.Contains("BY HAND: 1 place", output);
        Assert.Contains("Make a new pair", output);
        Assert.Contains(shell ? $"cd '{site.Replace("'", "'\\''")}'" : $"cd -LiteralPath '{site.Replace("'", "''")}", output);
        if (!OperatingSystem.IsWindows()) Assert.Contains("nano +1 'site.pem'", output);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task An_SSH_key_comes_with_the_commands_to_replace_it(bool shell)
    {
        using var dir = new TempDir();
        var ssh = Directory.CreateDirectory(dir.File(".ssh")).FullName;
        var key = "-----BEGIN RSA " + "PRIVATE KEY-----\n{0}\n-----END RSA " + "PRIVATE KEY-----\n";
        File.WriteAllText(Path.Combine(ssh, "bob's"), string.Format(System.Globalization.CultureInfo.InvariantCulture, key, "abc"));
        File.WriteAllText(Path.Combine(ssh, "ssh_host_rsa_key"), string.Format(System.Globalization.CultureInfo.InvariantCulture, key, "def"));
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(ssh));
        var plan = store.PlanRemediation([.. store.ListCredentials().Select(c => c.Id)], false);
        var script = Assert.Single(store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, null))]));
        var (code, output) = Run(script, dir.File("run"), apply: false, shell);
        Assert.True(code == 0, output);
        var (name, newName) = shell ? ("'bob'\\''s'", "'bob'\\''s.new'") : ("'bob''s'", "'bob''s.new'");
        Assert.Contains($"    ssh-keygen -t ed25519 -f {newName}", output);
        Assert.Contains($"    ssh-keygen -y -f {name}", output);
        Assert.Contains(shell ? "ssh-copy-id -f -i" : ">> .ssh/authorized_keys", output);
        Assert.Contains(shell ? "mv 'ssh_host_rsa_key' 'ssh_host_rsa_key.old' && ssh-keygen -A" : "Move-Item -LiteralPath 'ssh_host_rsa_key' 'ssh_host_rsa_key.old'; ssh-keygen -A", output);
        Assert.DoesNotContain("{key", output);
        Assert.DoesNotContain("nano ", output);
    }

    [Theory]
    [InlineData("/home/a/.ssh/work", true)]
    [InlineData(@"C:\Users\a\.ssh\id_ed25519", true)]
    [InlineData("/opt/app/id_rsa", true)]
    [InlineData("/opt/app/deploy_rsa", true)]
    [InlineData("/home/a/.ssh/putty.ppk", false)]
    [InlineData("/etc/ssl/private/site.key", false)]
    [InlineData("/etc/ssl/universa", false)]
    public void An_SSH_key_is_told_by_its_name_or_folder(string path, bool isOne) => Assert.Equal(isOne ? SshKeys.UserStep : null, SshKeys.StepFor(path));

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Scripts_leave_alone_what_is_not_the_old_secret(bool shell)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        var file = Path.Combine(site, "appsettings.json");
        File.WriteAllText(file, """{ "A": { "Password": "old-value-1" }, "B": { "Password": "old-value-2" }, "C": { "Password": "old-value-3" } }""");
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(site));
        var values = store.ListCredentials().ToDictionary(c => c.Id, c => "new-value-" + c.Name[0]);
        var script = Assert.Single(store.MakeRemediation(values.Keys, false, values));

        // The dry run says what changes, without either secret.
        var (_, shown) = Run(script, dir.File("run"), false, shell);
        Assert.Contains("<new secret>", shown);
        Assert.All(new[] { "old-value-", "new-value-" }, s => Assert.DoesNotContain(s, shown));

        File.WriteAllText(file, """{ "A": { "Password": "changed-since" }, "C": { "Password": "old-value-3" } }""");
        var (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.Equal(1, code);
        Assert.Contains("LEFT ALONE  A:Password", output);
        Assert.Contains("NOT FOUND  B:Password", output);
        Assert.Equal("""{ "A": { "Password": "changed-since" }, "C": { "Password": "new-value-C" } }""", File.ReadAllText(file));

        // A file that can't be written is reported before applying. Root on Linux can write to it anyway, so there it would be wrong to say so.
        File.WriteAllText(file, """{ "C": { "Password": "old-value-3" } }""");
        File.SetAttributes(file, FileAttributes.ReadOnly);
        var canWrite = !OperatingSystem.IsWindows() && Environment.IsPrivilegedProcess;
        Assert.Equal(!canWrite, Run(script, dir.File("run"), false, shell).Output.Contains("CAN'T WRITE", StringComparison.Ordinal));
        File.SetAttributes(file, FileAttributes.Normal);

        File.Delete(file);
        (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.Equal(1, code);
        Assert.Contains("the file is gone", output);

        // Made for another computer: refused.
        store.Ingest((await Scan(Path.GetDirectoryName(file)!)) with { Host = new() { MachineName = "OTHER" }, Findings = [new() { Analyzer = "appsettings.json", FilePath = file, Location = "A:Password", Name = "A:Password", Kind = CredentialKind.Password, Value = "zzz-old" }] });
        var other = store.ListCredentials().Single(c => c.Holds("zzz-old")).Id;
        (code, output) = Run(Assert.Single(store.MakeRemediation([other], false, new Dictionary<long, string> { [other] = "n1" })), dir.File("run"), true, shell);
        Assert.Equal(2, code);
        Assert.Contains("is for OTHER", output);

        // The right name, but the scan was of another computer. The Windows script reads Windows' own id.
        if (!shell && !OperatingSystem.IsWindows()) return;
        File.WriteAllText(file, """{ "C": { "Password": "old-value-3" } }""");
        void Remember(IReadOnlyCollection<string> id) => store.RememberMachine(Environment.MachineName, id, replace: true);
        RemediationScript Again() => Assert.Single(store.MakeRemediation(values.Keys, false, values), s => s.Host == Environment.MachineName);
        Remember([MachineIdentity.Item("os", "some-other-id")]);
        (code, output) = Run(Again(), dir.File("run"), true, shell);
        Assert.Equal(2, code);
        Assert.Contains("another computer with the same name", output);
        Assert.Contains("old-value-3", File.ReadAllText(file));
        if (shell == OperatingSystem.IsWindows()) return; // each kind reads the id of its own system
        Remember(MachineIdentity.Collect());
        // Also several times in one second: every run gets a backup folder of its own, and none replaces an earlier one.
        var again = Again();
        var backups = Directory.GetDirectories(dir.File("run")).Length;
        for (var i = 1; i <= 4; i++)
        {
            var old = $$"""{ "C": { "Password": "old-value-3" }, "Run": {{i}} }""";
            File.WriteAllText(file, old);
            output = Run(again, dir.File("run"), true, shell).Output;
            Assert.Contains("1 value(s) changed", output);
            Assert.Contains("new-value-C", File.ReadAllText(file));
            Assert.Equal(backups + i, Directory.GetDirectories(dir.File("run")).Length);
            Assert.Single(Directory.GetFiles(dir.File("run"), "001-*", SearchOption.AllDirectories), f => File.ReadAllText(f) == old);
        }
    }

    [Fact]
    public void Each_host_gets_a_script_with_only_its_own_secrets_and_linked_items_share_a_value()
    {
        using var dir = new TempDir();
        using var s = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        Finding F(string file, string name, string? value, CredentialKind kind = CredentialKind.Password, string analyzer = "appsettings.json", Dictionary<string, string>? meta = null) =>
            new() { Analyzer = analyzer, FilePath = file, Location = name, Name = name, Kind = kind, Value = value, Metadata = meta ?? [] };
        void Host(string name, string os, params Finding[] f) => s.Ingest(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow, Host = new() { MachineName = name, OsDescription = os }, Findings = [.. f] });
        Host("WEB01", "Windows", F(@"C:\a\appsettings.json", "One:Password", "one-old"), F(@"C:\a\appsettings.json", "Two:Password", "two-old"),
            F("dotnet user-secrets list --id abc (dev)", "One:Password", "one-old", meta: new() { ["userSecretsId"] = "abc" }));
        Host("lin\n1; rm -rf /", "Ubuntu", F("/srv/$(x)\n/appsettings.json", "Two:Password", "two-old"), F("/srv/vault.json", "x", null, CredentialKind.VaultReference, "azure-vaults", new() { ["vaultService"] = "azure-key-vault", ["vault"] = "v01", ["vaultItem"] = "x" }),
            F("/srv/web.config", "sec", "cipher", CredentialKind.ProtectedConfigSection, "web.config"), F("/srv/other.txt", "Three:Password", "three-old", analyzer: "custom"));
        long Id(string value) => s.ListCredentials().First(c => c.Holds(value)).Id;
        long one = Id("one-old"), two = Id("two-old");

        var scripts = s.MakeRemediation([one, two], false, new Dictionary<long, string> { [one] = "one-new", [two] = "two-new" });
        Assert.Equal(["remediate-lin-1--rm--rf-" + two + ".sh", $"remediate-WEB01-{one}-{two}.ps1"], scripts.Select(x => x.FileName));
        static string B64(string x) => Convert.ToBase64String(Encoding.UTF8.GetBytes(x));
        Assert.Contains(B64("one-new"), scripts[1].Content);
        Assert.DoesNotContain(B64("one-new"), scripts[0].Content); // the other host has no use for it
        Assert.All(scripts, x => Assert.DoesNotContain("one-old", x.Content + x));
        Assert.All(scripts[0].Content.Split('\n').Take(8), l => Assert.True(l.StartsWith('#'), l)); // a name can't leave the comment
        Assert.DoesNotContain("\r", scripts[0].Content);
        Assert.Equal(3, s.PlanRemediation([one, two], false).Edits.Count(e => e.Host == "WEB01"));

        // One left out, or asked for later.
        Assert.Equal($"remediate-WEB01-{one}.ps1", Assert.Single(s.MakeRemediation([one, two], false, new Dictionary<long, string> { [one] = "x", [two] = "" })).FileName);
        Assert.Contains("$newText = ''", s.MakeRemediation([one], false, null)[0].Content);

        // Linked, but with another old secret: left out and named, and never given the same new one.
        s.Link([one, two], "manual", null);
        var linked = s.PlanRemediation([one], true);
        Assert.Equal([one], Assert.Single(linked.Items).CredentialIds);
        var left = Assert.Single(linked.LeftOut);
        Assert.Equal(two, left.CredentialId);
        Assert.Contains("lin", left.Hosts);
        Assert.Empty(s.PlanRemediation([one], false).LeftOut);
        var asked = s.PlanRemediation([one, two], true); // ticked: it gets a value of its own
        Assert.Empty(asked.LeftOut);
        Assert.Equal([one, two], asked.Items.Select(i => i.Key));
        Assert.All(asked.Items, i => Assert.Contains("old secret is different", i.Warning));
        Assert.Contains("can't share", Assert.Throws<ArgumentException>(() => s.MakeRemediation([new([one, two], "both", "shared-new")])).Message);
        s.SetStatus([two], CredentialStatus.FalsePositive, null, applyToLinkedGroup: false);
        Assert.Empty(s.PlanRemediation([one], true).LeftOut);

        // With the same old secret they are one item.
        Host("WEB02", "Windows", F(@"C:ppsettings.json", "Other:Password", "one-old"));
        var same = s.ListCredentials().Single(c => c.Holds("one-old") && c.Id != one).Id;
        s.Link([one, same], "manual", null);
        Assert.Equal([one, same], Assert.Single(s.PlanRemediation([one], true).Items).CredentialIds);
        Assert.Equal([one], Assert.Single(s.PlanRemediation([one], false).Items).CredentialIds);

        // What a script can't do is said.
        var rest = s.ListCredentials().Where(c => c.Id != one && c.Id != two && c.Id != same).Select(c => c.Id).ToList();
        var plan = s.PlanRemediation(rest, false);
        Assert.Equal((0, 3), (plan.Edits.Count, plan.Manual.Count)); // nothing here ever changes a vault
        Assert.Contains(plan.Manual, m => m.Step.StartsWith("The secret is in Azure Key Vault v01: x."));
        Assert.Contains(plan.Manual, m => m.Step.Contains("aspnet_regiis"));
        var byHand = Assert.Single(s.MakeRemediation([new([Id("three-old")], "three", null)]));
        Assert.Contains(Regex.Matches(byHand.Content, "[A-Za-z0-9+/=]{40,}"), m => Convert.TryFromBase64String(m.Value, new byte[m.Length], out _) && Encoding.UTF8.GetString(Convert.FromBase64String(m.Value)).Contains("record where in the file", StringComparison.Ordinal));

        foreach (var bad in new[] { "", "a\nb", " x", "one-old" })
            Assert.Throws<ArgumentException>(() => s.MakeRemediation([one], false, new Dictionary<long, string> { [one] = bad }));

        // Once the new value has been gathered, that place needs nothing more.
        Host("WEB01", "Windows", F(@"C:\a\appsettings.json", "One:Password", "one-new"));
        Assert.DoesNotContain(s.PlanRemediation([one], false).Edits, e => e.File.StartsWith('C'));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)] // Windows PowerShell adds a byte order mark there
    public async Task User_secrets_are_changed_with_their_own_command(bool utf8Console)
    {
        _utf8Console = utf8Console;
        // The store is where the system says it is, so only the kind of script for this system can be tried.
        var shell = !OperatingSystem.IsWindows();
        if (shell && Python is null) return;
        using var dir = new TempDir();
        _environment = new() { ["APPDATA"] = dir.Path, ["HOME"] = dir.Path };
        var root = shell ? Path.Combine(dir.Path, ".microsoft", "usersecrets") : Path.Combine(dir.Path, "Microsoft", "UserSecrets");
        string Store(string id) => Path.Combine(Directory.CreateDirectory(Path.Combine(root, id)).FullName, "secrets.json");
        File.WriteAllText(Store("by-file"), """{ "Smtp": { "Password": "old-smtp-1", "Host": "h\u00fc" }, "ConnectionStrings:Main": "Server=s;User Id=u;Password=old-main-2" }""");
        File.WriteAllText(Store("by-command"), """{ "Api:Password": "old-api-3" }""");
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        var scan = await Scan(Path.Combine(root, "by-file"));
        store.Ingest(scan with { Findings = [.. scan.Findings, new() { Analyzer = "appsettings.json", FilePath = "dotnet user-secrets list --id by-command  (me)", Location = "Api:Password", Name = "Api:Password", Kind = CredentialKind.Password, Value = "old-api-3", Metadata = new() { ["userSecretsId"] = "by-command" } }] });
        var values = store.ListCredentials().ToDictionary(c => c.Id, c => $"n\"e'w; {c.Id}\\\u20ac");
        var script = Assert.Single(store.MakeRemediation(values.Keys, false, values));

        var (code, output) = Run(script, dir.File("run"), false, shell);
        Assert.True(code == 0, output);
        Assert.Contains("would run: dotnet user-secrets set --id by-file, for Smtp:Password", output);
        Assert.Contains("would run: dotnet user-secrets set --id by-command, for Api:Password", output);
        Assert.Contains("old-smtp-1", File.ReadAllText(Store("by-file")));

        (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.True(code == 0, output);
        Assert.Contains("3 value(s) changed, 0 problem(s)", output);
        string? Now(string id, string key) => JsonDocument.Parse(File.ReadAllText(Store(id))).RootElement.GetProperty(key).GetString(); // the command writes flat keys
        long Id(string old) => store.ListCredentials().Single(c => c.Holds(old)).Id;
        Assert.Equal(values[Id("old-smtp-1")], Now("by-file", "Smtp:Password"));
        Assert.Equal("h\u00fc", Now("by-file", "Smtp:Host"));
        Assert.Equal(values[Id("old-main-2")], ConnectionStringParser.Parse(Now("by-file", "ConnectionStrings:Main")!)!.Password);
        Assert.Equal(values[Id("old-api-3")], Now("by-command", "Api:Password"));
        Assert.Equal(2, Directory.GetFiles(Assert.Single(Directory.GetDirectories(dir.File("run"))), "0*").Length);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Collected_items_go_into_one_script_for_each_host(bool shell)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        var file = Path.Combine(site, "appsettings.json");
        File.WriteAllText(file, """{ "A": { "Password": "old-value-1" }, "B": { "Password": "old-value-2" }, "C": { "Password": "old-value-3" } }""");
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(site));
        long Id(string old) => store.ListCredentials().Single(c => c.Holds(old)).Id;
        long a = Id("old-value-1"), b = Id("old-value-2"), c = Id("old-value-3");

        var collected = new RemediationCollection();
        collected.Add(new([a, b], "both", "first"));
        collected.Add(new([c], "C", "third"));
        collected.Add(new([b], "B", "second")); // entered again on its own: the later value counts
        Assert.Equal([[a], [c], [b]], collected.Entries.Select(e => e.CredentialIds));
        Assert.DoesNotContain("third", collected.Entries[1].ToString());

        // Linked ones entered apart keep their own values.
        store.Link([a, c], "manual", null);
        var script = Assert.Single(store.MakeRemediation(collected.Entries));
        var (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.True(code == 0, output);
        Assert.Equal("""{ "A": { "Password": "first" }, "B": { "Password": "second" }, "C": { "Password": "third" } }""", File.ReadAllText(file));

        collected.Remove(collected.Entries[0]);
        Assert.Equal(2, collected.Entries.Count);
        // One held, one asked for: only the held one is in the script.
        script = Assert.Single(store.MakeRemediation([new([a], "A", "first"), new([b], "B", null)]));
        Assert.Contains("'" + Convert.ToBase64String("first"u8) + ",'", script.Content);
        Assert.Contains("IT HOLDS NEW SECRETS", script.Content);
        Assert.Contains("It asks for the new values", script.Content);
        Assert.Throws<ArgumentException>(() => store.MakeRemediation([]));
        Assert.Throws<ArgumentException>(() => store.CheckRemediation([new([a], "A", "old-value-1")]));
    }
}

/// <summary>Machine keys, and secrets in files of every kind.</summary>
public class RemediationFileTests : RemediationRun
{
    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Scripts_set_the_algorithms_of_a_machine_key_with_its_new_keys(bool shell)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        var file = Path.Combine(site, "web.config");
        var (v, d) = (string.Concat(Enumerable.Repeat("A1", 64)), string.Concat(Enumerable.Repeat("B2", 24)));
        // A template in a comment, with the same keys and an odd quote, stays as it is.
        var template = $"<!-- a \" quote <system.web><machineKey validationKey=\"{v}\" decryptionKey=\"{d}\" validation=\"MD5\" /></system.web> -->";
        var text = $"<configuration>\n  {template}\n  <system.web>\n    <machineKey decryptionKey='{d}'\n      validation=\"SHA1\" validationKey=\"{v}\" />\n    {template}\n  </system.web>\n</configuration>\n";
        File.WriteAllText(file, text);
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(site));
        var plan = store.PlanRemediation([store.ListCredentials()[0].Id], true);
        Assert.Equal(2, plan.Items.Count);
        Assert.Contains(plan.Items, i => i.MachineKey!.Now.SequenceEqual(["SHA1"]));
        var choice = new MachineKeyChoice("HMACSHA512", "AES-192", "Framework45");
        var values = plan.Items.ToDictionary(i => i.MachineKey!.Validation, i => choice.NewKey(i.MachineKey!));
        var script = Assert.Single(store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, values[i.MachineKey!.Validation]) { MachineKey = choice })]));

        var dry = Run(script, dir.File("run"), apply: false, shell);
        Assert.True(dry.Code == 0, dry.Output);
        Assert.Contains("validation=\"SHA1\"", dry.Output);
        Assert.Contains("validation=\"HMACSHA512\"", dry.Output);
        Assert.DoesNotContain(v, dry.Output);
        Assert.Equal(text, File.ReadAllText(file));

        var real = Run(script, dir.File("run"), apply: true, shell);
        Assert.True(real.Code == 0, real.Output);
        var after = File.ReadAllText(file);
        Assert.Equal(2, Regex.Count(after, Regex.Escape(template)));
        var key = XDocument.Parse(after).Descendants("machineKey").Single();
        Assert.Equal((values[true], values[false], "HMACSHA512", "AES", "Framework45"),
            (key.Attribute("validationKey")!.Value, key.Attribute("decryptionKey")!.Value, key.Attribute("validation")!.Value, key.Attribute("decryption")!.Value, key.Attribute("compatibilityMode")!.Value));

        Assert.Equal(0, Run(script, dir.File("run"), apply: true, shell).Code); // again: nothing left to do
        Assert.Equal(after, File.ReadAllText(file));
        File.WriteAllText(file, after.Replace("HMACSHA512", "SHA1")); // the keys are there already, the algorithm isn't
        Assert.Equal(0, Run(script, dir.File("run"), apply: true, shell).Code);
        Assert.Equal(after, File.ReadAllText(file));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Scripts_change_the_secret_in_any_text_file_and_nothing_else(bool shell)
    {
        using var dir = new TempDir();
        var site = dir.File("site");
        foreach (var (file, text) in AnyFiles)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(site, file))!);
            File.WriteAllText(Path.Combine(site, file), text);
        }
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        var first = await Scan(site);
        store.Ingest(first);
        var all = store.ListCredentials().ToList();
        var plan = store.PlanRemediation([.. all.Select(c => c.Id)], false);
        Assert.Empty(plan.Manual);
        Assert.Equal(AnyFiles.Sum(f => Regex.Count(f.Text, "old-")) + InBase64.Length, plan.Edits.Count + 0);

        // Lines added since the scan: the setting is found by its name.
        var env = Path.Combine(site, ".env");
        File.WriteAllText(env, "# new\n# lines\n" + File.ReadAllText(env));

        var n = 0;
        var values = plan.Items.ToDictionary(i => i.Key, i => $"n3w-Val_{n++}.x");
        var script = Assert.Single(store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, values[i.Key]))]));
        var before = Directory.GetFiles(site, "*", SearchOption.AllDirectories).ToDictionary(f => f, File.ReadAllText);
        var dry = Run(script, dir.File("run"), apply: false, shell);
        Assert.True(dry.Code == 0, dry.Output);
        Assert.DoesNotContain("old-", dry.Output.Replace(dir.Path, ""));
        Assert.All(before, f => Assert.Equal(f.Value, File.ReadAllText(f.Key)));
        var real = Run(script, dir.File("run"), apply: true, shell);
        Assert.True(real.Code == 0, real.Output);

        // Put the old ones back in the result, and it is the file as it was.
        var after = await Scan(site);
        foreach (var e in plan.Edits)
        {
            var old = first.Findings.Single(f => f.FilePath == e.File && f.Location == e.Location).Value!;
            var found = after.Findings.SingleOrDefault(f => f.FilePath == e.File && f.Location == e.Location);
            Assert.True(values[e.Item] == found?.Value, $"{e.File} {e.Location}: {found?.Value}\n{File.ReadAllText(e.File)}");
            string B(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
            var now = File.ReadAllText(e.File);
            var back = now.Replace(B("ci:" + values[e.Item]), B("ci:" + old)).Replace(B(values[e.Item]), B(old)).Replace(values[e.Item], old);
            Assert.NotEqual(now, back);
            File.WriteAllText(e.File, back);
        }
        Assert.All(before, f => Assert.Equal(f.Value, File.ReadAllText(f.Key)));
    }
}

internal static class RemediationTestExtensions
{
    /// <summary>What the viewers do: every item of the plan that has a new value, or all of them when the script is to ask.</summary>
    public static IReadOnlyList<RemediationScript> MakeRemediation(this CredentialStore store, IReadOnlyCollection<long> ids, bool wholeGroup, IReadOnlyDictionary<long, string>? values) =>
        store.MakeRemediation(store.PlanRemediation(ids, wholeGroup).Items.Where(i => i.Places > 0 && (values is null || !string.IsNullOrEmpty(values.GetValueOrDefault(i.Key))))
            .Select(i => new RemediationEntry(i.CredentialIds, i.Label, values?[i.Key])).ToList());
}
