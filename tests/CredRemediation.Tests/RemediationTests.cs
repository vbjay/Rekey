using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Store;

namespace CredRemediation.Tests;

/// <summary>Runs the generated scripts on real files and reads the result with other parsers than the scripts' own.</summary>
public class RemediationTests
{
    private static readonly string? Python = OperatingSystem.IsWindows() ? ToolFinder.Find("python.exe") : ToolFinder.Find("python3");

    public static TheoryData<bool> Kinds()
    {
        var d = new TheoryData<bool>();
        if (OperatingSystem.IsWindows()) d.Add(false);
        if (Python is not null) d.Add(true);
        return d;
    }

    public static readonly string[] Difficult =
    [
        "quote\"inside1", "it's;\"both\"", "x&y<z>&amp;", @"back\slash\\n\u0041", "$env:X $(whoami) `tick`", "pass word", "=leading", "'single'", "\"double\"", "p''q\"\"r",
        "\u00fcn\u00ef\u20ac\U0001F600", "%41+b@c:d/e#f?g", ",comma,|pipe^%PATH%!", "';DROP TABLE x;--", "ends\\", "2026-01-01T00:00:00", "@@PLAN@@", "\u2018smart\u2019\u201c",
    ];

    private const string Awkward = """
        <?xml version="1.0"?>
        <!-- <add name="Main" connectionString="Server=a;User Id=u;Password=old-Main-1" /> stays -->
        <configuration>
          <connectionStrings>
            <add name='Main' connectionString='Server=a;User Id=u;Password=old-Main-1;App="x;Password=no"'/>
            <add connectionString="Server=b;Uid=u2; PWD = &quot;old;Quoted&quot;&quot;2&quot; ;Database=d" name="Quo&quot;ted" />
            <add name="Entity" providerName="System.Data.EntityClient" connectionString="metadata=res://*/A.csdl;provider=System.Data.SqlClient;provider connection string=&quot;data source=c;user id=u3;password=old-Entity-3;App=EF&quot;" />
            <add name="EntityQuoted" connectionString="metadata=res://*/A.csdl;provider=System.Data.SqlClient;provider connection string='data source=c4;user id=u4;password=&quot;old;Entity4&quot;'" />
            <add name="Storage" connectionString="DefaultEndpointsProtocol=https;AccountName=acc;AccountKey=b2xkLXN0b3JhZ2Uta2V5LW5vdC1yZWFs==;EndpointSuffix=core.windows.net" />
          </connectionStrings>
          <location path="a"><appSettings><add key="ServicePassword" value="old&amp;Service&#45;4" /></appSettings></location>
          <location path="b"><appSettings><add value="another-one-5" key="ServicePassword"/></appSettings></location>
          <appSettings>
            <add key="$(calc)'; Remove-Item x; '# Password" value="old-Hostile-6" />
            <add key="Same1Password" value="old-Same-7"/><add key="PageSize"   value="20" />
            <!-- é -->
          </appSettings>
          <applicationSettings><My.Settings><setting name="ApiPassword" serializeAs="String"><value>old-Setting-8</value></setting></My.Settings></applicationSettings>
          <system.net><mailSettings><smtp><network host="mail" userName="m"
             password="old-Mail-9"/></smtp></mailSettings></system.net>
        </configuration>
        """;

    private const string Json = """
        {
          // "Password": "old-Json-1"
          "Smtp": { "Host": "h", "User": "u", "Password": "old-Json-1", "Ports": [ 1, 2, { "x": "]" } ], },
          "Flat:Api:Password": "old\u002dFlat\"2",
          "List": [ { "Password": "old-List-3" }, { "Password": "old-List-4" } ], /* } */
          "Mongo": { "Url": "mongodb://app:old%21Mongo5@m1:27017,m2/db?x=1" },
          "ConnectionStrings": { "Default": "Host=pg;Username=u;Password='old;Pg''6';Database=d" }
        }
        """;

    private static async Task<GatherBundle> Scan(string dir) =>
        await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir], ResolveDns = false, MachineNameOverride = Environment.MachineName });

    /// <summary>The secret at a place, read without the scripts' or analyzers' own code for finding places.</summary>
    private static List<string?> Read(RemediationEdit e)
    {
        var bytes = File.ReadAllBytes(e.File);
        List<string> values = [];
        if (e.Kind == "xml")
        {
            foreach (var x in XDocument.Load(new MemoryStream(bytes)).Descendants())
            {
                string Path(XElement? y) => y is null ? "" : string.Join('/', y.AncestorsAndSelf().Reverse().Select(a => a.Name.LocalName));
                foreach (var a in x.Attributes()) if ($"{Path(x)}/@{a.Name.LocalName}" == e.Location) values.Add(a.Value);
                if ($"{Path(x.Parent)}/add[@name='{(string?)x.Attribute("name")}']" == e.Location) values.Add((string)x.Attribute("connectionString")!);
                if ($"{Path(x.Parent)}/add[@key='{(string?)x.Attribute("key")}']" == e.Location) values.Add((string)x.Attribute("value")!);
                if ($"{Path(x.Parent)}/setting[@name='{(string?)x.Attribute("name")}']" == e.Location) values.Add(x.Element("value")!.Value);
            }
        }
        else
        {
            using var r = new StreamReader(new MemoryStream(bytes), true);
            using var doc = JsonDocument.Parse(r.ReadToEnd(), new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            void Walk(JsonElement j, string at)
            {
                if (j.ValueKind == JsonValueKind.Object) foreach (var p in j.EnumerateObject()) Walk(p.Value, $"{at}:{p.Name}");
                else if (j.ValueKind == JsonValueKind.Array) { var i = 0; foreach (var x in j.EnumerateArray()) Walk(x, $"{at}:{i++}"); }
                else if (at == ":" + e.Location) values.Add(j.GetString()!);
            }
            Walk(doc.RootElement, "");
        }
        return values.Select(v => UriCredentialParser.TryParse(v, out var u) ? u.Password
            : e.Component is not null ? ConnectionStringParser.Parse(v)!.OtherSecrets.Single(s => s.Key.Equals(e.Component, StringComparison.OrdinalIgnoreCase)).Value
            : e.Location.Contains("onnectionStrings", StringComparison.Ordinal) ? ConnectionStringParser.Parse(v)?.Password : v).ToList();
    }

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

    private Dictionary<string, string> _environment = [];

    private bool _utf8Console;

    private (int Code, string Output) Run(RemediationScript s, string dir, bool apply, bool shell, params string[] more)
    {
        var file = Path.Combine(dir, s.FileName);
        Directory.CreateDirectory(dir);
        File.WriteAllText(file, s.Content);
        Assert.All(s.Content, c => Assert.True(c < 127));
        ProcessStartInfo psi;
        if (shell)
        {
            // The part that sh hands to Python.
            var program = Regex.Match(s.Content, @"<<'CREDREM_END'\n([\s\S]*)\nCREDREM_END\n").Groups[1].Value;
            File.WriteAllText(file + ".py", program);
            psi = new(Python!) { ArgumentList = { "-I", file + ".py" }, Environment = { ["CREDREM_SCRIPT"] = file, ["PYTHONIOENCODING"] = "utf-8" } };
            if (apply) psi.ArgumentList.Add("--apply");
        }
        else
        {
            psi = new("powershell.exe") { ArgumentList = { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass" } };
            if (_utf8Console) psi.ArgumentList.Add("-Command");
            else psi.ArgumentList.Add("-File");
            psi.ArgumentList.Add(_utf8Console ? $"[Console]::InputEncoding = [Text.Encoding]::UTF8; & '{file}' {(apply ? "-Apply" : "")}; exit $LASTEXITCODE" : file);
            if (apply && !_utf8Console) psi.ArgumentList.Add("-Apply");
        }
        foreach (var m in more) psi.ArgumentList.Add(m);
        foreach (var (k, v) in _environment) psi.Environment[k] = v;
        psi.RedirectStandardOutput = psi.RedirectStandardError = psi.RedirectStandardInput = true;
        psi.CreateNoWindow = true; // a console of its own: programs that share one also share its encoding
        using var p = Process.Start(psi)!;
        p.StandardInput.Close();
        var (o, e) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
        Assert.True(p.WaitForExit(120_000));
        return (p.ExitCode, o.Result + e.Result);
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Scripts_put_difficult_values_in_every_kind_of_place(bool shell)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        File.WriteAllText(Path.Combine(site, "web.config"), Awkward.ReplaceLineEndings("\r\n"), new UTF8Encoding(true));
        File.WriteAllText(Path.Combine(site, "appsettings.json"), Json.ReplaceLineEndings("\n"), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(site, "appsettings.Utf16.json"), """{ "Wide": { "Password": "old-Wide-1" } }""", Encoding.Unicode);
        File.WriteAllBytes(Path.Combine(site, "app.config"), Encoding.Latin1.GetBytes("""<?xml version="1.0" encoding="iso-8859-1"?><configuration><!-- é --><appSettings><add key="OldPassword" value="old-Latin-1"/></appSettings></configuration>"""));
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.ShellOnlyForTest = shell;
        store.Ingest(await Scan(site));
        var ids = store.ListCredentials().Select(c => c.Id).ToList();
        var plan = store.PlanRemediation(ids, false);
        Assert.True(plan.Edits.Count == 18, string.Join("\n", plan.Edits.Select(e => e.Location + " " + e.Component)));
        Assert.Empty(plan.Manual);
        var before = Directory.GetFiles(site).ToDictionary(f => f, File.ReadAllBytes);

        for (var round = 0; round < Difficult.Length; round += 3)
        {
            var values = plan.Items.Select((i, n) => (i.Key, Value: Difficult[(n + round) % Difficult.Length] + n)).ToDictionary(x => x.Key, x => x.Value);
            var script = Assert.Single(store.MakeRemediation(ids, false, values));
            var run = dir.File($"run{round}");

            // Without options it is a dry run: it touches nothing, and makes no backup.
            var (code, output) = Run(script, run, false, shell);
            Assert.True(code == 0, output);
            Assert.Contains("18 value(s) would change, 0 problem(s)", output);
            Assert.Contains("DRY RUN", output);
            Assert.Contains("- Server=a;User Id=u;Password=<old secret>;App=", output);
            Assert.Contains("+ Server=a;User Id=u;Password=<new secret", output);
            Assert.Equal(18, Regex.Matches(output, @"^    \+ .*<new secret", RegexOptions.Multiline).Count);
            Assert.DoesNotContain("old-Main-1", output);
            Assert.All(before, b => Assert.Equal(b.Value, File.ReadAllBytes(b.Key)));
            Assert.Empty(Directory.GetDirectories(run));
            Assert.All(values.Values, v => Assert.DoesNotContain(v, output));
            Assert.All(values.Values, v => Assert.DoesNotContain(v, script.Content));

            (code, output) = Run(script, run, true, shell);
            Assert.True(code == 0, output);
            Assert.Contains("18 value(s) changed, 0 problem(s)", output);
            foreach (var e in plan.Edits)
            {
                var found = Read(e);
                Assert.True(found.Contains(values[e.Item]), $"{e.Location}: wanted {values[e.Item]}, found {string.Join(" | ", found)}");
            }
            // The backup holds the files as they were.
            var backup = Assert.Single(Directory.GetDirectories(run));
            Assert.Equal(before.Values.Select(Convert.ToHexString).Order(), Directory.GetFiles(backup, "0*").Select(f => Convert.ToHexString(File.ReadAllBytes(f))).Order());

            // Everything around the values is untouched.
            var web = File.ReadAllText(Path.Combine(site, "web.config"));
            Assert.Contains("Password=old-Main-1\" /> stays -->", web);
            Assert.Contains("App=\"x;Password=no\"'/>", web);
            Assert.Contains("value=\"another-one-5\"", web); // same path in the file, but not the secret that was asked for
            Assert.Contains("<add key=\"PageSize\"   value=\"20\" />\r\n    <!-- é -->", web);
            Assert.Equal(0xEF, File.ReadAllBytes(Path.Combine(site, "web.config"))[0]);
            Assert.Contains("// \"Password\": \"old-Json-1\"", File.ReadAllText(Path.Combine(site, "appsettings.json")));
            Assert.Contains((byte)0xE9, File.ReadAllBytes(Path.Combine(site, "app.config")));

            // Again changes nothing more.
            (code, output) = Run(script, run, true, shell);
            Assert.True(code == 0, output);
            Assert.Contains("0 value(s) changed, 0 problem(s)", output);
            foreach (var (f, b) in before) File.WriteAllBytes(f, b);
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Scripts_leave_alone_what_is_not_the_old_secret(bool shell)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        var file = Path.Combine(site, "appsettings.json");
        File.WriteAllText(file, """{ "A": { "Password": "old-value-1" }, "B": { "Password": "old-value-2" }, "C": { "Password": "old-value-3" } }""");
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.ShellOnlyForTest = shell;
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

        // The right name, but the scan was of another computer.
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
        Host("lin\n1; rm -rf /", "Ubuntu", F("/srv/$(x)\n/appsettings.json", "Two:Password", "two-old"), F("https://v01.vault.azure.net/secrets/x", "x", "vault-old", analyzer: "azure-key-vault"),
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
        Assert.Equal((1, 2), (plan.Edits.Count, plan.Manual.Count));
        Assert.Equal((CredentialStore.VaultHost, "v01", "x"), (plan.Edits[0].Host, plan.Edits[0].Vault, plan.Edits[0].Location));
        Assert.Contains(plan.Manual, m => m.Step.Contains("aspnet_regiis"));
        Assert.Throws<InvalidOperationException>(() => s.MakeRemediation([new([Id("three-old")], "three", null)]));

        foreach (var bad in new[] { "", "a\nb", " x", "one-old" })
            Assert.Throws<ArgumentException>(() => s.MakeRemediation([one], false, new Dictionary<long, string> { [one] = bad }));

        // Once the new value has been gathered, that place needs nothing more.
        Host("WEB01", "Windows", F(@"C:\a\appsettings.json", "One:Password", "one-new"));
        Assert.DoesNotContain(s.PlanRemediation([one], false).Edits, e => e.File.StartsWith('C'));
    }

    [Theory]
    [InlineData("Smtp:Password", "Smtp--Password")]
    [InlineData("ConnectionStrings__Main", "ConnectionStrings--Main")]
    [InlineData("Plain-1", "Plain-1")]
    [InlineData("has space", null)]
    [InlineData("a.b", null)]
    public void Setting_names_are_translated_to_what_a_vault_accepts(string key, string? expected) => Assert.Equal(expected, KeyVaultCollector.SecretNameFor(key));

    /// <summary>Behaves like az for the commands the scripts use: @name is a file, and a new version has only what it is given.</summary>
    private const string FakeAz = """
        import json, os, sys
        home = os.environ['FAKE_AZ']
        state = json.load(open(home + '/state.json', encoding='utf-8'))
        open(home + '/log.txt', 'a', encoding='utf-8').write(json.dumps(sys.argv[1:]) + '\n')
        args = [open(a[1:], encoding='utf-8', newline='').read() if a[0] == '@' else a for a in sys.argv[1:]]
        def save(): json.dump(state, open(home + '/state.json', 'w', encoding='utf-8'))
        def of(n): return args[args.index(n) + 1]
        if args[:2] == ['account', 'get-access-token']:
            if not state['in']: sys.exit("ERROR: Please run 'az login' to setup account.")
        elif args[0] == 'login':
            state['in'] = state['can']; save(); sys.exit(0 if state['can'] else 1)
        else:
            assert state['in']
            key = of('--vault-name') + '/' + of('--name')
            if key not in state['secrets']: sys.exit('ERROR: (SecretNotFound) no ' + key)
            s = state['secrets'][key]
            if args[2] == 'download': open(of('--file'), 'x', encoding='utf-8', newline='').write(s['value'])
            elif args[2] == 'show': print(json.dumps({'type': s.get('type'), 'tags': s.get('tags'), 'expires': s.get('expires')}))
            elif args[2] == 'set':
                n = {'value': of('--value')}
                if '--content-type' in args: n['type'] = of('--content-type')
                if '--tags' in args: n['tags'] = dict(t.split('=', 1) for t in args[args.index('--tags') + 1:args.index('--only-show-errors')])
                state['secrets'][key] = n; save()
        """;

    [Theory]
    [MemberData(nameof(Kinds))]
    public void Vault_secrets_are_changed_with_az_after_one_sign_in(bool shell)
    {
        if (Python is null) return;
        using var dir = new TempDir();
        var home = Directory.CreateDirectory(dir.File("az")).FullName;
        File.WriteAllText(Path.Combine(home, "fake.py"), FakeAz);
        File.WriteAllText(Path.Combine(home, "az.cmd"), $"@\"{Python}\" -I \"%~dp0fake.py\" %*\r\n");
        File.WriteAllText(Path.Combine(home, "az"), $"#!/bin/sh\nexec \"{Python}\" -I \"$(dirname \"$0\")/fake.py\" \"$@\"\n");
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(Path.Combine(home, "az"), (UnixFileMode)0b111_101_101);
        var temp = Directory.CreateDirectory(dir.File("temp")).FullName;
        _environment = new() { ["FAKE_AZ"] = home, ["PATH"] = home + Path.PathSeparator + Environment.GetEnvironmentVariable("PATH"), ["TEMP"] = temp, ["TMP"] = temp, ["TMPDIR"] = temp };
        void State(object s) => File.WriteAllText(Path.Combine(home, "state.json"), JsonSerializer.Serialize(s));
        JsonElement Secret(string key) => JsonDocument.Parse(File.ReadAllText(Path.Combine(home, "state.json"))).RootElement.GetProperty("secrets").GetProperty(key);
        List<string[]> Log() => File.Exists(Path.Combine(home, "log.txt")) ? File.ReadAllLines(Path.Combine(home, "log.txt")).Select(l => JsonSerializer.Deserialize<string[]>(l)!).ToList() : [];
        var tags = new Dictionary<string, string> { ["owner"] = "a & \"b\" %PATH% \u00fc", ["empty"] = "" };
        var full = new Dictionary<string, object>
        {
            ["vault-one/Smtp--Password"] = new { value = "old-smtp-1", type = "text & <plain>", tags, expires = "2027-01-01T00:00:00+00:00" },
            ["vault-two/ConnectionStrings--Main"] = new { value = "Server=\u20ac;User Id=u;Password='old;main2';Database=d" },
        };
        State(new { @in = false, can = true, secrets = full });

        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.ShellOnlyForTest = shell;
        Finding F(string vault, string name, string value) => new() { Analyzer = KeyVaultCollector.AnalyzerName, FilePath = $"https://{vault}.vault.azure.net/secrets/{name}", Location = name, Name = name, Kind = CredentialKind.Password, Value = value };
        foreach (var host in new[] { "A", "B" }) // read from two computers, still one place
            store.Ingest(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow, Host = new() { MachineName = host, OsDescription = "Windows" }, Findings = [F("vault-one", "Smtp--Password", "old-smtp-1"), F("vault-two", "ConnectionStrings--Main", "old;main2")] });
        var smtp = store.ListCredentials().Single(c => c.Holds("old-smtp-1")).Id;
        var main = store.ListCredentials().Single(c => c.Holds("old;main2")).Id;
        const string NewSmtp = "n\"e'w;1 & %PATH% \u00fc\\", NewMain = "it's;\"new\"";
        var script = Assert.Single(store.MakeRemediation([smtp, main], false, new Dictionary<long, string> { [smtp] = NewSmtp, [main] = NewMain }));
        Assert.Equal($"remediate-Azure-Key-Vault-{smtp}-{main}.{(shell ? "sh" : "ps1")}", script.FileName);

        // Dry run: signs in once, only reads.
        var (code, output) = Run(script, dir.File("run"), false, shell);
        Assert.True(code == 0, output);
        Assert.Contains("Smtp--Password (Smtp:Password to .NET programs)", output);
        Assert.Contains("would run: az keyvault secret set --vault-name vault-two --name ConnectionStrings--Main", output);
        Assert.Contains("DRY RUN, nothing was changed: 2 value(s) would change", output);
        Assert.Single(Log(), l => l[0] == "login");
        Assert.DoesNotContain(Log(), l => l.Contains("set"));
        Assert.Equal("old-smtp-1", Secret("vault-one/Smtp--Password").GetProperty("value").GetString());

        // For real: the session is used again, and what the old version had is kept.
        (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.True(code == 0, output);
        Assert.Single(Log(), l => l[0] == "login");
        var s = Secret("vault-one/Smtp--Password");
        Assert.Equal(NewSmtp, s.GetProperty("value").GetString());
        Assert.Equal("text & <plain>", s.GetProperty("type").GetString());
        Assert.Equal(tags, s.GetProperty("tags").Deserialize<Dictionary<string, string>>());
        Assert.Contains("had an expiry date", output);
        var after = Secret("vault-two/ConnectionStrings--Main").GetProperty("value").GetString()!;
        Assert.Equal(NewMain, ConnectionStringParser.Parse(after)!.Password);
        Assert.StartsWith("Server=\u20ac;User Id=u;", after);
        Assert.All(Log().SelectMany(l => l), a => Assert.DoesNotContain("new", a)); // no secret on a command line
        Assert.Empty(Directory.GetFileSystemEntries(temp, "credrem-*"));

        // Not signed in: nothing happens, and nothing is left behind.
        State(new { @in = false, can = false, secrets = full });
        (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.Equal(2, code);
        Assert.Contains("Not signed in to Azure", output);
        Assert.Equal("old-smtp-1", Secret("vault-one/Smtp--Password").GetProperty("value").GetString());
        Assert.Empty(Directory.GetFileSystemEntries(temp, "credrem-*"));

        // A secret that is gone is a problem, and the other one is still changed.
        State(new { @in = true, can = true, secrets = full.Skip(1).ToDictionary() });
        (code, output) = Run(script, dir.File("run"), true, shell);
        Assert.Equal(1, code);
        Assert.Contains("SecretNotFound", output);
        Assert.Contains("1 value(s) changed, 1 problem(s)", output);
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
        store.ShellOnlyForTest = shell;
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

internal static class RemediationTestExtensions
{
    /// <summary>What the viewers do: every item of the plan that has a new value, or all of them when the script is to ask.</summary>
    public static IReadOnlyList<RemediationScript> MakeRemediation(this CredentialStore store, IReadOnlyCollection<long> ids, bool wholeGroup, IReadOnlyDictionary<long, string>? values) =>
        store.MakeRemediation(store.PlanRemediation(ids, wholeGroup).Items.Where(i => i.Places > 0 && (values is null || !string.IsNullOrEmpty(values.GetValueOrDefault(i.Key))))
            .Select(i => new RemediationEntry(i.CredentialIds, i.Label, values?[i.Key])).ToList());
}
