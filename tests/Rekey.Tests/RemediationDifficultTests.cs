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

/// <summary>Reads what the scripts wrote with other parsers than the scripts' own.</summary>
public class RemediationDifficultTests : RemediationRun
{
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

    /// <summary>The values move three places in each round, so that every kind of place gets many of them.</summary>
    public static TheoryData<bool, int> Rounds()
    {
        var d = new TheoryData<bool, int>();
        foreach (bool shell in Kinds()) for (var round = 0; round < Difficult.Length; round += 3) d.Add(shell, round);
        return d;
    }

    [Theory]
    [MemberData(nameof(Rounds))]
    public async Task Scripts_put_difficult_values_in_every_kind_of_place(bool shell, int round)
    {
        using var dir = new TempDir();
        var site = Directory.CreateDirectory(dir.File("site")).FullName;
        File.WriteAllText(Path.Combine(site, "web.config"), Awkward.ReplaceLineEndings("\r\n"), new UTF8Encoding(true));
        File.WriteAllText(Path.Combine(site, "appsettings.json"), Json.ReplaceLineEndings("\n"), new UTF8Encoding(false));
        File.WriteAllText(Path.Combine(site, "appsettings.Utf16.json"), """{ "Wide": { "Password": "old-Wide-1" } }""", Encoding.Unicode);
        File.WriteAllBytes(Path.Combine(site, "app.config"), Encoding.Latin1.GetBytes("""<?xml version="1.0" encoding="iso-8859-1"?><configuration><!-- é --><appSettings><add key="OldPassword" value="old-Latin-1"/></appSettings></configuration>"""));
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        store.WindowsScriptForTest = !shell;
        store.Ingest(await Scan(site));
        var ids = store.ListCredentials().Select(c => c.Id).ToList();
        var plan = store.PlanRemediation(ids, false);
        Assert.True(plan.Edits.Count == 18, string.Join("\n", plan.Edits.Select(e => e.Location + " " + e.Component)));
        Assert.Empty(plan.Manual);
        var before = Directory.GetFiles(site).ToDictionary(f => f, File.ReadAllBytes);

        var values = plan.Items.Select((i, n) => (i.Key, Value: Difficult[(n + round) % Difficult.Length] + n)).ToDictionary(x => x.Key, x => x.Value);
        var script = Assert.Single(store.MakeRemediation(ids, false, values));
        var run = dir.File("run");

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
    }
}
