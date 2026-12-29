// Writes the SBOM (list of every package inside) of a published program, as CycloneDX JSON. scripts/publish.ps1 and publish.sh use it.
// Usage: dotnet run scripts/sbom.cs -- <name>.deps.json <program> <output.cdx.json>
// The build's deps.json has every package that goes in, also the .NET runtime, with its version and hash. Licenses come from the packages themselves.
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;

var (depsFile, program, output) = (args[0], args[1], args[2]);
var deps = JsonNode.Parse(File.ReadAllText(depsFile))!;
var target = deps["targets"]![(string)deps["runtimeTarget"]!["name"]!]!.AsObject();
var libraries = deps["libraries"]!.AsObject();
var own = libraries.Where(l => (string?)l.Value!["type"] == "project").Select(l => l.Key).ToHashSet();
var main = Path.GetFileName(depsFile)[..^".deps.json".Length];
var root = target.First(l => l.Key.StartsWith(main + "/", StringComparison.OrdinalIgnoreCase)).Key;

var components = new JsonArray();
foreach (var (key, library) in libraries.Where(l => l.Key != root).OrderBy(l => l.Key, StringComparer.OrdinalIgnoreCase))
{
    var (name, version) = Split(key);
    var component = new JsonObject { ["type"] = "library", ["bom-ref"] = Ref(key), ["name"] = name, ["version"] = version };
    if (!own.Contains(key))
    {
        if (License(name, version) is { } license) component["licenses"] = new JsonArray(license);
        component["purl"] = Ref(key);
        if ((string?)library!["sha512"] is ['s', 'h', 'a', '5', '1', '2', '-', ..] hash)
            component["hashes"] = new JsonArray(new JsonObject { ["alg"] = "SHA-512", ["content"] = Convert.ToHexStringLower(Convert.FromBase64String(hash["sha512-".Length..])) });
    }
    components.Add((JsonNode)component);
}

var dependencies = new JsonArray();
foreach (var (key, library) in target)
{
    var needs = (library!["dependencies"]?.AsObject() ?? []).Select(d => $"{d.Key}/{d.Value}").Where(libraries.ContainsKey).Select(d => (JsonNode)Ref(d)).ToArray();
    dependencies.Add((JsonNode)new JsonObject { ["ref"] = Ref(key), ["dependsOn"] = new JsonArray(needs) });
}

// The web viewer's docking script is a file of the source and no package.
if (main == "rekey")
{
    var script = Path.Combine("src", "Rekey.Tool", "wwwroot", "lib", "dockview-core.min.js");
    var version = File.ReadLines(script).First(l => l.Contains("@version")).Split(' ', StringSplitOptions.RemoveEmptyEntries)[^1];
    components.Add((JsonNode)new JsonObject
    {
        ["type"] = "library", ["bom-ref"] = "pkg:npm/dockview-core@" + version, ["name"] = "dockview-core", ["version"] = version,
        ["licenses"] = new JsonArray(new JsonObject { ["license"] = new JsonObject { ["id"] = "MIT" } }), ["purl"] = "pkg:npm/dockview-core@" + version,
    });
    dependencies.First(d => (string?)d!["ref"] == Ref(root))!["dependsOn"]!.AsArray().Add((JsonNode)("pkg:npm/dockview-core@" + version));
}

// SQLite is compiled into a package, whose own version says nothing about it. This is how a search for a vulnerable SQLite finds it.
if (libraries.Select(l => l.Key).FirstOrDefault(k => k.StartsWith("SQLite3MC.PCLRaw.bundle/", StringComparison.OrdinalIgnoreCase)) is { } sqlite)
{
    var about = Regex.Match(File.ReadAllText(Nuspec(Split(sqlite).Name, Split(sqlite).Version)), @"based on SQLite (\d+(\.\d+)+)");
    if (!about.Success) throw new InvalidDataException(sqlite + " no longer says which SQLite is in it. Change scripts/sbom.cs.");
    var version = about.Groups[1].Value;
    components.Add((JsonNode)new JsonObject
    {
        ["type"] = "library", ["bom-ref"] = "pkg:generic/sqlite@" + version, ["name"] = "sqlite", ["version"] = version,
        ["licenses"] = new JsonArray(new JsonObject { ["license"] = new JsonObject { ["name"] = "Public domain" } }),
        ["cpe"] = $"cpe:2.3:a:sqlite:sqlite:{version}:*:*:*:*:*:*:*", ["purl"] = "pkg:generic/sqlite@" + version,
    });
    dependencies.First(d => (string?)d!["ref"] == Ref(sqlite))!["dependsOn"]!.AsArray().Add((JsonNode)("pkg:generic/sqlite@" + version));
}

using var bytes = File.OpenRead(program);
var bom = new JsonObject
{
    ["$schema"] = "http://cyclonedx.org/schema/bom-1.6.schema.json",
    ["bomFormat"] = "CycloneDX", ["specVersion"] = "1.6", ["serialNumber"] = "urn:uuid:" + Guid.NewGuid(), ["version"] = 1,
    ["metadata"] = new JsonObject
    {
        ["timestamp"] = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
        ["component"] = new JsonObject
        {
            ["type"] = "application", ["bom-ref"] = Ref(root), ["name"] = Path.GetFileName(program), ["version"] = Split(root).Version,
            ["hashes"] = new JsonArray(new JsonObject { ["alg"] = "SHA-256", ["content"] = Convert.ToHexStringLower(SHA256.HashData(bytes)) }),
        },
    },
    ["components"] = components, ["dependencies"] = dependencies,
};
File.WriteAllText(output, bom.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
Console.WriteLine($"{Path.GetFileName(output)}: {components.Count} packages");

static (string Name, string Version) Split(string key)
{
    var (name, version) = (key[..key.IndexOf('/')], key[(key.IndexOf('/') + 1)..]);
    return (name.StartsWith("runtimepack.", StringComparison.Ordinal) ? name["runtimepack.".Length..] : name, version);
}

string Ref(string key)
{
    var (name, version) = Split(key);
    return own.Contains(key) ? key : $"pkg:nuget/{name}@{Uri.EscapeDataString(version)}";
}

static string Nuspec(string name, string version)
{
    var packages = Environment.GetEnvironmentVariable("NUGET_PACKAGES") is { Length: > 0 } set ? set
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
    return Path.Combine(packages, name.ToLowerInvariant(), version.ToLowerInvariant(), name.ToLowerInvariant() + ".nuspec");
}

static JsonNode? License(string name, string version)
{
    var file = Nuspec(name, version);
    if (!File.Exists(file)) return null;
    var about = XDocument.Load(file).Root!.Elements().First().Elements();
    if (about.FirstOrDefault(e => e.Name.LocalName == "license") is { } license)
        return (string?)license.Attribute("type") == "expression" ? new JsonObject { ["expression"] = license.Value } : new JsonObject { ["license"] = new JsonObject { ["name"] = "In the package: " + license.Value } };
    return about.FirstOrDefault(e => e.Name.LocalName == "licenseUrl") is { } url ? new JsonObject { ["license"] = new JsonObject { ["name"] = url.Value } } : null;
}
