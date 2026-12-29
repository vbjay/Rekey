// Updates src/Rekey.Store/ports.tsv, the names of TCP ports in the viewers, from IANA's registry, and shows what changed. Rekey itself never looks them up online.
// Usage: dotnet run scripts/ports.cs                  download the registry
//        dotnet run scripts/ports.cs -- <file.csv>    use a copy you downloaded: service-names-port-numbers.csv
// Better names for ports where people expect another program are in HostPorts.cs; they win over this file.
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

const string Address = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";
const int Longest = 80;

string csv;
if (args.Length > 0) csv = File.ReadAllText(args[0]);
else
{
    using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(2) };
    csv = await http.GetStringAsync(Address);
}

var rows = Rows(csv).ToList();
string[] columns = ["Service Name", "Port Number", "Transport Protocol", "Description"];
if (rows.Count == 0 || !rows[0].Take(columns.Length).SequenceEqual(columns)) return Stop("this is not the registry, or its columns have changed.");

var ports = new SortedDictionary<int, (string Name, string Description)>();
foreach (var row in rows.Skip(1).Where(r => r.Length >= columns.Length && r[2] == "tcp" && r[0].Length > 0))
    if (int.TryParse(row[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is > 0 and < 65536)
        ports.TryAdd(port, (Clean(row[0]), Short(Clean(row[3])))); // of several names for a port, the registry has the one to use first
if (ports.Count < 5000 || ports.GetValueOrDefault(22).Name != "ssh" || ports.GetValueOrDefault(443).Name != "https") return Stop($"only {ports.Count} ports, or well-known ones are missing.");

var file = Path.Combine(Path.GetDirectoryName(Here())!, "..", "src", "Rekey.Store", "ports.tsv");
var before = File.ReadLines(file).Where(l => !l.StartsWith('#')).Select(l => l.Split('\t')).ToDictionary(c => int.Parse(c[0], CultureInfo.InvariantCulture), c => (Name: c[1], Description: c[2]));
var changes = 0;
foreach (var port in before.Keys.Union(ports.Keys).Order())
{
    var (was, had) = (before.GetValueOrDefault(port), before.ContainsKey(port));
    if (!ports.TryGetValue(port, out var now)) Console.WriteLine($"- {port}  {was.Name}  {was.Description}");
    else if (!had) Console.WriteLine($"+ {port}  {now.Name}  {now.Description}");
    else if (was != now) Console.WriteLine($"~ {port}  {was.Name}  {was.Description}\n    now  {now.Name}  {now.Description}");
    else continue;
    changes++;
}
if (changes == 0) { Console.WriteLine($"Nothing changed: {ports.Count} ports."); return 0; }

var text = new StringBuilder()
    .Append($"# TCP port names from the IANA Service Name and Transport Protocol Port Number Registry, {DateTime.UtcNow:yyyy-MM-dd}. Made by scripts/ports.cs.\n")
    .Append("# https://www.iana.org/assignments/service-names-port-numbers  Port, name and description only.\n");
foreach (var (port, (name, description)) in ports) text.Append(CultureInfo.InvariantCulture, $"{port}\t{name}\t{description}\n");
File.WriteAllText(file, text.ToString());
Console.WriteLine($"{changes} changed, {ports.Count} ports in {Path.GetFullPath(file)}. Look at the changes before you commit them.");
return 0;

static int Stop(string why)
{
    Console.Error.WriteLine($"error: {why} ports.tsv is unchanged.");
    return 1;
}

static string Here([CallerFilePath] string path = "") => path;

// One line of plain text, without IANA's remark about names it had to respell.
static string Clean(string text)
{
    text = Regex.Replace(text, @"\s*IANA assigned this well-formed service name as a replacement for .*", "", RegexOptions.Singleline);
    return Regex.Replace(text, @"[\s\p{C}]+", " ").Trim();
}

static string Short(string text)
{
    if (text.Length <= Longest) return text;
    var end = text.LastIndexOf(' ', Longest - 3);
    return text[..(end > 0 ? end : Longest - 3)].TrimEnd(' ', ',', ';', '-', '(') + "...";
}

// CSV with quoted fields, which can hold commas, line breaks and doubled quotes.
static IEnumerable<string[]> Rows(string csv)
{
    var (row, field, quoted) = (new List<string>(), new StringBuilder(), false);
    for (var i = 0; i < csv.Length; i++)
    {
        var c = csv[i];
        if (quoted)
        {
            if (c != '"') field.Append(c);
            else if (i + 1 < csv.Length && csv[i + 1] == '"') { field.Append('"'); i++; }
            else quoted = false;
        }
        else if (c == '"') quoted = true;
        else if (c is ',' or '\n')
        {
            row.Add(field.ToString().TrimEnd('\r')); field.Clear();
            if (c == '\n') { yield return [.. row]; row.Clear(); }
        }
        else field.Append(c);
    }
    if (field.Length > 0 || row.Count > 0) { row.Add(field.ToString()); yield return [.. row]; }
}
