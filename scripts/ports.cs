// Updates src/Rekey.Store/ports.tsv, the names of TCP ports in the viewers, from IANA's registry, and shows what changed. Rekey itself never looks them up online.
// Usage: dotnet run scripts/ports.cs                  download the registry
//        dotnet run scripts/ports.cs -- <file.csv>    use a copy you downloaded: service-names-port-numbers.csv
// The file has every name IANA has for a TCP port or range of ports, word for word. Rekey only records open TCP ports, so other protocols are left out, and so are contacts and dates.
// Better names for ports where people expect another program are in HostPorts.cs; they win over this file.
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;

const string Address = "https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv";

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

var lines = rows.Skip(1).Where(r => r.Length >= columns.Length && r[2] == "tcp" && r[0].Length > 0 && First(r[1]) is > 0 and < 65536)
    .OrderBy(r => First(r[1])).Select(r => string.Join('\t', r[1], OneLine(r[0]), OneLine(r[3]))).Distinct().ToList(); // of one port: in the registry's order
if (lines.Count < 5000 || !lines.Any(l => l.StartsWith("22\tssh\t")) || !lines.Any(l => l.StartsWith("443\thttps\t"))) return Stop($"only {lines.Count} names, or well-known ones are missing.");

var file = Path.Combine(Path.GetDirectoryName(Here())!, "..", "src", "Rekey.Store", "ports.tsv");
var before = File.ReadLines(file).Where(l => !l.StartsWith('#')).ToList();
var changes = before.Except(lines).Select(l => (Sign: '-', Line: l)).Concat(lines.Except(before).Select(l => (Sign: '+', Line: l))).OrderBy(c => First(c.Line.Split('\t')[0])).ToList();
if (changes.Count == 0 && before.SequenceEqual(lines)) { Console.WriteLine($"Nothing changed: {lines.Count} names."); return 0; }
foreach (var (sign, line) in changes) Console.WriteLine($"{sign} {line.Replace("\t", "  ")}");

File.WriteAllText(file, $"""
    # TCP port names from the IANA Service Name and Transport Protocol Port Number Registry, {DateTime.UtcNow:yyyy-MM-dd}. Made by scripts/ports.cs.
    # https://www.iana.org/assignments/service-names-port-numbers  Port or range, name and description only.

    """.ReplaceLineEndings("\n") + string.Join('\n', lines) + "\n");
Console.WriteLine($"{changes.Count(c => c.Sign == '-')} lines out, {changes.Count(c => c.Sign == '+')} in: {lines.Count} names in {Path.GetFullPath(file)}. Look at the changes before you commit them.");
return 0;

// The port, or the first one of a range such as 6000-6063. 0 for anything else.
static int First(string ports) => Regex.IsMatch(ports, @"^\d{1,5}(-\d{1,5})?$") ? int.Parse(ports.Split('-')[0], CultureInfo.InvariantCulture) : 0;

static int Stop(string why)
{
    Console.Error.WriteLine($"error: {why} ports.tsv is unchanged.");
    return 1;
}

static string Here([CallerFilePath] string path = "") => path;

// Some texts have line breaks, and the file is one line for each name.
static string OneLine(string text) => Regex.Replace(text, @"[\s\p{C}]+", " ").Trim();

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
