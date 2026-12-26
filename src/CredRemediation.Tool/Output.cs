using System.Text;
using CredRemediation.Store;

namespace CredRemediation.Tool;

internal static class Output
{
    public static void Table(IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows, int maxWidth = 60)
    {
        var data = rows.Select(r => r.Select(c => Clip(c ?? "", maxWidth)).ToArray()).ToList();
        var widths = headers.Select((h, i) => Math.Max(h.Length, data.Count == 0 ? 0 : data.Max(r => r[i].Length))).ToArray();
        Console.WriteLine(string.Join("  ", headers.Select((h, i) => h.PadRight(widths[i]))).TrimEnd());
        Console.WriteLine(string.Join("  ", widths.Select(w => new string('-', w))));
        foreach (var r in data) Console.WriteLine(string.Join("  ", r.Select((c, i) => c.PadRight(widths[i]))).TrimEnd());
    }

    private static string Clip(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    public static string Csv(IEnumerable<string?> cells) =>
        string.Join(',', cells.Select(c =>
        {
            c ??= "";
            // Neutralize spreadsheet formula injection from values that came off a compromised host.
            if (c.Length > 0 && "=+-@\t\r".Contains(c[0])) c = "'" + c;
            return c.Contains(',') || c.Contains('"') || c.Contains('\n') ? "\"" + c.Replace("\"", "\"\"") + "\"" : c;
        }));

    public static void WriteCredentialsCsv(TextWriter w, IEnumerable<CredentialRow> rows, bool includeSecrets)
    {
        w.WriteLine(Csv(["id", "group", "status", "kind", "name", "display_name", "service", "host", "port", "instance", "login",
            includeSecrets ? "secret" : "masked", "hosts", "occurrences", "first_seen", "last_seen", "rotated_at", "status_note"]));
        foreach (var c in rows)
            w.WriteLine(Csv([c.Id.ToString(), c.GroupId?.ToString(), c.Status, c.Kind, c.Name, c.DisplayName, c.Service, c.EndpointHost,
                c.EndpointPort?.ToString(), c.EndpointInstance, c.EndpointLogin, includeSecrets ? c.SecretValue : c.Masked, c.Hosts,
                c.Occurrences.ToString(), c.FirstSeen, c.LastSeen, c.RotatedAt, c.StatusNote]));
    }
}
