using System.Text;

namespace Rekey.Store;

/// <summary>
/// Markdown for one credential's details and for a whole-database report. Secrets are always masked: a report is meant to be
/// attached to tickets. Every value comes from gathered hosts, so it is escaped so it can't add links, images, HTML or table cells.
/// </summary>
public static class MarkdownReport
{
    public static string Credential(CredentialDetail d, int headingLevel = 2)
    {
        var sb = new StringBuilder();
        WriteCredential(sb, d, headingLevel);
        return sb.ToString();
    }

    public static async Task<string> FullAsync(IFindings viewer, CredentialFilter? filter = null, DateTimeOffset? now = null)
    {
        var summary = await viewer.SummaryAsync();
        var creds = await viewer.CredentialsAsync(filter);
        var groups = await viewer.GroupsAsync();
        var hosts = await viewer.HostsAsync();
        var farms = await viewer.FarmsAsync();
        var sb = new StringBuilder();

        sb.AppendLine("# Rekey report").AppendLine();
        if (viewer.Demo) sb.AppendLine($"**{ViewerTitle.DemoBanner}**").AppendLine();
        sb.AppendLine($"Generated {(now ?? DateTimeOffset.UtcNow).UtcDateTime:yyyy-MM-dd HH:mm} UTC from the {Esc(summary.Provider)} database. Secret values are masked.").AppendLine();
        if (filter is not null && (filter.Status ?? filter.Kind ?? filter.Host ?? filter.Search ?? filter.Confidence) is not null)
            sb.AppendLine($"Filtered: {Esc(string.Join(", ", new[] { filter.Status, filter.Kind, filter.Host, filter.Search, filter.Confidence is { } c ? $"at least {c.ToLowerInvariant()} confidence" : null }.Where(x => x is not null)))}.").AppendLine();

        sb.AppendLine("## Summary").AppendLine();
        sb.AppendLine("| Measure | Count |").AppendLine("|---|---:|");
        sb.AppendLine($"| Credentials | {summary.Credentials} |");
        sb.AppendLine($"| Still to rotate | {summary.NeedsRotation} |");
        sb.AppendLine($"| Rotated | {summary.Rotated} |");
        sb.AppendLine($"| Hosts | {summary.Hosts} |");
        sb.AppendLine($"| Bundles | {summary.Bundles} |");
        sb.AppendLine($"| Linked groups | {summary.Groups} |").AppendLine();

        sb.AppendLine("### By status").AppendLine();
        sb.AppendLine("| Status | Credentials |").AppendLine("|---|---:|");
        foreach (var g in creds.GroupBy(c => c.Status).OrderBy(g => StatusOrder(g.Key)))
            sb.AppendLine($"| {Cell(g.Key)} | {g.Count()} |");
        sb.AppendLine();

        sb.AppendLine("## All credentials").AppendLine();
        sb.AppendLine("| ID | Status | Kind | Credential | Masked | Hosts | Group |").AppendLine("|---:|---|---|---|---|---|---:|");
        foreach (var c in creds.OrderBy(c => StatusOrder(c.Status)).ThenBy(c => c.Id))
            sb.AppendLine($"| {c.Id} | {Cell(c.Status)} | {Cell(c.Kind)} | {Cell(c.DisplayName)} | {Code(c.Masked)} | {Cell(c.Hosts)} | {c.GroupId?.ToString() ?? ""} |");
        sb.AppendLine();

        if (groups.Count > 0)
        {
            sb.AppendLine("## Linked groups").AppendLine();
            foreach (var g in groups)
            {
                sb.AppendLine($"### Group {g.GroupId}: {Esc(g.Label ?? "")}").AppendLine();
                foreach (var m in g.Members) sb.AppendLine($"- #{m.Id} {Esc(m.DisplayName)} ({Esc(m.Status)})");
                foreach (var r in g.Reasons) sb.AppendLine($"- Why: {Esc(r)}");
                sb.AppendLine();
            }
        }

        sb.AppendLine("## Hosts").AppendLine();
        sb.AppendLine("| Machine | Compromised | FQDN | OS | Web farm | Credentials | Bundles | Last gathered |").AppendLine("|---|---|---|---|---|---:|---:|---|");
        foreach (var h in hosts)
            sb.AppendLine($"| {Cell(h.MachineName)} | {h.VerdictText} | {Cell(h.Fqdn ?? "")} | {Cell(h.Os ?? "")} | {Cell(h.Farm ?? "")} | {h.Credentials} | {h.Bundles} | {Cell(h.LastSeen)} |");
        sb.AppendLine();

        if (farms.Count > 0)
        {
            sb.AppendLine("## Web farms").AppendLine();
            foreach (var f in farms)
            {
                sb.AppendLine($"### {Esc(f.Name)}").AppendLine();
                sb.AppendLine($"Hosts: {Esc(string.Join(", ", f.Hosts))}").AppendLine();
                if (f.Differences.Count == 0) sb.AppendLine("No setting has different secrets on these hosts.").AppendLine();
                WriteDifferences(sb, f.Differences, 4);
            }
        }

        sb.AppendLine("## Credential details").AppendLine();
        foreach (var c in creds.OrderBy(c => StatusOrder(c.Status)).ThenBy(c => c.Id))
            WriteCredential(sb, await viewer.DetailAsync(c.Id), 3);
        return sb.ToString();
    }

    private static void WriteCredential(StringBuilder sb, CredentialDetail d, int level)
    {
        var c = d.Credential;
        var h = new string('#', Math.Clamp(level, 1, 6));
        sb.AppendLine($"{h} #{c.Id} {Esc(c.DisplayName)}").AppendLine();
        sb.AppendLine($"- **Status:** {Esc(c.Status)}{(string.IsNullOrEmpty(c.StatusNote) ? "" : $" ({Esc(c.StatusNote)})")}{(c.RotatedAt is null ? "" : $", rotated {Esc(c.RotatedAt)}")}");
        sb.AppendLine($"- **Kind:** {Esc(c.Kind)} ({Esc(c.Confidence)} confidence)");
        if (c.Endpoint.Length > 0) sb.AppendLine($"- **Endpoint:** {Code(c.Endpoint)}");
        sb.AppendLine($"- **Secret:** {Code(c.Masked)} (masked)");
        sb.AppendLine($"- **Seen:** {Esc(c.FirstSeen)} to {Esc(c.LastSeen)} on {Esc(c.Hosts)}, {c.Occurrences} place(s)");
        sb.AppendLine($"- **Link group:** {c.GroupId?.ToString() ?? "not linked"}");
        if (d.Exposure is { } exposure) sb.AppendLine($"- **Exposure:** {Esc(exposure)}");
        if (d.MachineKey is { } use) sb.AppendLine($"- **Used:** {Esc(use.Text)}");
        if (d.SshKey is { } key) sb.AppendLine($"- **Public key:** {Code(key.Fingerprint)}").AppendLine($"- **Gets in:** {Esc(key.Text)}");
        if (d.Vault is { } vault) sb.AppendLine($"- **In a vault:** {Code(vault.Place)}. {Esc(vault.Text)}");
        sb.AppendLine();

        WriteDifferences(sb, d.Differences, level + 1);
        if (d.Findings.Count > 0)
        {
            sb.AppendLine("Where it was found:").AppendLine();
            sb.AppendLine("| Host | File | Location | File changed (UTC) | Linked from |").AppendLine("|---|---|---|---|---|");
            foreach (var f in d.Findings) sb.AppendLine($"| {Cell(f.Host)} | {Code(f.FilePath)} | {Code(f.Location)} | {Cell(f.FileChanged ?? "")} | {(f.LinkedFrom is null ? "" : Code(f.LinkedFrom))} |");
            sb.AppendLine();
        }
        if (d.Members.Count > 0)
        {
            sb.AppendLine("Linked with:").AppendLine();
            foreach (var m in d.Members) sb.AppendLine($"- #{m.Credential.Id} {Esc(m.Credential.DisplayName)} ({Esc(m.Credential.Status)}), linked by {Esc(m.LinkedBy)}");
            sb.AppendLine();
        }
        if (d.History.Count > 0)
        {
            sb.AppendLine("Status history:").AppendLine();
            sb.AppendLine("| When (UTC) | From | To | Note |").AppendLine("|---|---|---|---|");
            foreach (var x in d.History) sb.AppendLine($"| {Cell(x.ChangedAt)} | {Cell(x.OldStatus ?? "-")} | {Cell(x.NewStatus)} | {Cell(x.Note ?? "")} |");
            sb.AppendLine();
        }
    }

    /// <summary>One warning section, with a part for each setting.</summary>
    private static void WriteDifferences(StringBuilder sb, IReadOnlyList<FarmDifference> differences, int level)
    {
        if (differences.Count == 0) return;
        sb.AppendLine($"{new string('#', Math.Clamp(level, 1, 6))} ⚠ Different values").AppendLine();
        foreach (var d in differences) WriteDifference(sb, d, level + 1);
    }

    private static void WriteDifference(StringBuilder sb, FarmDifference d, int level)
    {
        sb.AppendLine($"{new string('#', Math.Clamp(level, 1, 6))} {Esc(d.Name)}").AppendLine();
        sb.AppendLine(Esc(d.Text)).AppendLine();
        if (d.Advice is not null) sb.AppendLine(Esc(d.Advice)).AppendLine();
        sb.AppendLine("| Host | Value | Credential | Masked | Status | File | Location |").AppendLine("|---|---:|---:|---|---|---|---|");
        foreach (var v in d.Values) sb.AppendLine($"| {Cell(v.Host)} | {v.Value} | {(v.HasCredential ? "#" + v.CredentialId : "")} | {(v.Setting is null ? "" : Cell(v.Setting) + ": ")}{Code(v.Masked)} | {Cell(v.Status)} | {Code(v.FilePath)} | {Code(d.Location)} |");
        sb.AppendLine();
    }

    private static int StatusOrder(string s) => s switch
    {
        CredentialStatus.NeedsRotation => 0,
        CredentialStatus.InProgress => 1,
        CredentialStatus.Rotated => 2,
        CredentialStatus.Current => 3,
        _ => 4,
    };

    /// <summary>Escapes Markdown and HTML so host-supplied text stays literal text on one line.</summary>
    public static string Esc(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length + 8);
        foreach (var ch in s)
        {
            switch (ch)
            {
                case '\r' or '\n' or '\t': sb.Append(' '); break;
                case '<': sb.Append("&lt;"); break;
                case '>': sb.Append("&gt;"); break;
                case '&': sb.Append("&amp;"); break;
                case '\\' or '`' or '*' or '_' or '[' or ']' or '(' or ')' or '#' or '|' or '!' or '~' or '{' or '}':
                    sb.Append('\\').Append(ch); break;
                default:
                    if (!char.IsControl(ch)) sb.Append(ch);
                    break;
            }
        }
        return sb.ToString();
    }

    private static string Cell(string? s) => Esc(s);

    /// <summary>Inline code that can't be broken out of: a fence longer than any backtick run inside, pipes escaped for tables.</summary>
    private static string Code(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var clean = new string(s.Select(ch => ch is '\r' or '\n' or '\t' ? ' ' : ch).Where(ch => !char.IsControl(ch)).ToArray()).Replace("|", "\\|");
        int longest = 0, run = 0;
        foreach (var ch in clean) { run = ch == '`' ? run + 1 : 0; longest = Math.Max(longest, run); }
        var fence = new string('`', longest + 1);
        var pad = clean.StartsWith('`') || clean.EndsWith('`') ? " " : "";
        return $"{fence}{pad}{clean}{pad}{fence}";
    }
}
