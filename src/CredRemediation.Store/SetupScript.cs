using System.Text;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Store;

/// <param name="Host">The name or address its computers use for the intake, or null for the one from setup.</param>
/// <param name="Offline">It writes bundles to a file and uploads nothing.</param>
public sealed record SetupGatherer(string Name, string? Host = null, bool Offline = false);

public sealed record SetupAlias(string Name, string Target);

/// <summary>What a setup script puts back. No keys, passwords, tokens or findings are in it.</summary>
/// <param name="Folders">Folders of your own that gatherers scan.</param>
/// <param name="TimeServer">"off", "public" (what setup chooses) or the address of your own.</param>
/// <param name="TimeServerCertificate">The one expected of your own time server.</param>
public sealed record SetupChoices(string Project, IReadOnlyList<string> Folders, IReadOnlyList<string> AllowedHosts, IReadOnlyList<string> Suffixes, IReadOnlyList<SetupAlias> Aliases,
    IReadOnlyList<SetupGatherer> Gatherers, string TimeServer = SetupScript.Public, string? TimeServerCertificate = null);

/// <summary>
/// Writes a script of credrem commands that sets up a new, empty deployment the way this one is, for 'docker compose run ... script'.
/// Plain commands, so it can be read, changed and kept with other files.
/// </summary>
public static class SetupScript
{
    public const string FileName = "known-good.sh", Public = "public", Off = "off";
    public static readonly IReadOnlyList<string> Systems = ["win-x64", "linux-x64"];

    /// <summary>Names become file and folder names.</summary>
    public static bool IsGathererName(string name) => name.Length is > 0 and <= 40 && char.IsAsciiLetterOrDigit(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>What was typed, one per line, over what the deployment has now. A gatherer that is still named keeps its address.</summary>
    public static SetupChoices With(this SetupChoices now, string? project, string? folders, string? hosts, string? gatherers) => now with
    {
        Project = (project ?? "").Trim(), Folders = ExtraFolders.Parse(folders ?? ""), AllowedHosts = AllowedHosts.Parse(hosts ?? ""),
        Gatherers = [.. (gatherers ?? "").Split([' ', '\t', '\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(n => now.Gatherers.FirstOrDefault(g => g.Name.Equals(n, StringComparison.OrdinalIgnoreCase)) ?? new(n))],
    };

    public static string Write(SetupChoices c, DateTime madeAt)
    {
        if (c.Gatherers.FirstOrDefault(g => !IsGathererName(g.Name)) is { } bad) throw new ArgumentException($"'{Core.PlainText.OneLine(bad.Name)}' can't be a gatherer's name. Use letters, digits, - and _ (at most 40).");
        var s = new StringBuilder();
        void Line(string text = "") => s.Append(text).Append('\n');
        void Run(params string[] words) => Line("credrem " + string.Join(' ', words));

        Line("#!/bin/sh");
        Line($"# Sets up a new, empty credrem deployment the way one was on {madeAt:yyyy-MM-dd}. Made by credrem; change it as you like.");
        Line("# There are no keys, passwords, tokens or findings in it. Setup makes new keys, so gatherers from before don't work any more: copy the new ones to your servers.");
        Line("#");
        Line("#   docker compose down -v                                        # DELETES the keys, findings and logs");
        Line("#   scripts/docker-up.sh                                          # new keys, on encrypted volumes");
        Line($"#   docker compose run --rm -T intake script < {FileName}      # this script; safe to repeat");
        Line("#   docker compose restart intake api");
        Line("#");
        Line("# Ports and the name of this computer are in .env, which 'down -v' leaves alone.");
        Line("set -eu");
        Line();
        Run("init", "--if-missing");
        if (c.Project.Length > 0) Run("project", "rename", Word(c.Project));
        List("Bundles are loaded from these computers.", "hosts add", c.AllowedHosts.Select(Word));
        List("Every gatherer scans these besides the usual places.", "folders add", c.Folders.Select(Word));
        if (c.Suffixes.Count + c.Aliases.Count > 0)
        {
            Line();
            foreach (var x in c.Suffixes) Run("dns-suffix", "add", Word(x));
            foreach (var a in c.Aliases) Run("alias", "add", Word(a.Name), Word(a.Target));
        }
        if (c.TimeServer != Public)
        {
            Line();
            if (c.TimeServer == Off) Run("timestamp", "--off");
            else Run(["timestamp", "--url", Word(c.TimeServer), .. c.TimeServerCertificate is { } cert ? new[] { "--certificate-sha256", Word(cert) } : []]);
        }
        if (c.Gatherers.Count > 0)
        {
            Line();
            Line("# Last, so they have all of the above inside. Each for Windows and for Linux; a build takes a minute or so.");
            foreach (var g in c.Gatherers)
            {
                if (g.Offline) Line($"[ -f gatherers/{g.Name}.json ] || credrem gatherer-config --name {g.Name} --offline");
                foreach (var system in Systems) Run(["build-gatherer", "--name", g.Name, "--runtime", system, .. g.Host is { } h ? new[] { "--host", Word(h) } : ["--current"]]);
            }
            Line();
            Line("echo");
            Line("echo 'The gatherers are ready. To copy them out of Docker:  docker compose cp intake:/gatherers ./new-gatherers'");
        }
        Line("echo 'Done. If the intake and API are running, restart them:  docker compose restart intake api'");
        return s.ToString();

        void List(string why, string command, IEnumerable<string> words)
        {
            var all = words.ToList();
            if (all.Count == 0) return;
            Line();
            Line("# " + why);
            Line($"credrem {command} \\");
            for (var i = 0; i < all.Count; i++) Line("  " + all[i] + (i < all.Count - 1 ? " \\" : ""));
        }
    }

    /// <summary>One word for sh, whatever is in it.</summary>
    internal static string Word(string value)
    {
        if (value.Any(char.IsControl)) throw new ArgumentException($"'{Core.PlainText.OneLine(value)}' has a line break or another character that can't be in a script.");
        if (value.StartsWith('-') || value.StartsWith('@')) throw new ArgumentException($"'{value}' can't be in a script, because credrem would take it for an option. Choose one that starts with another character.");
        return "'" + value.Replace("'", "'\\''") + "'";
    }
}
