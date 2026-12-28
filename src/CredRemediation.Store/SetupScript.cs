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
/// <param name="Computer">Null for one in Docker.</param>
public sealed record SetupChoices(string Project, IReadOnlyList<string> Folders, IReadOnlyList<string> AllowedHosts, IReadOnlyList<string> Suffixes, IReadOnlyList<SetupAlias> Aliases,
    IReadOnlyList<SetupGatherer> Gatherers, string TimeServer = SetupScript.Public, string? TimeServerCertificate = null, SetupComputer? Computer = null);

/// <summary>Where a deployment without Docker is, and what setup was given there.</summary>
/// <param name="Program">credrem there.</param>
/// <param name="OwnDatabase">SQLite, in the folder. Otherwise a server, whose connection is a secret and not in the script.</param>
public sealed record SetupComputer(bool Windows, string Folder, string Program, IReadOnlyList<string> PublicHosts, int Port, int GuiPort, int ApiPort, string? SeqUrl, bool OwnDatabase);

/// <summary>
/// Writes a script of credrem commands that sets up a new, empty deployment the way this one is: for 'docker compose run ... script', or for the computer it runs on without Docker.
/// Plain commands, so it can be read, changed and kept with other files.
/// </summary>
public static class SetupScript
{
    public const string Public = "public", Off = "off";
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

    /// <summary>PowerShell for a deployment that runs on Windows; sh for one on Linux or in Docker, whose containers are Linux.</summary>
    public static string FileNameFor(SetupChoices c) => OnWindows(c) ? "known-good.ps1" : "known-good.sh";

    private static bool OnWindows(SetupChoices c) => c.Computer is { Windows: true };

    /// <summary>The file. Windows PowerShell reads one without a byte order mark as if it were in the computer's old code page.</summary>
    public static byte[] Bytes(SetupChoices c, DateTime madeAt)
    {
        var text = Write(c, madeAt);
        return OnWindows(c) ? [.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes(text.Replace("\n", "\r\n"))] : Encoding.UTF8.GetBytes(text);
    }

    /// <summary>The text, with \n between lines.</summary>
    public static string Write(SetupChoices c, DateTime madeAt)
    {
        if (c.Gatherers.FirstOrDefault(g => !IsGathererName(g.Name)) is { } bad) throw new ArgumentException($"'{Core.PlainText.OneLine(bad.Name)}' can't be a gatherer's name. Use letters, digits, - and _ (at most 40).");
        var windows = OnWindows(c);
        var credrem = windows ? "Invoke-Credrem" : "credrem";
        Func<string, string> word = windows ? PowerShellWord : Word;
        var s = new StringBuilder();
        void Line(string text = "") => s.Append(text).Append('\n');
        void Run(params string[] words) => Line(credrem + " " + string.Join(' ', words));
        void Say(string text) => Line(windows ? $"Write-Host '{text}'" : $"echo '{text}'");

        if (!windows) Line("#!/bin/sh");
        Line($"# Sets up a new, empty credrem deployment the way one was on {madeAt:yyyy-MM-dd}. Made by credrem; change it as you like.");
        Line("# There are no keys, passwords, tokens or findings in it. Setup makes new keys, so gatherers from before don't work any more: copy the new ones to your servers.");
        Line("#");
        if (c.Computer is { } here) Computer(here);
        else
        {
            Line("#   docker compose down -v                                        # DELETES the keys, findings and logs");
            Line("#   scripts/docker-up.sh                                          # new keys, on encrypted volumes");
            Line("#   docker compose run --rm -T intake script < known-good.sh      # this script; safe to repeat");
            Line("#   docker compose restart intake api");
            Line("#");
            Line("# Ports and the name of this computer are in .env, which 'down -v' leaves alone.");
            Line("set -eu");
            Line();
        }
        Run("init", "--if-missing");
        if (c.Project.Length > 0) Run("project", "rename", word(c.Project));
        List("Bundles are loaded from these computers.", "hosts add", c.AllowedHosts);
        List("Every gatherer scans these besides the usual places.", "folders add", c.Folders);
        if (c.Suffixes.Count + c.Aliases.Count > 0)
        {
            Line();
            foreach (var x in c.Suffixes) Run("dns-suffix", "add", word(x));
            foreach (var a in c.Aliases) Run("alias", "add", word(a.Name), word(a.Target));
        }
        if (c.TimeServer != Public)
        {
            Line();
            if (c.TimeServer == Off) Run("timestamp", "--off");
            else Run(["timestamp", "--url", word(c.TimeServer), .. c.TimeServerCertificate is { } cert ? new[] { "--certificate-sha256", word(cert) } : []]);
        }
        if (c.Gatherers.Count > 0)
        {
            Line();
            Line("# Last, so they have all of the above inside. Each for Windows and for Linux; a build takes a minute or so.");
            foreach (var g in c.Gatherers)
            {
                if (g.Offline) Line(windows ? $"if (-not (Test-Path 'gatherers\\{g.Name}.json')) {{ {credrem} gatherer-config --name {g.Name} --offline }}" : $"[ -f gatherers/{g.Name}.json ] || {credrem} gatherer-config --name {g.Name} --offline");
                foreach (var system in Systems) Run(["build-gatherer", "--name", g.Name, "--runtime", system, .. g.Host is { } h ? new[] { "--host", word(h) } : ["--current"]]);
            }
            Line();
            Say(c.Computer is null ? "The gatherers are ready. To copy them out of Docker:  docker compose cp intake:/gatherers ./new-gatherers" : "The gatherers are ready, in the folder gatherers of the deployment.");
        }
        Say(c.Computer is null ? "Done. If the intake and API are running, restart them:  docker compose restart intake api" : "Done. If credrem serve is running, restart it. Otherwise:  credrem serve --config config/intake.json");
        return s.ToString();

        void Computer(SetupComputer here)
        {
            var folder = here.Folder;
            Line("# 1. Close 'credrem serve'.");
            Line($"# 2. Delete the deployment: {Core.PlainText.OneLine(folder)}");
            Line("#    That DELETES its keys and settings" + (here.OwnDatabase ? ", findings included." : ". Its database is on a server and stays, so empty that too."));
            Line("#    Keep this script somewhere else.");
            Line("# 3. Run this script; it is safe to repeat:  " + (windows ? "powershell -ExecutionPolicy Bypass -File .\\known-good.ps1" : "sh known-good.sh"));
            Line("#");
            Line("# Building gatherers needs the .NET SDK and the source code.");
            if (windows)
            {
                Line("param(");
                Line($"  [string]$Folder = {word(folder)},     # the deployment");
                Line($"  [string]$Program = {word(here.Program)}      # credrem");
                Line(")");
                Line("$ErrorActionPreference = 'Stop'");
                Line("function Invoke-Credrem {");
                Line("  $words = @($args | ForEach-Object { $_ })");
                Line("  # Before 7.3, PowerShell drops the double quotes in what it gives to a program.");
                Line("  if ($PSVersionTable.PSVersion -lt [version]'7.3') { $words = @($words | ForEach-Object { $_ -replace '(\\\\*)\"', '$1$1\\\"' }) }");
                Line("  & $Program @words");
                Line("  if ($LASTEXITCODE -ne 0) { throw \"Stopped, because this failed: credrem $words\" }");
                Line("}");
                Line();
                Line("New-Item -ItemType Directory -Force -Path $Folder | Out-Null");
                Line("Set-Location -LiteralPath $Folder");
            }
            else
            {
                Line("set -eu");
                Line($"folder=${{1:-{word(folder)}}}     # the deployment");
                Line($"program=${{CREDREM:-{word(here.Program)}}}");
                Line("credrem() { \"$program\" \"$@\"; }");
                Line();
                Line("mkdir -p \"$folder\"");
                Line("cd \"$folder\"");
            }
            if (here.OwnDatabase)
            {
                if (here.SeqUrl is not null) Line("# If Seq wants an API key, add:  --seq-api-key-file <file>");
                Run(["setup", "--dir", ".", "--mode", "local", "--provider", "Sqlite", "--no-gatherer", "--port", Number(here.Port), "--gui-port", Number(here.GuiPort), "--api-port", Number(here.ApiPort),
                    .. here.SeqUrl is { } seq ? new[] { "--seq-url", word(seq) } : [], .. here.PublicHosts.Count > 0 ? new[] { "--public-host" } : [], .. here.PublicHosts.Select(word)]);
            }
            else
            {
                const string First = "Run credrem setup in this folder first, with the file that holds the connection to your database server. This script does the rest.";
                Line(windows ? $"if (-not (Test-Path 'config\\intake.json')) {{ throw '{First}' }}" : $"[ -f config/intake.json ] || {{ echo '{First}' >&2; exit 1; }}");
            }
        }

        static string Number(int n) => n.ToString(System.Globalization.CultureInfo.InvariantCulture);

        void List(string why, string command, IReadOnlyList<string> all)
        {
            if (all.Count == 0) return;
            Line();
            Line("# " + why);
            Line($"{credrem} {command} " + (windows ? "@(" : "\\"));
            for (var i = 0; i < all.Count; i++) Line("  " + word(all[i]) + (!windows && i < all.Count - 1 ? " \\" : ""));
            if (windows) Line(")");
        }
    }

    private static void Check(string value)
    {
        if (value.Any(char.IsControl)) throw new ArgumentException($"'{Core.PlainText.OneLine(value)}' has a line break or another character that can't be in a script.");
        if (value.StartsWith('-') || value.StartsWith('@')) throw new ArgumentException($"'{value}' can't be in a script, because credrem would take it for an option. Choose one that starts with another character.");
    }

    /// <summary>One word for sh, whatever is in it.</summary>
    internal static string Word(string value)
    {
        Check(value);
        return "'" + value.Replace("'", "'\\''") + "'";
    }

    /// <summary>One word for PowerShell, where typographic quotes end a string as well.</summary>
    internal static string PowerShellWord(string value)
    {
        Check(value);
        return "'" + string.Concat(value.Select(ch => ch is '\'' or '\u2018' or '\u2019' or '\u201a' or '\u201b' ? $"{ch}{ch}" : ch.ToString())) + "'";
    }
}
