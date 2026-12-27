using System.CommandLine;
using System.CommandLine.Parsing;
using CredRemediation.Core.Logging;
using CredRemediation.Store;

namespace CredRemediation.Tool;

/// <summary>Notes in Seq which credrem command somebody ran for a deployment: these work on the database and the keys directly, so the API doesn't see them.</summary>
internal static class CliAudit
{
    /// <summary>Those that log for themselves, or run where Seq can't be reached.</summary>
    private static readonly HashSet<string> Not = ["credrem serve", "credrem api", "credrem web", "credrem api-help", "credrem seq-key", "credrem get-viewer", "credrem setup", "credrem keygen"];

    /// <summary>What is noted besides the command. Nothing else, because it could be a password or a path to one.</summary>
    private static readonly HashSet<string> Shown = ["id", "ids", "name", "status", "bundle", "group", "suffix", "target", "--name", "--status", "--show-secrets", "--group", "--host", "--dry-run", "--apply"];

    public static void Write(ParseResult parsed, string? dir, string? db, int exitCode)
    {
        if (Describe(parsed) is not { } about || Not.Contains(about.Command) || ConfigOf(dir, db) is not { } config) return;
        try
        {
            if (IntakeConfig.Load(config).SeqUrl is null) return;
            using var log = SeqLogs.ForDeployment("credrem", Parts.CommandLine, new KnownSecrets(), config);
            log.Audit("RunCommand").ForContext("Outcome", exitCode == 0 ? "Done" : "Failed").Information("{Command} run by {User} on {Computer}, exit code {ExitCode}: {Arguments}", about.Command,
                Environment.GetEnvironmentVariable("CREDREM_HOST_USER") is { Length: > 0 } user ? user : Environment.UserName,
                Environment.GetEnvironmentVariable("CREDREM_HOST_NAME") is { Length: > 0 } computer ? computer : Environment.MachineName, exitCode, about.Arguments);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or System.Text.Json.JsonException) { } // the command itself worked
    }

    /// <summary>The command with its parents, and the arguments that may be shown. Null for --help and the like.</summary>
    internal static (string Command, IReadOnlyList<string> Arguments)? Describe(ParseResult parsed)
    {
        if (parsed.Action is null || parsed.Action != parsed.CommandResult.Command.Action) return null;
        var names = new Stack<string>();
        for (SymbolResult? r = parsed.CommandResult; r is not null; r = r.Parent) if (r is CommandResult c) names.Push(c.Command is RootCommand ? "credrem" : c.Command.Name);
        var arguments = parsed.CommandResult.Children.Select(r => r switch
        {
            OptionResult { Implicit: false } o when Shown.Contains(o.Option.Name) => (o.Option.Name + " " + string.Join(' ', o.Tokens.Select(t => t.Value))).Trim(),
            ArgumentResult { Tokens.Count: > 0 } a when Shown.Contains(a.Argument.Name) => $"{a.Argument.Name} {string.Join(' ', a.Tokens.Select(t => t.Value))}",
            _ => null,
        }).OfType<string>().ToList();
        return (string.Join(' ', names), arguments);
    }

    /// <summary>The intake.json of the deployment that a command works on: in --dir, or beside the database or the file with its connection.</summary>
    private static string? ConfigOf(string? dir, string? db)
    {
        var file = db is null || db.StartsWith("env:", StringComparison.Ordinal) || db.Contains('=') ? null : db.StartsWith("file:", StringComparison.Ordinal) ? db[5..] : db;
        string?[] places = [dir, file is null ? null : Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(file))), GathererBuilder.InContainer ? "/deploy" : null, GathererBuilder.InContainer ? "/" : null];
        return places.OfType<string>().Select(p => Path.Combine(p, "config", "intake.json")).FirstOrDefault(File.Exists);
    }
}
