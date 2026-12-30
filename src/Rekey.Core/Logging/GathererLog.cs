using System.Collections.Concurrent;
using Rekey.Core.Models;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace Rekey.Core.Logging;

/// <summary>
/// Keeps what the gatherer says in its window, for its bundle: from there the intake sends it to Seq, and the gatherer never learns where that is.
/// What it says after the bundle is written, about sending it, can't be in there; the intake has its own entries about that.
/// </summary>
public sealed class GathererLog : ILogEventSink
{
    /// <summary>What a bundle holds at most.</summary>
    public const int MostEntries = 1000;

    private readonly ConcurrentQueue<LogEvent> _kept = new();
    private int _count;

    public void Emit(LogEvent e)
    {
        // What an analyzer said is in the bundle already, with its file.
        if (e.Level < LogEventLevel.Information || Spans.Took(e) is not null || e.Properties.ContainsKey(AnalyzerLog.MessageProperty)) return;
        if (Interlocked.Increment(ref _count) <= MostEntries) _kept.Enqueue(e);
    }

    /// <param name="found">Everything that was found: these secrets are masked. So is what can be recognized as one in any text.</param>
    public List<GathererLogEntry> Take(IEnumerable<Finding> found)
    {
        var secrets = new KnownSecrets().Add(found.Select(f => f.Value).Distinct());
        var entries = _kept.Select(e => new GathererLogEntry
        {
            AtUtc = e.Timestamp.ToUniversalTime(), Level = e.Level.ToString(),
            // An exception's text may quote a file, so only its kind is kept.
            Message = AnalyzerLog.Clean(AnalyzerLog.Text(e).Trim() + (e.Exception is { } ex ? $" ({ex.GetType().Name})" : ""), secrets, "log"),
        }).ToList();
        if (_count > MostEntries) entries.Add(new() { AtUtc = DateTimeOffset.UtcNow, Level = nameof(LogEventLevel.Warning), Message = $"{_count - MostEntries} more entries are left out." });
        return entries;
    }

    /// <summary>In the intake. The entry comes from another computer, so nothing in it can pass for something the intake itself says.</summary>
    public static void Write(ILogger log, GathererLogEntry e, string host) =>
        log.ForContext("LoggedAtUtc", e.AtUtc).Write(AnalyzerLog.LevelOf(e.Level), "The gatherer on {Host} said: {GathererMessage}", host, PlainText.OneLine(AnalyzerLog.Cut(e.Message)));
}
