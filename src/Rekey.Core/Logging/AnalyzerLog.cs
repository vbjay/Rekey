using System.Collections.Concurrent;
using System.Globalization;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Display;

namespace Rekey.Core.Logging;

/// <summary>
/// What the analyzers log about one file (<see cref="FileAnalysisContext.Log"/>). It is held until the file is done, because only then its secrets are known and can be
/// masked. Then it goes to the gatherer's own log and into the bundle, and from there the intake sends it to Seq: a gatherer never learns where that is.
/// </summary>
public sealed class AnalyzerLog : ILogEventSink
{
    /// <summary>What a bundle holds at most, so that a chatty analyzer doesn't fill the logs.</summary>
    public const int MostEntries = 1000, MostText = 2000, MostProperties = 20;

    internal const string MessageProperty = "AnalyzerMessage";

    private readonly ConcurrentQueue<LogEvent> _held = new();
    public AnalyzerLog() => All = new LoggerConfiguration().MinimumLevel.Debug().WriteTo.Sink(this).CreateLogger();

    /// <summary>For more than one analyzer: each entry still has to say which it is from.</summary>
    public ILogger All { get; }

    public ILogger For(string analyzer) => All.ForContext(LogContext.Analyzer, analyzer);

    public void Emit(LogEvent e) { if (_held.Count < MostEntries) _held.Enqueue(e); }

    /// <param name="found">What was found in the file: these secrets are masked. So is what can be recognized as one in any text.</param>
    /// <param name="own">The gatherer's log.</param>
    /// <param name="bundle">Gets the entries of level Information and higher.</param>
    public void Release(string path, IEnumerable<Finding> found, ILogger? own, List<AnalyzerLogEntry> bundle)
    {
        if (_held.IsEmpty) return;
        var secrets = new KnownSecrets().Add(found.Select(f => f.Value));
        string Clean(string text) => AnalyzerLog.Clean(text, secrets, path);
        while (_held.TryDequeue(out var e))
        {
            var entry = new AnalyzerLogEntry
            {
                AtUtc = e.Timestamp.ToUniversalTime(),
                Level = e.Level.ToString(),
                Analyzer = e.Properties.TryGetValue(LogContext.Analyzer, out var a) && a is ScalarValue { Value: string name } ? name : "?",
                Path = path,
                // An exception's text may quote the file, so only its kind is kept, as when an analyzer fails.
                Message = Clean(Text(e) + (e.Exception is { } ex ? $" ({ex.GetType().Name})" : "")),
                Properties = e.Properties.Where(p => p.Key != LogContext.Analyzer).Take(MostProperties)
                    .ToDictionary(p => Cut(p.Key), p => Clean(p.Value is ScalarValue { Value: string s } ? s : p.Value.ToString()), StringComparer.Ordinal),
            };
            own?.Write(e.Level, "{Analyzer}: {AnalyzerMessage} ({Path})", entry.Analyzer, entry.Message, path);
            if (e.Level < LogEventLevel.Information || bundle.Count > MostEntries) continue;
            bundle.Add(bundle.Count < MostEntries ? entry : entry with { Level = nameof(LogEventLevel.Warning), Message = $"More than {MostEntries} entries: the rest is left out.", Properties = [] });
        }
    }

    /// <summary>Without the secrets that are known, and without what can be recognized as one.</summary>
    internal static string Clean(string text, KnownSecrets secrets, string path)
    {
        text = secrets.Mask(text);
        var any = new TextSecrets("log", new FileAnalysisContext { FilePath = path, Content = text });
        any.AddNamed();
        return PlainText.OneLine(Cut(new KnownSecrets().Add(any.AddTheRest().Select(f => f.Value)).Mask(text)));
    }

    /// <summary>The level that another computer gave an entry. Whatever isn't trouble is information.</summary>
    internal static LogEventLevel LevelOf(string level) =>
        Enum.TryParse<LogEventLevel>(level, out var l) && l is LogEventLevel.Warning or LogEventLevel.Error ? l : level == nameof(LogEventLevel.Fatal) ? LogEventLevel.Error : LogEventLevel.Information;

    private static readonly MessageTemplateTextFormatter Plain = new("{Message:lj}", CultureInfo.InvariantCulture); // without quotes around each text

    internal static string Text(LogEvent e)
    {
        using var text = new StringWriter();
        Plain.Format(e, text);
        return text.ToString();
    }

    internal static string Cut(string text) => text.Length <= MostText ? text : text[..MostText] + "...";

    /// <summary>In the intake. The entry comes from another computer, so nothing in it can pass for something the intake itself says: its properties stay together in one.</summary>
    public static void Write(ILogger log, AnalyzerLogEntry e)
    {
        log.ForContext(LogContext.Analyzer, Cut(e.Analyzer)).ForContext("LoggedAtUtc", e.AtUtc)
            .ForContext("AnalyzerProperties", e.Properties.Take(MostProperties).ToDictionary(p => Cut(p.Key), p => Cut(p.Value)))
            .Write(LevelOf(e.Level), "{Analyzer} says about {Path}: {AnalyzerMessage}", Cut(e.Analyzer), Cut(e.Path), PlainText.OneLine(Cut(e.Message)));
    }
}
