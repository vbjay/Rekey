using Serilog;
using Serilog.Configuration;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting;
using Serilog.Formatting.Display;

namespace Rekey.Core.Logging;

/// <summary>
/// Logging for every program here, so all of them write lines the same way and mask the same things. Command output (tables, prompts,
/// "Built ...", the viewer link) is not logging: it stays on the plain console and never reaches a log server.
/// </summary>
public static class Logs
{
    /// <summary>The gatherer's log: the console, and its bundle. It runs on servers that may be compromised, so it never learns where the logs are kept.</summary>
    /// <param name="kept">Gets what is said too, for the bundle.</param>
    public static Logger ForGatherer(bool quiet, bool verbose = false, GathererLog? kept = null) => Create("rekey-scan", new KnownSecrets(), to =>
    {
        if (kept is not null) to.Sink(kept);
        if (verbose) to.Console(new OneLine(), standardErrorFromLevel: LogEventLevel.Verbose);
        else if (!quiet) to.Console(new OneLine(timestamps: false), standardErrorFromLevel: LogEventLevel.Verbose);
    }, verbose ? LogEventLevel.Debug : LogEventLevel.Information, Parts.Gatherer);

    /// <summary>Set to e.g. Debug to see more on the console of any program here, whatever its config says.</summary>
    public const string LevelVariable = "REKEY_LOG_LEVEL";

    /// <summary>The console of the intake and the viewers. Timed steps are shown from level Debug on; the usual console stays readable without them.</summary>
    public static void ToConsole(LoggerSinkConfiguration to, LogEventLevel level) => to.Logger(c =>
    {
        c.MinimumLevel.Is(level);
        if (level > LogEventLevel.Debug) c.Filter.ByExcluding(e => Spans.Took(e) is not null);
        c.WriteTo.Console(new OneLine());
    });

    public static LogEventLevel ConsoleLevel(LogEventLevel configured) =>
        Enum.TryParse<LogEventLevel>(Environment.GetEnvironmentVariable(LevelVariable), ignoreCase: true, out var level) && Enum.IsDefined(level) ? level : configured;

    /// <param name="part">One of <see cref="Parts"/>, for entries that don't belong to another part in the same process.</param>
    public static Logger Create(string program, KnownSecrets secrets, Action<LoggerSinkConfiguration> sinks, LogEventLevel level = LogEventLevel.Information, string part = Parts.Intake) => new LoggerConfiguration()
        .MinimumLevel.Is(level)
        .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
        .MinimumLevel.Override("System", LogEventLevel.Warning)
        .MinimumLevel.Override("Microsoft.AspNetCore.DataProtection", LogEventLevel.Error) // warns about storing keys, but the viewer keeps them in memory
        .Enrich.With(new LogContext.Enricher(part))
        .Enrich.WithProperty("Program", program)
        .WriteTo.Sink(new MaskingSink(new LoggerConfiguration().MinimumLevel.Verbose().WriteTo.Logger(c => sinks(c.WriteTo)).CreateLogger(), secrets))
        .CreateLogger();

    /// <summary>One event as one console line. Values can quote text from a bundle or a request, so control characters never get through.</summary>
    public sealed class OneLine(bool timestamps = true) : ITextFormatter
    {
        private static readonly MessageTemplateTextFormatter Message = new("{Message:lj}");

        public void Format(LogEvent e, TextWriter output)
        {
            using var text = new StringWriter();
            if (timestamps) text.Write($"{e.Timestamp.UtcDateTime:O} ");
            if (timestamps && e.Level >= LogEventLevel.Warning) text.Write(e.Level == LogEventLevel.Warning ? "WARNING " : "ERROR ");
            if (e.Properties.TryGetValue(LogContext.Part, out var part) && part is ScalarValue { Value: string name and not (Parts.Intake or Parts.Gatherer) }) text.Write(name + ": ");
            Message.Format(e, text);
            if (Spans.Took(e) is { } took) text.Write($" ({string.Join(", ", Tags(e).Prepend($"{took.TotalMilliseconds:0.0} ms"))})");
            if (e.Exception is not null) text.Write($" {e.Exception}");
            output.WriteLine(PlainText.OneLine(text.ToString()));
        }

        private static IEnumerable<string> Tags(LogEvent e) => e.Properties
            .Where(p => p.Key is not (LogContext.Part or LogContext.MachineName or LogContext.UserName or "Program" or "SpanStartTimestamp" or "ParentSpanId" or "SpanKind" or "SourceContext" or "ActivitySource")).Select(p => $"{p.Key}: {p.Value}");
    }
}
