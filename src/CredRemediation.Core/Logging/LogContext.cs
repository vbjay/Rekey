using System.Diagnostics;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace CredRemediation.Core.Logging;

/// <summary>The parts of credrem, as every log entry names them.</summary>
public static class Parts
{
    public const string Intake = "intake", Api = "API", WebViewer = "web viewer", DesktopViewer = "desktop viewer", Gatherer = "gatherer", CommandLine = "command line";
}

/// <summary>
/// Says on every log entry and timed step who wrote it: the part of credrem ("Part"), and while a file is analyzed the analyzer ("Analyzer").
/// It follows the work through awaits and tasks, so libraries that log are covered too, also when several parts share one process.
/// </summary>
public static class LogContext
{
    public const string Part = "Part", Analyzer = "Analyzer";

    private static readonly AsyncLocal<string?> CurrentPart = new(), CurrentAnalyzer = new();

    public static IDisposable InPart(string part)
    {
        Activity.Current?.SetTag(Part, part); // the step of the web request around this ends outside it
        return new Restore(CurrentPart, part);
    }

    public static IDisposable InAnalyzer(string name) => new Restore(CurrentAnalyzer, name);

    /// <summary>For someone reading back later who did what: such entries have Audit = true, and Action.</summary>
    public static ILogger Audit(this ILogger log, string action) => log.ForContext("Audit", true).ForContext("Action", action);

    private sealed class Restore : IDisposable
    {
        private readonly AsyncLocal<string?> _of;
        private readonly string? _before;

        public Restore(AsyncLocal<string?> of, string value) => ((_of, _before), of.Value) = ((of, of.Value), value);

        public void Dispose() => _of.Value = _before;
    }

    /// <param name="part">What the program is when nothing says otherwise.</param>
    internal sealed class Enricher(string part) : ILogEventEnricher
    {
        public void Enrich(LogEvent e, ILogEventPropertyFactory properties)
        {
            e.AddPropertyIfAbsent(properties.CreateProperty(Part, CurrentPart.Value ?? part));
            if (CurrentAnalyzer.Value is { } analyzer) e.AddPropertyIfAbsent(properties.CreateProperty(Analyzer, analyzer));
        }
    }
}
