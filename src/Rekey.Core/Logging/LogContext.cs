using System.Diagnostics;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace Rekey.Core.Logging;

/// <summary>The parts of rekey, as every log entry names them.</summary>
public static class Parts
{
    public const string Intake = "intake", Receiver = "receiver", Api = "API", WebViewer = "web viewer", DesktopViewer = "desktop viewer", Gatherer = "gatherer", CommandLine = "command line", Builder = "builder", Vaults = "vault lookup", AnalyzerBuilder = "analyzer builder",
        Firewall = "firewall"; // docker/firewall/vector.yaml writes the name on the entries of these three
}

/// <summary>
/// Says on every log entry and timed step who wrote it: the part of rekey ("Part"), and while a file is analyzed the analyzer ("Analyzer").
/// It follows the work through awaits and tasks, so libraries that log are covered too, also when several parts share one process.
/// </summary>
public static class LogContext
{
    public const string Part = "Part", Analyzer = "Analyzer";

    /// <summary>On what the intake logs from a bundle: "gatherer". The intake wrote the entry, but this is where it comes from.</summary>
    public const string From = "From";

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

    /// <summary>Which computer the program runs on (its full name if it has one), and as whom. In a container: those docker-up.sh told it.</summary>
    public const string MachineName = "MachineName", UserName = "UserName";

    /// <param name="part">What the program is when nothing says otherwise.</param>
    internal sealed class Enricher(string part) : ILogEventEnricher
    {
        private readonly string _user = Metadata.RunBy.Names(TimeSpan.FromSeconds(2)).User;
        private volatile string? _machine;
        private long _asked = Environment.TickCount64;

        private string Machine()
        {
            if (_machine is { } known && Environment.TickCount64 - _asked < 1000) return known;
            _asked = Environment.TickCount64;
            return _machine = Metadata.RunBy.Names(TimeSpan.Zero).Machine; // the full name can still arrive
        }

        public void Enrich(LogEvent e, ILogEventPropertyFactory properties)
        {
            e.AddPropertyIfAbsent(properties.CreateProperty(Part, CurrentPart.Value ?? part));
            e.AddPropertyIfAbsent(properties.CreateProperty(MachineName, Machine()));
            e.AddPropertyIfAbsent(properties.CreateProperty(UserName, _user));
            if (CurrentAnalyzer.Value is { } analyzer) e.AddPropertyIfAbsent(properties.CreateProperty(Analyzer, analyzer));
        }
    }
}
