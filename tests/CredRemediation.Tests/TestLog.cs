using System.Collections.Concurrent;
using CredRemediation.Core.Logging;
using Serilog.Core;
using Serilog.Events;

namespace CredRemediation.Tests;

/// <summary>Collects what is logged, as the console would show it and as structured events.</summary>
public sealed class TestLog : ILogEventSink
{
    private readonly Action<string>? _seen;

    public TestLog(Action<string>? seen = null, KnownSecrets? secrets = null)
    {
        _seen = seen;
        Logger = Logs.Create("test", secrets ?? new KnownSecrets(), to => to.Sink(this));
    }

    public Logger Logger { get; }
    public ConcurrentQueue<string> Lines { get; } = [];
    public ConcurrentQueue<LogEvent> Events { get; } = [];

    public void Emit(LogEvent e)
    {
        var text = new StringWriter();
        new Logs.OneLine(timestamps: false).Format(e, text);
        Events.Enqueue(e);
        Lines.Enqueue(text.ToString().TrimEnd('\r', '\n'));
        _seen?.Invoke(Lines.Last());
    }
}
