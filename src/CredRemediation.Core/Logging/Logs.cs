using Serilog;
using Serilog.Configuration;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting;
using Serilog.Formatting.Display;

namespace CredRemediation.Core.Logging;

/// <summary>
/// Logging for every program here, so all of them write lines the same way and mask the same things. Command output (tables, prompts,
/// "Built ...", the viewer link) is not logging: it stays on the plain console and never reaches a log server.
/// </summary>
public static class Logs
{
    /// <summary>Which part of a program wrote the event, e.g. "viewer". Shown in front of the message on the console.</summary>
    public const string Area = "Area";

    /// <summary>The gatherer's log: the console only. It runs on servers that may be compromised, so it never learns where the logs are kept.</summary>
    public static Logger ForGatherer(bool quiet) => Create("credgather", new KnownSecrets(), to =>
    {
        if (!quiet) to.Console(new OneLine(timestamps: false), standardErrorFromLevel: LogEventLevel.Verbose);
    });

    public static Logger Create(string program, KnownSecrets secrets, Action<LoggerSinkConfiguration> sinks) => new LoggerConfiguration()
        .MinimumLevel.Information()
        .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
        .MinimumLevel.Override("System", LogEventLevel.Warning)
        .MinimumLevel.Override("Microsoft.AspNetCore.DataProtection", LogEventLevel.Error) // warns about storing keys, but the viewer keeps them in memory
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
            if (e.Properties.TryGetValue(Area, out var area) && area is ScalarValue { Value: string name }) text.Write(name + ": ");
            Message.Format(e, text);
            if (e.Exception is not null) text.Write($" {e.Exception}");
            output.WriteLine(string.Concat(text.ToString().Select(c => char.IsControl(c) ? ' ' : c)));
        }
    }
}
