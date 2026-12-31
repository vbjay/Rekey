using System.Text;
using System.Text.Json.Nodes;
using Rekey.Core.Logging;
using Serilog.Core;
using Serilog.Events;

namespace Rekey.Store;

/// <summary>
/// For the containers that have no network with Seq: a file in memory, which the container 'log-sender' reads and sends on (docker/firewall/vector.yaml). One JSON object on each line.
/// It is emptied when it gets large; long before that, it has been read. Trouble with it never stops the program.
/// </summary>
internal sealed class LogFile(string path) : ILogEventSink
{
    /// <summary>Set by docker-compose.yml.</summary>
    public const string Variable = "REKEY_LOG_FILE";
    private const int EmptyAt = 1 << 20, MostText = 2000;
    private readonly Lock _one = new();

    public void Emit(LogEvent e)
    {
        var line = new JsonObject { ["@t"] = e.Timestamp.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", System.Globalization.CultureInfo.InvariantCulture), ["@mt"] = Cut(e.MessageTemplate.Text), ["@l"] = e.Level.ToString() };
        if (e.TraceId is { } trace && e.SpanId is { } span)
        {
            (line["@tr"], line["@sp"]) = (trace.ToHexString(), span.ToHexString());
            // As Seq's own sink writes a step of a trace.
            if (Value("SpanStartTimestamp") is DateTime start) line["@st"] = start.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture);
            if (Value("ParentSpanId") is { } parent) line["@ps"] = parent.ToString();
        }
        if (e.Exception is { } ex) line["@x"] = Cut(ex.ToString());
        foreach (var (name, value) in e.Properties)
            if (name is not (LogContext.Part or "SpanStartTimestamp" or "ParentSpanId" or "SpanKind") && !name.StartsWith('@'))
                line[name] = value switch
                {
                    ScalarValue { Value: null } => null,
                    ScalarValue { Value: bool b } => b,
                    ScalarValue { Value: int or long or short or byte or uint } s => Convert.ToInt64(s.Value, System.Globalization.CultureInfo.InvariantCulture),
                    ScalarValue { Value: double or float or decimal } s => Convert.ToDouble(s.Value, System.Globalization.CultureInfo.InvariantCulture),
                    ScalarValue { Value: string s } => Cut(s),
                    _ => Cut(value.ToString()),
                };
        object? Value(string name) => e.Properties.TryGetValue(name, out var v) && v is ScalarValue s ? s.Value : null;
        try
        {
            var bytes = Encoding.UTF8.GetBytes(line.ToJsonString() + "\n");
            lock (_one)
            {
                using var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite); // Append refuses to empty it
                if (file.Length > EmptyAt) file.SetLength(0);
                file.Seek(0, SeekOrigin.End);
                file.Write(bytes);
            }
        }
        catch (Exception problem) when (problem is IOException or UnauthorizedAccessException or ArgumentException) { } // it is on the console too
    }

    private static string Cut(string s) => s.Length <= MostText ? s : s[..MostText] + "...";
}
