using System.Diagnostics;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading.Channels;
using CredRemediation.Core.Logging;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Parsing;

namespace CredRemediation.Store;

/// <summary>One log entry or timed step of a viewer, on its way to the API.</summary>
public sealed record ViewerLogEntry(DateTimeOffset At, LogEventLevel Level, string Text, IReadOnlyDictionary<string, JsonElement> Facts, string? Error, string? Trace, string? Span);

/// <summary>
/// A viewer has no way to Seq and doesn't know where it is. It gives its log to the API, which passes it on under the name of the viewer's token. So Seq shows who a
/// viewer was even when the viewer says something else.
/// </summary>
public static class ViewerLog
{
    public const string Path = "/api/log";
    /// <summary>Which viewer program sends it.</summary>
    public const string PartHeader = "X-Credrem-Part";
    public const int MostEntries = 500;
    private const int MostText = 4000, MostFacts = 40;

    /// <summary>The log of a viewer: its console, and Seq by way of the API.</summary>
    public static Logger Create(string program, string part, KnownSecrets secrets, ApiConnection api)
    {
        var console = Logs.ConsoleLevel(LogEventLevel.Information);
        return Logs.Create(program, secrets, to =>
        {
            Logs.ToConsole(to, console);
            to.Sink(new Sender(api, part), LogEventLevel.Debug);
        }, console < LogEventLevel.Debug ? console : LogEventLevel.Debug, part);
    }

    /// <summary>What the API writes for an entry of <paramref name="viewer"/>. The viewer can't choose the names of the part and the token.</summary>
    public static LogEvent Read(ViewerLogEntry entry, string? part, string viewer)
    {
        var known = part is Parts.WebViewer or Parts.DesktopViewer;
        var facts = entry.Facts.Take(MostFacts).Where(f => f.Key is { Length: > 0 and <= 60 } && f.Key.All(char.IsAsciiLetterOrDigit) && f.Key is not (LogContext.Part or "Program" or "Viewer"))
            .Select(f => new LogEventProperty(f.Key, Value(f.Key, f.Value)))
            .Append(new(LogContext.Part, new ScalarValue(known ? part : "viewer")))
            .Append(new("Program", new ScalarValue(part switch { Parts.WebViewer => "credrem-web", Parts.DesktopViewer => "credrem-desktop", _ => "viewer" })))
            .Append(new("Viewer", new ScalarValue(viewer))).ToList();
        // What the viewer didn't say must not be filled in with the API's own computer and account.
        foreach (var name in new[] { LogContext.MachineName, LogContext.UserName })
            if (!facts.Exists(f => f.Name == name)) facts.Add(new(name, new ScalarValue("unknown")));
        return new LogEvent(entry.At, Enum.IsDefined(entry.Level) ? entry.Level : LogEventLevel.Information, entry.Error is { } error ? new ViewerError(Short(error)) : null,
            new MessageTemplateParser().Parse(Short(entry.Text)), facts, Id(entry.Trace, 32) ? ActivityTraceId.CreateFromString(entry.Trace) : default, Id(entry.Span, 16) ? ActivitySpanId.CreateFromString(entry.Span) : default);
    }

    private static bool Id(string? s, int length) => s is not null && s.Length == length && s.All(char.IsAsciiHexDigitLower) && s.Any(c => c != '0');

    private static string Short(string s) => s.Length <= MostText ? s : s[..MostText] + "...";

    private static ScalarValue Value(string name, JsonElement v) => new(v.ValueKind switch
    {
        // Two facts of a timed step that Seq needs in their own type.
        JsonValueKind.String when name == "SpanStartTimestamp" && v.TryGetDateTime(out var at) => at.ToUniversalTime(),
        JsonValueKind.String when name == "ParentSpanId" && Id(v.GetString(), 16) => ActivitySpanId.CreateFromString(v.GetString()),
        JsonValueKind.String => Short(v.GetString()!),
        JsonValueKind.Number => v.TryGetInt64(out var whole) ? (object)whole : v.GetDouble(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.Null or JsonValueKind.Undefined => null,
        _ => Short(v.GetRawText()),
    });

    private sealed class ViewerError(string text) : Exception(text.Split('\n')[0].Trim())
    {
        public override string ToString() => text;
    }

    private static ViewerLogEntry Write(LogEvent e) => new(e.Timestamp, e.Level, Short(e.MessageTemplate.Text), e.Properties.ToDictionary(p => p.Key, p => JsonSerializer.SerializeToElement(p.Value switch
    {
        ScalarValue { Value: null } => null,
        ScalarValue { Value: DateTime or DateTimeOffset or bool or int or long or double } s => s.Value,
        ScalarValue s => Short(s.Value.ToString() ?? ""),
        var other => Short(other.ToString()),
    })), e.Exception is { } ex ? Short(ex.ToString()) : null, e.TraceId?.ToHexString(), e.SpanId?.ToHexString());

    /// <summary>Sends in the background. While the API is away the newest entries wait; the console has them all.</summary>
    private sealed class Sender : ILogEventSink, IDisposable
    {
        private readonly Channel<ViewerLogEntry> _waiting = Channel.CreateBounded<ViewerLogEntry>(new BoundedChannelOptions(5000) { FullMode = BoundedChannelFullMode.DropOldest });
        private readonly CancellationTokenSource _stop = new();
        private readonly ApiConnection _api;
        private readonly string _part;
        private readonly Task _sending;

        public Sender(ApiConnection api, string part)
        {
            (_api, _part) = (api, part);
            using (ExecutionContext.SuppressFlow()) _sending = Task.Run(SendAsync); // not part of whatever is being done now
        }

        public void Emit(LogEvent e) => _waiting.Writer.TryWrite(Write(e));

        private async Task SendAsync()
        {
            var batch = new List<ViewerLogEntry>();
            while (await _waiting.Reader.WaitToReadAsync())
            {
                if (!_stop.IsCancellationRequested) try { await Task.Delay(TimeSpan.FromSeconds(1), _stop.Token); } catch (OperationCanceledException) { }
                while (batch.Count < MostEntries && _waiting.Reader.TryRead(out var e)) batch.Add(e);
                while (batch.Count > 0 && !await SendAsync(batch))
                {
                    if (_stop.IsCancellationRequested) return; // closing: one try is enough
                    try { await Task.Delay(TimeSpan.FromSeconds(15), _stop.Token); } catch (OperationCanceledException) { }
                }
                batch.Clear();
            }
        }

        /// <summary>True also when the API doesn't want it: sending it again wouldn't help.</summary>
        private async Task<bool> SendAsync(List<ViewerLogEntry> batch)
        {
            try
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(_stop.IsCancellationRequested ? 3 : 30));
                using var request = new HttpRequestMessage(HttpMethod.Post, Path) { Content = JsonContent.Create(batch, options: ApiContract.Json) };
                request.Headers.Add(PartHeader, _part);
                using var answer = await _api.Http.SendAsync(request, limit.Token);
                return (int)answer.StatusCode < 500;
            }
            catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or InvalidOperationException or IOException) { return false; }
        }

        public void Dispose()
        {
            _waiting.Writer.TryComplete();
            _stop.Cancel();
            try { _sending.Wait(TimeSpan.FromSeconds(4)); } catch (AggregateException) { }
        }
    }
}
