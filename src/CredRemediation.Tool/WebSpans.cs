using CredRemediation.Core.Logging;
using CredRemediation.Store;
using Serilog.Events;
using SerilogTracing;

namespace CredRemediation.Tool;

/// <summary><see cref="Spans"/> for a program that also answers web requests: the intake and the web viewer.</summary>
internal static class WebSpans
{
    public static IDisposable Listen(Serilog.ILogger log) => Spans.Listen(log, listener => listener.Instrument.AspNetCoreRequests(o =>
    {
        // Anyone who can reach the port can send a trace id. Taking it would let them put events into a trace of ours.
        o.IncomingTraceParent = IncomingTraceParent.Ignore;
        // What a viewer asks every few seconds isn't an event of its own.
        o.PostSamplingFilter = r => !(r.Request.Path.Value is { } path && (path == ViewerLog.Path || path.StartsWith(ApiContract.Path, StringComparison.Ordinal) && FindingsViewer.IsRead(path[ApiContract.Path.Length..])));
        // The path only: a query string can hold the viewer's access token.
        o.MessageTemplate = "{RequestMethod} {RequestPath}";
        o.GetRequestProperties = r => [new LogEventProperty("RequestMethod", new ScalarValue(r.Method)), new LogEventProperty("RequestPath", new ScalarValue(r.Path.Value ?? "")),
            new LogEventProperty("Remote", new ScalarValue(r.HttpContext.Connection.RemoteIpAddress?.ToString()))];
        o.GetResponseProperties = r => [new LogEventProperty("StatusCode", new ScalarValue(r.StatusCode))];
    }));
}
