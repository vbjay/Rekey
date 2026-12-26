using System.Diagnostics;
using Serilog;
using Serilog.Events;
using SerilogTracing;

namespace CredRemediation.Core.Logging;

/// <summary>
/// Timed steps ("spans") of what a program does. They nest, and log events written during a step carry its trace, so Seq can show an upload or a
/// link run as one tree. They cost next to nothing until <see cref="Listen"/> is called. Tags hold names, counts and outcomes, never a gathered secret.
/// </summary>
public static class Spans
{
    public const string Source = "CredRemediation";
    /// <summary>What a viewer reads again every few seconds, and each SQL statement. Recorded at level Verbose only.</summary>
    public const string ReadsSource = Source + ".Reads", SqlSource = Source + ".Sql";

    private static readonly ActivitySource Steps = new(Source), Reads = new(ReadsSource), Sql = new(SqlSource);

    /// <param name="parent">The step this belongs to when that isn't the current one, such as the upload a bundle arrived with.</param>
    public static Activity? Start(string name, ActivityKind kind = ActivityKind.Internal, ActivityContext parent = default) => Steps.StartActivity(name, kind, parent);

    public static Activity? Read(string name) => Reads.StartActivity(name);

    /// <param name="sql">With its @parameters; their values are left out.</param>
    public static Activity? Statement(string sql) => Sql.HasListeners() ? Sql.StartActivity("sql")?.With("Sql", string.Join(' ', sql.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))) : null;

    public static Activity? With(this Activity? span, string tag, object? value) => value is null ? span : span?.SetTag(tag, value);

    /// <summary>Marks the step as failed. The message of an exception can quote a file, so only its type is kept here.</summary>
    public static void Fail(this Activity? span, Exception ex) => span.Fail(ex.GetType().Name);

    public static void Fail(this Activity? span, string reason) => span?.SetTag("Error", reason).SetStatus(ActivityStatusCode.Error, reason);

    /// <summary>Runs one step, marked as failed when it throws.</summary>
    public static T Run<T>(string name, Func<Activity?, T> step)
    {
        using var span = Start(name);
        try { return step(span); }
        catch (Exception ex) { span.Fail(ex); throw; }
    }

    public static async Task<T> RunAsync<T>(string name, Func<Activity?, Task<T>> step, ActivityKind kind = ActivityKind.Internal)
    {
        using var span = Start(name, kind);
        try { return await step(span); }
        catch (Exception ex) { span.Fail(ex); throw; }
    }

    /// <summary>
    /// Sends the finished steps of this process to <paramref name="log"/> until disposed, with the web requests it makes, and those of the
    /// database drivers that report theirs. One at a time per process.
    /// </summary>
    public static IDisposable Listen(ILogger log, Action<ActivityListenerConfiguration>? more = null)
    {
        var listener = new ActivityListenerConfiguration();
        listener.InitialLevel.Override(ReadsSource, LogEventLevel.Verbose);
        listener.InitialLevel.Override(SqlSource, LogEventLevel.Verbose);
        listener.InitialLevel.Override("Npgsql", LogEventLevel.Verbose);       // the same statements once more
        listener.InitialLevel.Override("Experimental", LogEventLevel.Verbose); // .NET's own: DNS lookups, sockets, TLS
        more?.Invoke(listener);
        return listener.TraceTo(log);
    }

    internal static TimeSpan? Took(LogEvent e) =>
        e.Properties.TryGetValue("SpanStartTimestamp", out var v) && v is ScalarValue { Value: DateTime start } ? e.Timestamp.UtcDateTime - start.ToUniversalTime() : null;
}
