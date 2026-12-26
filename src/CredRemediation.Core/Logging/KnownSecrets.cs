using System.Collections.Immutable;
using System.Data.Common;
using Serilog.Core;
using Serilog.Events;
using Serilog.Parsing;

namespace CredRemediation.Core.Logging;

/// <summary>
/// The program's own secrets (database key, passwords, viewer token, ...), masked wherever they turn up in an event. Nothing logs them on
/// purpose; this catches a library that quotes one in an exception.
/// </summary>
public sealed class KnownSecrets
{
    private const int ShortestMasked = 6; // masking very short values would garble ordinary text and give them away
    private ImmutableHashSet<string> _values = [];

    public KnownSecrets Add(params IEnumerable<string?> values)
    {
        foreach (var v in values)
            if (v is { Length: >= ShortestMasked })
                ImmutableInterlocked.Update(ref _values, set => set.Add(v).Add(Uri.EscapeDataString(v)));
        return this;
    }

    /// <summary>A connection string, and the password in it.</summary>
    public KnownSecrets AddConnectionString(string connection)
    {
        Add(connection);
        try
        {
            var parts = new DbConnectionStringBuilder { ConnectionString = connection };
            foreach (var key in new[] { "password", "pwd" })
                if (parts.TryGetValue(key, out var password)) Add(password?.ToString());
        }
        catch (ArgumentException) { } // a file path, for SQLite
        return this;
    }

    public string Mask(string text)
    {
        foreach (var v in _values.OrderByDescending(v => v.Length)) text = text.Replace(v, "***", StringComparison.Ordinal);
        return text;
    }
}

internal sealed class MaskingSink(Logger inner, KnownSecrets secrets) : ILogEventSink, IDisposable, IAsyncDisposable
{
    public void Emit(LogEvent e)
    {
        var exception = e.Exception;
        if (exception?.ToString() is { } text && secrets.Mask(text) is var masked && masked != text) exception = new MaskedException(masked);
        var template = secrets.Mask(e.MessageTemplate.Text) is var t && t == e.MessageTemplate.Text ? e.MessageTemplate : new MessageTemplateParser().Parse(t);
        inner.Write(new LogEvent(e.Timestamp, e.Level, exception, template,
            e.Properties.Select(p => new LogEventProperty(p.Key, Mask(p.Value))), e.TraceId ?? default, e.SpanId ?? default));
    }

    private LogEventPropertyValue Mask(LogEventPropertyValue value) => value switch
    {
        ScalarValue { Value: { } v } s => v.ToString() is { } text && secrets.Mask(text) is var masked && masked != text ? new ScalarValue(masked) : s,
        SequenceValue s => new SequenceValue(s.Elements.Select(Mask)),
        StructureValue s => new StructureValue(s.Properties.Select(p => new LogEventProperty(p.Name, Mask(p.Value))), s.TypeTag),
        DictionaryValue d => new DictionaryValue(d.Elements.Select(p => KeyValuePair.Create(Mask(p.Key) as ScalarValue ?? p.Key, Mask(p.Value)))),
        _ => value,
    };

    public void Dispose() => inner.Dispose();
    public ValueTask DisposeAsync() => inner.DisposeAsync();

    private sealed class MaskedException(string text) : Exception(text.Split('\n')[0].Trim())
    {
        public override string ToString() => text;
    }
}
