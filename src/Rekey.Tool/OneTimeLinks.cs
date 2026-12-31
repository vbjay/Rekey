using System.Collections.Concurrent;
using Rekey.Core.Logging;

namespace Rekey.Tool;

/// <summary>
/// Links that sign a browser in to the web viewer. A link holds only a random id, which works once and for a short time. The token of the session
/// (<see cref="WebSessions"/>) is only in the browser's cookie, so what is left in a terminal, a history or a screenshot opens nothing.
/// </summary>
/// <param name="secrets">Gets the tokens of the sessions, to keep them out of the log.</param>
internal sealed class OneTimeLinks(TimeProvider? clock = null, KnownSecrets? secrets = null, TimeSpan? idle = null)
{
    public static readonly TimeSpan Valid = TimeSpan.FromMinutes(15);
    /// <summary>How often the link that get-viewer shows is replaced, so it always has some time left.</summary>
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(5);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _ids = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _used = new(0);

    public WebSessions Sessions { get; } = new(secrets, clock, idle);

    /// <param name="address">Where the viewer is, ending in a slash.</param>
    public string New(string address)
    {
        var now = _clock.GetUtcNow();
        foreach (var (old, until) in _ids) if (until <= now) _ids.TryRemove(old, out _);
        var id = WebUiHost.NewToken()[..16]; // 96 random bits
        _ids[id] = now + Valid;
        return $"{address}?link={id}";
    }

    /// <summary>True once for each id.</summary>
    public bool Use(string id)
    {
        if (!_ids.TryRemove(id, out var until) || until <= _clock.GetUtcNow()) return false;
        _used.Release();
        return true;
    }

    /// <summary>Keeps a link that still works in the file that get-viewer reads, until the viewer stops.</summary>
    public async Task KeepAsync(string file, string address, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                ViewerLink.Save(file, New(address));
                await _used.WaitAsync(Fresh, ct);
            }
        }
        catch (OperationCanceledException) { }
    }
}
