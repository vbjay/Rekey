using System.Collections.Concurrent;

namespace CredRemediation.Tool;

/// <summary>
/// Links that sign a browser in to the web viewer. A link holds only a random id, which works once and for a short time. The access token itself stays here
/// and in the browser's cookie, so what is left in a terminal, a history or a screenshot opens nothing.
/// </summary>
internal sealed class OneTimeLinks(TimeProvider? clock = null)
{
    public static readonly TimeSpan Valid = TimeSpan.FromMinutes(15);
    /// <summary>How often the link that get-viewer shows is replaced, so it always has some time left.</summary>
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(5);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _ids = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _used = new(0);

    /// <summary>What the browser's cookie holds once a link let it in. For the log's list of secrets, and never for a link.</summary>
    public string Token { get; } = WebUiHost.NewToken();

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
