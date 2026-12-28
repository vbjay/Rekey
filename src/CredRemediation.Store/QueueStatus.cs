using System.Runtime.CompilerServices;
using System.Text.Json;
using CredRemediation.Core;

namespace CredRemediation.Store;

/// <summary>How the intake is getting on with the bundles in the inbox.</summary>
/// <param name="Known">False when this viewer's API doesn't know the inbox.</param>
/// <param name="Waiting">Arrived, not counting the one being loaded.</param>
/// <param name="Uploading">Still arriving.</param>
/// <param name="Current">The one being loaded: its id, or its file name when someone copied it in under another name.</param>
/// <param name="Loaded">Since the queue was last empty.</param>
/// <param name="Held">Not loaded, since the queue was last empty.</param>
/// <param name="Stalled">Bundles have waited a while and none is being loaded.</param>
public sealed record QueueStatus(bool Known, int Waiting, int Uploading, string? Current, int Loaded, int Held, DateTime? LatestUtc, bool Stalled)
{
    public static readonly QueueStatus Unknown = new(false, 0, 0, null, 0, 0, null, false);

    public bool Busy => Waiting > 0 || Uploading > 0 || Current is not null;
    public int Finished => Loaded + Held;
    public int Total => Finished + Waiting + (Current is null ? 0 : 1);

    /// <summary>Whether a viewer that last showed <paramref name="before"/> should load the findings again: a bundle was finished. In a long queue not for each one, but every few seconds and at the end.</summary>
    public bool ShouldReload(QueueStatus before, TimeSpan sinceReload) =>
        LatestUtc != before.LatestUtc && (!Busy || sinceReload > TimeSpan.FromSeconds(3)) || before.Busy && !Busy;

    /// <summary>What both viewers show beside the bar.</summary>
    public string Text => string.Join(", ", new[]
    {
        Stalled ? "Not moving: is the intake running? Its log says more" : Waiting > 0 || Current is not null ? $"{Finished} of {Total} bundles done" : Uploading > 0 ? null : "No bundles waiting",
        Waiting > 0 ? $"{Waiting} waiting" : null,
        Uploading > 0 ? $"{Uploading} still uploading" : null,
        Busy && Held > 0 ? $"{Held} not loaded (see the warnings)" : null,
        !Busy && LatestUtc is { } at ? $"the latest finished {at:yyyy-MM-dd HH:mm} UTC" : null,
    }.OfType<string>());

    /// <summary>What the intake writes beside the bundles, for the viewers' API, which can be another process or container.</summary>
    public sealed record Progress(string? Current, int Loaded, int Held, DateTime? LatestUtc)
    {
        private const string FileName = "queue.json";

        public void Save(string inbox)
        {
            var file = Path.Combine(inbox, FileName);
            try
            {
                File.WriteAllText(file + ".tmp", JsonSerializer.Serialize(this, IntakeConfig.Json));
                File.Move(file + ".tmp", file, overwrite: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // only for show
        }

        public static Progress Read(string inbox)
        {
            try { return JsonSerializer.Deserialize<Progress>(File.ReadAllText(Path.Combine(inbox, FileName)), IntakeConfig.Json) ?? new(null, 0, 0, null); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { return new(null, 0, 0, null); }
        }
    }

    /// <summary>The state now, and again whenever it changes. Now and then it looks without an event too, because time alone can change the state.</summary>
    internal static async IAsyncEnumerable<QueueStatus> WatchAsync(string? inbox, [EnumeratorCancellation] CancellationToken ct)
    {
        QueueStatus? last = null;
        await foreach (var _ in BundleQueue.ChangesAsync(inbox, TimeSpan.FromSeconds(10), ct))
        {
            var now = Read(inbox);
            if (now != last) yield return last = now;
        }
    }

    /// <summary>For the viewers: shows every event until <paramref name="ct"/>, and asks again when the connection is lost.</summary>
    public static async Task FollowAsync(IFindings viewer, Func<QueueStatus, Task> show, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await foreach (var q in viewer.WatchQueueAsync(ct).WithCancellation(ct)) await show(q); }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or HttpRequestException or JsonException or OperationCanceledException) { } // the regular refresh says what is wrong
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); } catch (OperationCanceledException) { return; }
        }
    }

    private static FileInfo? Existing(string file) => new FileInfo(file) is { Exists: true } f ? f : null;

    public static QueueStatus Read(string? inbox)
    {
        if (inbox is null || !Directory.Exists(inbox)) return Unknown;
        try
        {
            var p = Progress.Read(inbox);
            var files = BundleQueue.InOrder(inbox);
            var now = DateTime.UtcNow;
            // It is in the inbox while it is checked, and then in processing/. Look in that order, because it can move in between.
            var current = p.Current is null ? null : files.FirstOrDefault(f => f.Name == p.Current) ?? Existing(Path.Combine(inbox, BundleQueue.Processing, p.Current));
            // Moved away, but the intake hasn't written so yet. Without this the total would drop by one for a moment.
            if (p.Current is not null && current is null) p = File.Exists(Path.Combine(inbox, "failed", p.Current)) ? p with { Held = p.Held + 1 } : p with { Loaded = p.Loaded + 1 };
            var waiting = files.Where(f => f != current).ToList();
            var uploading = new DirectoryInfo(inbox).GetFiles("*" + BundleQueue.Pending).Count(f => f.LastWriteTimeUtc > now.AddMinutes(-10)); // older ones were cut off
            // A copied file can have an old date of its own.
            var stalled = current is null && waiting.Any(f => now - (f.CreationTimeUtc > f.LastWriteTimeUtc ? f.CreationTimeUtc : f.LastWriteTimeUtc) > TimeSpan.FromMinutes(1))
                && !(p.LatestUtc > now.AddMinutes(-1));
            var idle = current is null && waiting.Count == 0;
            return new(true, waiting.Count, uploading, current is null ? null : PlainText.OneLine(Path.GetFileNameWithoutExtension(current.Name)), idle ? 0 : p.Loaded, idle ? 0 : p.Held, p.LatestUtc, stalled);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Unknown; }
    }
}
