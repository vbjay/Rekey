using System.Runtime.CompilerServices;

namespace Rekey.Store;

/// <summary>
/// The inbox is the queue: the intake loads what is in it one at a time, in order of arrival. An upload is written under a name ending in
/// <see cref="Pending"/> and renamed when it is complete; files with that ending are never picked up.
/// </summary>
public static class BundleQueue
{
    public const string Pending = ".pending";
    /// <summary>The folder in the inbox for the bundle that passed all checks and is being loaded.</summary>
    public const string Processing = "processing";
    /// <summary>The ending of the file beside a bundle that says it was uploaded.</summary>
    public const string Receipt = ".receipt";
    /// <summary>What goes along with a bundle when it moves.</summary>
    public static readonly string[] Beside = [".sha256", Receipt];

    /// <summary>First come, first served: by the files' own time, so the order survives a restart.</summary>
    public static IReadOnlyList<FileInfo> InOrder(string inbox) =>
        new DirectoryInfo(inbox).GetFiles("*.credbundle").OrderBy(f => f.LastWriteTimeUtc).ThenBy(f => f.Name, StringComparer.Ordinal).ToList();

    private static readonly Lock Clock = new();
    private static DateTime _last;

    /// <summary>Makes a completely written pending file the last in the queue.</summary>
    public static void Add(string pending, string complete)
    {
        lock (Clock)
        {
            var now = DateTime.UtcNow;
            _last = now > _last ? now : _last.AddTicks(1); // two in the same instant still have an order
            File.SetLastWriteTimeUtc(pending, _last);
            File.Move(pending, complete);
        }
    }

    /// <summary>
    /// An event at once and whenever something arrives in the inbox, leaves it or gets its final name. Several changes together are one event.
    /// There is also one after <paramref name="atLatest"/> without any, for folders whose changes the system doesn't tell, such as network shares.
    /// </summary>
    public static async IAsyncEnumerable<DateTime> ChangesAsync(string? inbox, TimeSpan atLatest, [EnumeratorCancellation] CancellationToken ct)
    {
        using var changed = new SemaphoreSlim(0);
        using var watcher = Watcher(inbox, () => { try { changed.Release(); } catch (ObjectDisposedException) { } });
        while (true)
        {
            while (changed.Wait(0, CancellationToken.None)) { }
            yield return DateTime.UtcNow;
            await Task.Delay(TimeSpan.FromMilliseconds(200), ct); // there can be many a second
            await changed.WaitAsync(watcher is null && atLatest > TimeSpan.FromSeconds(2) ? TimeSpan.FromSeconds(2) : atLatest, ct);
        }
    }

    private static FileSystemWatcher? Watcher(string? inbox, Action changed)
    {
        if (inbox is null || !Directory.Exists(inbox)) return null;
        FileSystemWatcher? w = null;
        try
        {
            w = new FileSystemWatcher(inbox);
            w.Created += (_, _) => changed();
            w.Deleted += (_, _) => changed();
            w.Renamed += (_, _) => changed();
            w.Error += (_, _) => changed(); // too many at once
            w.EnableRaisingEvents = true;
            return w;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { w?.Dispose(); return null; }
    }

    /// <summary>Two people can use the same name for different bundles: the second becomes "name-2".</summary>
    public static string FreeName(string folder, string name)
    {
        var path = Path.Combine(folder, name);
        for (var n = 2; File.Exists(path); n++) path = Path.Combine(folder, $"{Path.GetFileNameWithoutExtension(name)}-{n}{Path.GetExtension(name)}");
        return path;
    }
}
