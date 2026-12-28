namespace CredRemediation.Store;

/// <summary>
/// The inbox is the queue: the intake loads what is in it one at a time, in order of arrival. An upload is written under a name ending in
/// <see cref="Pending"/> and renamed when it is complete; files with that ending are never picked up.
/// </summary>
public static class BundleQueue
{
    public const string Pending = ".pending";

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

    /// <summary>Two people can use the same name for different bundles: the second becomes "name-2".</summary>
    public static string FreeName(string folder, string name)
    {
        var path = Path.Combine(folder, name);
        for (var n = 2; File.Exists(path); n++) path = Path.Combine(folder, $"{Path.GetFileNameWithoutExtension(name)}-{n}{Path.GetExtension(name)}");
        return path;
    }
}
