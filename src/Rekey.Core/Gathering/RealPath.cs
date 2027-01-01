namespace Rekey.Core.Gathering;

/// <summary>Where a path really is, with every symbolic link and junction in it followed. A scan knows files and folders by this path, so it reads each once.</summary>
public static class RealPath
{
    private const int MostLinks = 64; // links can lead to each other

    /// <returns>Null when the links in it lead round in a circle. Otherwise the path, whether or not anything is there; on another computer as soon as a link leads to one.</returns>
    public static string? Of(string path)
    {
        var at = Path.GetFullPath(path);
        if (Transport.PrivateNetwork.IsNetworkPath(at)) return at;
        var left = new Stack<string>();
        at = Split(at, left);
        var links = 0;
        while (left.TryPop(out var part))
        {
            var next = Path.Combine(at, part);
            if (LinkOf(next) is not { } target) { at = next; continue; }
            if (++links > MostLinks) return null;
            target = Path.GetFullPath(target, at);
            // Looking at it would already send this account's login there.
            if (Transport.PrivateNetwork.IsNetworkPath(target)) return target;
            at = Split(target, left);
        }
        return at;
    }

    /// <summary>What a link says, or null when it is none. A drive that is mounted in a folder isn't one: it has no other place.</summary>
    public static string? LinkOf(string path)
    {
        try { return new FileInfo(path).LinkTarget is { Length: > 0 } target && VolumeOf(target) is null ? target : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>The name that Windows gives a drive that is mounted in this folder, or null.</summary>
    public static string? MountedIn(string folder)
    {
        try { return new DirectoryInfo(folder).LinkTarget is { } target ? VolumeOf(target) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>.NET gives Volume{...}\ for those, with or without a prefix.</summary>
    internal static string? VolumeOf(string target) =>
        OperatingSystem.IsWindows() && target.Replace(@"\\?\", "", StringComparison.Ordinal).Replace(@"\??\", "", StringComparison.Ordinal) is var t && t.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase) ? t : null;

    /// <summary>Puts the parts of a path on the stack, the first on top, and gives its root.</summary>
    private static string Split(string path, Stack<string> parts)
    {
        var root = Path.GetPathRoot(path)!;
        foreach (var p in path[root.Length..].Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries).Reverse()) parts.Push(p);
        return root;
    }
}
