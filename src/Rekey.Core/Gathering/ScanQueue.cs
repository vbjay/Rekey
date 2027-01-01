using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Rekey.Core.Gathering;

/// <summary>
/// Everything a scan reads goes through here: the files in the folders, and the files and folders that an analyzer adds because a file names them, or that a link
/// leads to. Whatever was read before is passed over, however many files name it. Large files are read by several threads, so adding is safe from any of them.
/// </summary>
internal sealed class ScanQueue
{
    /// <summary>Somebody could write files that name others without end.</summary>
    public const int MostNamed = 100_000;
    private const int LongestChain = 50;

    private static readonly StringComparer SamePath = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    /// <param name="Path">What it is read and reported as.</param>
    /// <param name="Real">Where it really is, which tells whether it was read before.</param>
    /// <param name="From">The file that names it, or the link that leads to it. Null for one that was found in a folder.</param>
    /// <param name="ReadBy">An analyzer that reads it whatever it is called.</param>
    /// <param name="Again">It was read before, though perhaps not by every analyzer that it is for.</param>
    public readonly record struct Item(string Path, string Real, string? From, IFileAnalyzer? ReadBy = null, bool Again = false);

    /// <param name="Path">What its files are reported in. A folder that someone names keeps that name: a site's "current" leads to another release tomorrow, and is still the same site.</param>
    /// <param name="ByLink">From is a link that the scan came across, which isn't always meant for a scan. Path is then the real one.</param>
    public readonly record struct Folder(string Path, string Real, string From, bool ByLink);

    private readonly Lock _lock = new();
    private readonly Queue<Item> _files = new();
    private readonly Queue<Folder> _folders = new();
    // A whole drive has millions of files. Their names would take more memory than the rest of the scan, so only a hash of each is kept.
    private readonly HashSet<UInt128> _done = [];
    // All of these by the real path.
    private readonly Dictionary<string, (string From, string FromReal)> _namedBy = new(SamePath);
    private readonly Dictionary<string, string> _fileLinks = new(SamePath);
    private readonly Dictionary<string, string> _folderLinks = new(SamePath);
    private readonly List<string> _away = [];
    private int _named;

    /// <summary>True once so much was named that the rest was left out.</summary>
    public bool Full { get; private set; }

    /// <summary>What was named, but turned out to be a link to another computer.</summary>
    public IReadOnlyList<string> Away => _away;

    /// <summary>A file in one of the folders.</summary>
    public void Add(string file, string real)
    {
        lock (_lock) _files.Enqueue(new(file, real, null));
    }

    /// <summary>A link in one of the folders.</summary>
    /// <param name="underItsName">Its name tells how to read it, and that of the file doesn't.</param>
    public void AddLink(string link, string real, bool underItsName)
    {
        lock (_lock)
        {
            if (!More()) return;
            _fileLinks.TryAdd(real, link);
            if (underItsName) { _files.Enqueue(new(link, real, null)); return; }
            if (!LeadsTo(link, real)) _namedBy.TryAdd(real, (link, link));
            _files.Enqueue(new(real, real, link));
        }
    }

    public void AddFolderLink(string link, string real)
    {
        lock (_lock) if (More()) _folders.Enqueue(new(real, real, link, true));
    }

    /// <summary>A file or folder that another file names, by its full path.</summary>
    public void AddNamed(string path, string from, IFileAnalyzer? readBy)
    {
        var real = RealPath.Of(path) ?? path;
        if (Transport.PrivateNetwork.IsNetworkPath(real)) { lock (_lock) _away.Add(path); return; }
        var fromReal = RealPath.Of(from) ?? from;
        if (!Path.Exists(real) && SeenOtherwise(path, from, fromReal) is { } other) (path, real) = other;
        var folder = Directory.Exists(real);
        lock (_lock)
        {
            if (!More()) return;
            if (folder) { _folders.Enqueue(new(path, real, from, false)); return; }
            if (!LeadsTo(fromReal, real)) _namedBy.TryAdd(real, (from, fromReal));
            _files.Enqueue(new(path, real, from, readBy is { RunsAlongside: true } ? null : readBy)); // that kind is asked about every file anyway
        }
    }

    private bool More()
    {
        if (_named >= MostNamed) { Full = true; return false; }
        _named++;
        return true;
    }

    /// <summary>The next file. Null when there is none for now.</summary>
    public Item? NextFile()
    {
        lock (_lock) return _files.TryDequeue(out var item) ? item with { Again = !_done.Add(Key(item.Real)) } : null;
    }

    /// <summary>The next folder that wasn't gone through yet, neither by itself nor as part of another one.</summary>
    public Folder? NextFolder()
    {
        lock (_lock)
            while (_folders.TryDequeue(out var folder))
                if (!_done.Contains(FolderKey(folder.Real))) return folder;
        return null;
    }

    public bool HasRead(string real, IFileAnalyzer analyzer)
    {
        lock (_lock) return _done.Contains(Key(real, analyzer));
    }

    /// <summary>These analyzers get this file now.</summary>
    public void Reading(string file, IEnumerable<IFileAnalyzer> analyzers)
    {
        lock (_lock) foreach (var a in analyzers) _done.Add(Key(file, a));
    }

    /// <summary>The files in this folder are gone through now.</summary>
    public void Entered(string folder)
    {
        lock (_lock) _done.Add(FolderKey(folder));
    }

    /// <summary>A folder that is only scanned because of a link. Findings in it say so.</summary>
    public void LedTo(string real, string link)
    {
        lock (_lock) _folderLinks.TryAdd(real, link);
    }

    /// <summary>Notes on a finding which file or link led to its file, whichever of the two was read first.</summary>
    public Finding WithSource(Finding f)
    {
        if (f.Metadata.ContainsKey(FindingKeys.LinkedFrom) || !Path.IsPathFullyQualified(f.FilePath)) return f; // the latter: no file, but what a program said
        var real = RealPath.Of(f.FilePath) ?? f.FilePath;
        lock (_lock)
            return (_namedBy.TryGetValue(real, out var named) ? named.From : Above(real, _folderLinks)?.Link) is not { } from ? f
                : f with { Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.LinkedFrom] = from } };
    }

    /// <summary>
    /// "..\secrets.config" in a site that is a link to releases\5 is beside the link for one program, and in releases for another. Both are tried when nothing is at the first place.
    /// </summary>
    private (string Path, string Real)? SeenOtherwise(string path, string from, string fromReal)
    {
        if (Path.GetDirectoryName(from) is not { } folder || Path.GetDirectoryName(fromReal) is not { } folderReal) return null;
        var named = Path.GetRelativePath(folder, path);
        if (Path.IsPathRooted(named)) return null; // on another drive
        string? beside;
        lock (_lock)
            beside = _fileLinks.TryGetValue(fromReal, out var link) ? Path.GetDirectoryName(link) : Above(fromReal, _folderLinks) is { } a ? Path.Combine(a.Link, Path.GetRelativePath(a.Real, folderReal)) : null;
        foreach (var start in new[] { beside, folderReal }.OfType<string>())
        {
            var other = Path.GetFullPath(named, start);
            if (RealPath.Of(other) is { } real && !Transport.PrivateNetwork.IsNetworkPath(real) && Path.Exists(real)) return (other, real);
        }
        return null;
    }

    private static (string Real, string Link)? Above(string path, Dictionary<string, string> links)
    {
        if (links.Count > 0)
            for (var dir = Path.GetDirectoryName(path); dir is not null; dir = Path.GetDirectoryName(dir))
                if (links.TryGetValue(dir, out var link)) return (dir, link);
        return null;
    }

    /// <summary>Whether following who named whom from this file ends up at the other: files can name each other.</summary>
    private bool LeadsTo(string from, string path)
    {
        string? at = from;
        for (var i = 0; at is not null && i < LongestChain; i++, at = _namedBy.GetValueOrDefault(at).FromReal)
            if (SamePath.Equals(at, path)) return true;
        return at is not null;
    }

    private static UInt128 FolderKey(string folder) => Key(Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar);

    private static UInt128 Key(string path, IFileAnalyzer? analyzer = null) =>
        MemoryMarshal.Read<UInt128>(SHA256.HashData(Encoding.UTF8.GetBytes((OperatingSystem.IsWindows() ? path.ToUpperInvariant() : path) + (analyzer is null ? "" : "\0" + analyzer.Name))));
}
