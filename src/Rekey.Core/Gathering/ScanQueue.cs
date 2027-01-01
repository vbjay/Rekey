using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;

namespace Rekey.Core.Gathering;

/// <summary>
/// Everything a scan reads goes through here: the files in the folders, and the files and folders that an analyzer adds because a file names them. Whatever was read before is
/// passed over, however many files name it. Large files are read by several threads, so adding is safe from any of them.
/// </summary>
internal sealed class ScanQueue
{
    /// <summary>Somebody could write files that name others without end.</summary>
    public const int MostNamed = 100_000;
    private const int LongestChain = 50;

    private static readonly StringComparer SamePath = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    /// <param name="From">The file that names it. Null for one that was found in a folder.</param>
    /// <param name="ReadBy">An analyzer that reads it whatever it is called.</param>
    /// <param name="OnlyBy">The others have read it already.</param>
    public readonly record struct Item(string Path, string? From, IFileAnalyzer? ReadBy, bool OnlyBy);

    private readonly Lock _lock = new();
    private readonly Queue<Item> _files = new();
    private readonly Queue<(string Path, string From)> _folders = new();
    // A whole drive has millions of files. Their names would take more memory than the rest of the scan, so only a hash of each is kept.
    private readonly HashSet<UInt128> _done = [];
    private readonly Dictionary<string, string> _namedBy = new(SamePath);
    private int _named;

    /// <summary>True once so much was named that the rest was left out.</summary>
    public bool Full { get; private set; }

    /// <summary>A file in one of the folders.</summary>
    public void Add(string file)
    {
        lock (_lock) _files.Enqueue(new(file, null, null, false));
    }

    /// <summary>A file or folder that another file names, by its full path.</summary>
    public void AddNamed(string path, string from, IFileAnalyzer? readBy)
    {
        var folder = Directory.Exists(path);
        if (folder) path = WithoutLink(path);
        lock (_lock)
        {
            if (_named >= MostNamed) { Full = true; return; }
            _named++;
            if (folder) { _folders.Enqueue((path, from)); return; }
            if (!LeadsTo(from, path)) _namedBy.TryAdd(path, from);
            _files.Enqueue(new(path, from, readBy is { RunsAlongside: true } ? null : readBy, false)); // that kind is asked about every file anyway
        }
    }

    /// <summary>The next file that wasn't read yet, or not by the analyzer that it is for. Null when there is none for now.</summary>
    public Item? NextFile()
    {
        lock (_lock)
            while (_files.TryDequeue(out var item))
            {
                if (_done.Add(Key(item.Path))) return item;
                if (item.ReadBy is { } a && !_done.Contains(Key(item.Path, a))) return item with { OnlyBy = true };
            }
        return null;
    }

    /// <summary>The next folder that wasn't gone through yet, neither by itself nor as part of another one.</summary>
    public (string Path, string From)? NextFolder()
    {
        lock (_lock)
            while (_folders.TryDequeue(out var folder))
                if (!_done.Contains(Key(Path.TrimEndingDirectorySeparator(folder.Path) + Path.DirectorySeparatorChar))) return folder;
        return null;
    }

    /// <summary>These analyzers get this file now.</summary>
    public void Reading(string file, IEnumerable<IFileAnalyzer> analyzers)
    {
        lock (_lock) foreach (var a in analyzers) _done.Add(Key(file, a));
    }

    /// <summary>The files in this folder are gone through now.</summary>
    public void Entered(string folder)
    {
        lock (_lock) _done.Add(Key(Path.TrimEndingDirectorySeparator(folder) + Path.DirectorySeparatorChar));
    }

    /// <summary>Notes on a finding which file led to its file, whichever of the two was read first.</summary>
    public Finding WithSource(Finding f)
    {
        lock (_lock)
            return f.Metadata.ContainsKey(FindingKeys.LinkedFrom) || !_namedBy.TryGetValue(f.FilePath, out var from) ? f
                : f with { Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.LinkedFrom] = from } };
    }

    /// <summary>A "current" link and the release it leads to are one folder.</summary>
    private static string WithoutLink(string folder)
    {
        try { return new DirectoryInfo(folder).ResolveLinkTarget(true)?.FullName ?? folder; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return folder; }
    }

    /// <summary>Whether following who named whom from this file ends up at the other: files can name each other.</summary>
    private bool LeadsTo(string from, string path)
    {
        string? at = from;
        for (var i = 0; at is not null && i < LongestChain; i++, at = _namedBy.GetValueOrDefault(at))
            if (SamePath.Equals(at, path)) return true;
        return at is not null;
    }

    private static UInt128 Key(string path, IFileAnalyzer? analyzer = null) =>
        MemoryMarshal.Read<UInt128>(SHA256.HashData(Encoding.UTF8.GetBytes((OperatingSystem.IsWindows() ? path.ToUpperInvariant() : path) + (analyzer is null ? "" : "\0" + analyzer.Name))));
}
