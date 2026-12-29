using System.IO.Compression;
using Rekey.Core.Analyzers;
using Rekey.Core.Logging;
using Rekey.Core.Models;

namespace Rekey.Core.Gathering;

/// <summary>
/// Looks inside archives. Whoever made one may have meant to stop this program, so there are limits on how deep, how many files and how much unpacked content, everything
/// is read as a stream, and nothing is written to the disk: the names in an archive are only shown.
/// </summary>
public sealed partial class ConfigScanner
{
    private const string Locked = "password-protected";
    private const string Broken = "damaged, or packed in a way this program doesn't know";
    private const string TooDeep = "too many archives inside each other";
    private const string TooBig = "an archive too large to open inside another one";
    private const int LongestName = 500;

    /// <param name="file">At its start; it allows going back.</param>
    private async Task ScanArchiveAsync(string path, Stream file, ArchiveKind kind, DateTimeOffset lastWrite, Scan scan, CancellationToken ct)
    {
        using var span = Spans.Start("read archive").With("Path", path);
        var budget = new ArchiveBudget(scan.Options);
        var before = scan.Findings.Count;
        scan.InArchive = true;
        try
        {
            await OpenArchiveAsync(path, file, kind, lastWrite, 1, budget, scan, ct);
        }
        catch (ArchiveLimitException ex)
        {
            scan.Errors.Add(new GatherError(path, ex.Message));
            span.Fail("limit");
        }
        catch (Exception ex) when (IsBroken(ex))
        {
            scan.Errors.Add(new GatherError(path, $"Only searched in part, or not at all: it is {Broken}."));
            span.Fail("damaged");
        }
        finally
        {
            scan.InArchive = false;
        }
        scan.Errors.AddRange(budget.Problems.Select(p => new GatherError(path, p)));
        // No script can change a value in there.
        for (var i = before; i < scan.Findings.Count; i++)
        {
            var f = scan.Findings[i];
            scan.Findings[i] = f with { Metadata = new(f.Metadata, StringComparer.OrdinalIgnoreCase) { [FindingKeys.Inside] = f.Metadata.TryGetValue(FindingKeys.Inside, out var i2) ? $"archive, {i2}" : "archive" } };
        }
        span.With("Findings", scan.Findings.Count - before);
    }

    private static bool IsBroken(Exception ex) => ex is IOException or InvalidDataException or NotSupportedException or ArgumentException or OverflowException;

    private async Task OpenArchiveAsync(string path, Stream content, ArchiveKind kind, DateTimeOffset lastWrite, int depth, ArchiveBudget budget, Scan scan, CancellationToken ct)
    {
        switch (kind)
        {
            case ArchiveKind.Zip:
                await using (var guard = new ZipListGuard(content, budget))
                using (var zip = new ZipArchive(guard, ZipArchiveMode.Read, leaveOpen: true))
                {
                    var entries = zip.Entries;
                    guard.ListRead();
                    foreach (var entry in entries)
                    {
                        ct.ThrowIfCancellationRequested();
                        budget.TakeEntry();
                        if (entry.Length == 0 || entry.FullName.EndsWith('/')) continue;
                        var name = NameInside(path, entry.FullName);
                        if (entry.IsEncrypted) { budget.Problem(Locked, name); continue; }
                        // One bad file doesn't keep the others from being read.
                        try
                        {
                            await using var unpacked = entry.Open();
                            await ScanEntryAsync(name, new CountedStream(unpacked, budget), entry.LastWriteTime, depth, budget, scan, ct);
                        }
                        catch (Exception ex) when (IsBroken(ex)) { budget.Problem(Broken, name); }
                    }
                }
                break;

            case ArchiveKind.Gzip:
                budget.TakeEntry();
                await using (var unpacked = new GZipStream(content, CompressionMode.Decompress, leaveOpen: true))
                {
                    var file = Path.GetFileName(path);
                    var inner = file.EndsWith(".tgz", StringComparison.OrdinalIgnoreCase) ? file[..^4] + ".tar" : file.EndsWith(".gz", StringComparison.OrdinalIgnoreCase) && file.Length > 3 ? file[..^3] : file;
                    await ScanEntryAsync(NameInside(path, inner), new CountedStream(unpacked, budget), lastWrite, depth, budget, scan, ct);
                }
                break;

            case ArchiveKind.Tar:
                var tar = new TarFiles(content);
                while (tar.Next(budget) is { } entry)
                {
                    ct.ThrowIfCancellationRequested();
                    if (entry.Size > 0) await ScanEntryAsync(NameInside(path, entry.Name), tar.Content, entry.LastWrite, depth, budget, scan, ct);
                }
                break;
        }
    }

    /// <summary>A file in an archive, by the same rules as one on the disk.</summary>
    private async Task ScanEntryAsync(string path, Stream content, DateTimeOffset lastWrite, int depth, ArchiveBudget budget, Scan scan, CancellationToken ct)
    {
        var folders = path[(path.IndexOf("!/", StringComparison.Ordinal) + 2)..].Split('/')[..^1];
        if (folders.FirstOrDefault(scan.Options.ExcludedDirectoryNames.Contains) is { } left) { scan.Skipped.Add(path, SkippedFiles.LeftOut, type: left); return; }

        var head = new byte[FileContent.HeadBytes];
        head = head[..await content.ReadAtLeastAsync(head, head.Length, throwOnEndOfStream: false, ct)];
        if (head.Length == 0) return;
        if (FileContent.ArchiveOf(head) is { } kind)
        {
            // A tar in a gzip is one archive to people.
            var deeper = kind == ArchiveKind.Tar ? depth : depth + 1;
            if (deeper > budget.Depth) budget.Problem(TooDeep, path);
            else if (kind != ArchiveKind.Zip) await OpenArchiveAsync(path, new RejoinedStream(head, content), kind, lastWrite, deeper, budget, scan, ct);
            else if (await WholeAsync(head, content, budget.Memory, ct) is ({ } zip, true))
            {
                var size = (int)zip.Length;
                budget.Memory -= size;
                try { await OpenArchiveAsync(path, zip, kind, lastWrite, deeper, budget, scan, ct); }
                finally { budget.Memory += size; }
            }
            else budget.Problem(TooBig, path);
            return;
        }
        // Most files in archives are programs and pictures. Those aren't unpacked any further.
        if (FileContent.Unopened(head) is not null || !FileContent.IsText(head)) { await ScanStreamAsync(path, Stream.Null, head, head.Length, lastWrite, scan, ct); return; }

        var (start, complete) = await WholeAsync(head, content, (int)LargeFileReader.WholeFileBytes, ct);
        Stream text = complete ? start : new RejoinedStream(start.GetBuffer().AsMemory(0, (int)start.Length), content);
        var length = complete ? start.Length : LargeFileReader.WholeFileBytes + 1; // how large it says it is proves nothing
        var known = registry.For(path).Where(a => !a.IsFallback).ToList();
        if (known.Count == 0) await ScanStreamAsync(path, text, head, length, lastWrite, scan, ct);
        else if (!complete) await ScanLargeAsync(path, text, length, lastWrite, [.. known, .. registry.Alongside(path, pieces: true)], guessed: false, scan, ct);
        else
        {
            using var reader = TextEncoding.Open(text);
            var all = await reader.ReadToEndAsync(ct);
            // Packages hold templates of settings files, which aren't valid yet. That is no error on this computer, and they are still text.
            if (!Analyze(path, all, length, lastWrite, [.. known, .. registry.Alongside(path, pieces: false)], guessed: true, scan) && registry.ForAnyText(path) is { } any) Analyze(path, all, length, lastWrite, [any], guessed: true, scan);
        }
    }

    /// <summary>Reads on into memory, up to so many bytes. Complete is false when there is more.</summary>
    private static async Task<(MemoryStream Bytes, bool Complete)> WholeAsync(byte[] head, Stream rest, int most, CancellationToken ct)
    {
        var all = new MemoryStream();
        all.Write(head);
        var buffer = new byte[64 * 1024];
        while (all.Length <= most)
        {
            var n = await rest.ReadAsync(buffer, ct);
            if (n == 0) { all.Position = 0; return (all, true); }
            all.Write(buffer, 0, n);
        }
        all.Position = 0;
        return (all, false);
    }

    /// <summary>C:\x\site.zip!/app/web.config. The name comes from the archive, so it may hold anything.</summary>
    internal static string NameInside(string archive, string name)
    {
        name = PlainText.OneLine(name.Replace('\\', '/')).TrimStart('/');
        return $"{archive}!/{(name.Length > LongestName ? "..." + name[^LongestName..] : name)}";
    }
}
