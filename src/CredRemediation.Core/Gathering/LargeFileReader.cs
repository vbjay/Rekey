using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Gathering;

/// <summary>
/// Reads a file of any size with a fixed amount of memory: in pieces that overlap. A finding counts only in the piece where it lies between the middles of the two
/// overlaps, so one on a boundary is found once, and with the text around it.
/// </summary>
public static class LargeFileReader
{
    /// <summary>Files up to this size are read whole, so analyzers see their structure.</summary>
    public const long WholeFileBytes = 10 * 1024 * 1024;

    /// <summary>The analyzer named with findings from files too large to read as JSON, XML or YAML. No remediation script handles those: their place isn't exact.</summary>
    public const string LargeFileAnalyzer = "large-file";

    internal const int PieceChars = 1024 * 1024;
    internal const int OverlapChars = 128 * 1024;

    /// <summary>What one analyzer found, or why it stopped.</summary>
    public sealed record Result(IFileAnalyzer Analyzer, List<Finding> Findings, bool Binary, Exception? Error);

    /// <summary>What one analyzer has seen so far.</summary>
    private sealed class Reading(IFileAnalyzer analyzer)
    {
        private readonly List<Finding> _findings = [];
        private readonly HashSet<(string, CredentialKind, string?)> _seen = [];
        private readonly Dictionary<string, int> _used = new(StringComparer.Ordinal);

        public IFileAnalyzer Analyzer => analyzer;
        public bool Binary { get; set; }
        public Exception? Error { get; set; }
        public bool Goes => !Binary && Error is null;
        public Result Result => new(analyzer, _findings, Binary, Error);

        public void Add(IEnumerable<Finding> findings, int from, int to)
        {
            foreach (var f in findings)
            {
                if (f.Position >= 0 && (f.Position < from || f.Position >= to)) continue; // the piece before or after has it, with more around it
                if (_seen.Add((f.Location, f.Kind, f.Value))) _findings.Add(f with { Location = SettingList.Unique(_used, f.Location), Position = -1 });
            }
        }
    }

    /// <summary>A part of the text. Findings count when they start from From up to To.</summary>
    private sealed record Piece(string Text, int Line, int From, int To, bool First);

    /// <summary>How many pieces are analyzed at once: at most half of the processors, because the server has other work to do.</summary>
    internal static int AtOnce => Math.Clamp(Environment.ProcessorCount / 2, 1, 4);

    /// <summary>Reads the file once and gives every piece to all the analyzers, some pieces at the same time. An analyzer that fails stops; the others go on.</summary>
    /// <returns>A result for each analyzer, the same whatever ran at once, and the file's hash: empty when nobody needed its end.</returns>
    public static async Task<(IReadOnlyList<Result> Results, string Sha256)> ReadAsync(Stream file, IReadOnlyCollection<IFileAnalyzer> analyzers, FileAnalysisContext about, CancellationToken ct = default, int pieceChars = PieceChars, int overlapChars = OverlapChars)
    {
        using var sha = SHA256.Create();
        await using var hashed = new CryptoStream(file, sha, CryptoStreamMode.Read, leaveOpen: true);
        using var reader = TextEncoding.Open(file, hashed);
        var readings = analyzers.Select(a => new Reading(a)).ToList();
        var running = new Queue<Task<(Reading, IReadOnlyList<Finding>, Exception?)[]>>();
        var pieces = new Queue<Piece>();
        await foreach (var piece in PiecesAsync(reader, pieceChars, overlapChars, ct))
        {
            // A database backup or another binary file: nothing in it is text, whatever its name says.
            if (piece.First && piece.Text.Contains('\0')) foreach (var r in readings.Where(r => r.Analyzer.IsFallback)) r.Binary = true;
            var going = readings.Where(r => r.Goes).ToList();
            if (going.Count == 0) { await Task.WhenAll(running); return ([.. readings.Select(r => r.Result)], ""); }
            running.Enqueue(Task.Run(() => going.Select(r => Analyze(r, piece, about)).ToArray(), CancellationToken.None));
            pieces.Enqueue(piece);
            if (running.Count >= AtOnce) await TakeAsync();
        }
        while (running.Count > 0) await TakeAsync();
        return ([.. readings.Select(r => r.Result)], Convert.ToHexString(sha.Hash!).ToLowerInvariant());

        // In the order of the file, so names and numbers don't depend on what was ready first.
        async Task TakeAsync()
        {
            var (found, piece) = (await running.Dequeue(), pieces.Dequeue());
            foreach (var (r, findings, error) in found.Where(x => x.Item1.Goes))
                if (error is null) r.Add(findings, piece.From, piece.To);
                else r.Error = error;
        }
    }

    private static async IAsyncEnumerable<Piece> PiecesAsync(StreamReader reader, int pieceChars, int overlapChars, [EnumeratorCancellation] CancellationToken ct)
    {
        var buffer = new char[pieceChars];
        var (kept, line, first) = (0, 1, true);
        while (true)
        {
            var length = kept + await reader.ReadBlockAsync(buffer.AsMemory(kept), ct);
            var last = length < buffer.Length;
            yield return new(new string(buffer, 0, length), line, first ? 0 : overlapChars / 2, last ? length : length - overlapChars / 2, first);
            if (last) yield break;
            var next = length - overlapChars;
            line += buffer.AsSpan(0, next).Count('\n');
            buffer.AsSpan(next, overlapChars).CopyTo(buffer);
            (kept, first) = (overlapChars, false);
        }
    }

    private static (Reading, IReadOnlyList<Finding>, Exception?) Analyze(Reading r, Piece piece, FileAnalysisContext about)
    {
        var ctx = new FileAnalysisContext { FilePath = about.FilePath, Content = piece.Text, MachineName = about.MachineName, FirstLine = piece.Line };
        using var named = Logging.LogContext.InAnalyzer(r.Analyzer.Name);
        try { return (r, r.Analyzer.ReadsPieces ? r.Analyzer.Analyze(ctx).ToList() : AnyText(ctx), null); }
        catch (Exception ex) { return (r, [], ex); }
    }

    private static IReadOnlyList<Finding> AnyText(FileAnalysisContext ctx)
    {
        var any = new TextSecrets(LargeFileAnalyzer, ctx);
        any.AddAssignments();
        return any.AddTheRest();
    }
}
