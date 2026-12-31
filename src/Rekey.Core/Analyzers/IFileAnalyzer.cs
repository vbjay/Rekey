using Rekey.Core.Models;

namespace Rekey.Core.Analyzers;

/// <summary>Input handed to an analyzer for one file.</summary>
public sealed class FileAnalysisContext
{
    public required string FilePath { get; init; }
    public required string Content { get; init; }
    /// <summary>Name of the machine the file was read on, used to resolve ".", "(local)" and "localhost".</summary>
    public string? MachineName { get; init; }

    /// <summary>
    /// Reads a file that this file links to (web.config configSource / file attributes). Supplied by the gatherer, which
    /// also records the linked file in its output. Returns null when the file is missing or unreadable. Null when linking is off.
    /// </summary>
    public Func<string, string?>? ReadLinkedFile { get; init; }

    /// <summary>
    /// Tells the gatherer to scan another file as well, by its full path and for every analyzer, because this one names it. It does so later, once, and only when it wouldn't have
    /// anyway. Null when linking is off.
    /// </summary>
    public Action<string>? ScanToo { get; init; }

    /// <summary>
    /// When set, reads the current user's dotnet user-secrets for an id through the CLI ('dotnet user-secrets list --id ... --json')
    /// and returns the JSON, or null. Supplied by the gatherer when --use-dotnet-user-secrets is on.
    /// </summary>
    public Func<string, string?>? ReadUserSecretsViaCli { get; init; }

    /// <summary>
    /// For what someone should know about this file, such as a setting that isn't understood. Each entry already says which analyzer and file it is about. It is shown by the
    /// gatherer and, from level Information up, sent along in the bundle: the intake puts it in the log viewer (Seq). Don't log a secret. Those found in the file are masked anyway.
    /// </summary>
    public Serilog.ILogger Log { get; init; } = Serilog.Core.Logger.None;

    /// <summary>The line of the file that <see cref="Content"/> starts at: more than 1 for a later piece of a large file.</summary>
    public int FirstLine { get; init; } = 1;

    /// <summary>The file that linked to this one, when this context is for a linked file.</summary>
    public string? LinkedFrom { get; init; }

    /// <summary>How many links were followed to reach this file (0 for a file found by the scan).</summary>
    public int LinkDepth { get; init; }

    /// <summary>Full paths already analyzed in this chain, to stop link loops.</summary>
    public HashSet<string> VisitedLinks { get; init; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Makes the context for a linked file.</summary>
    public FileAnalysisContext ForLinkedFile(string path, string content) => new()
    {
        FilePath = path,
        Content = content,
        MachineName = MachineName,
        Log = Log,
        ReadLinkedFile = ReadLinkedFile,
        ScanToo = ScanToo,
        ReadUserSecretsViaCli = ReadUserSecretsViaCli,
        LinkedFrom = FilePath,
        LinkDepth = LinkDepth + 1,
        VisitedLinks = VisitedLinks,
    };
}

/// <summary>
/// A file analyzer finds credentials in one kind of file.
/// To add one: implement this in a public class in a class library of your own, then 'rekey analyzers add' that DLL or NuGet package. The next
/// gatherer that is built has it. The ones rekey-scan comes with (the Rekey.Analyzers.* projects) are found the same way.
/// </summary>
public interface IFileAnalyzer
{
    /// <summary>Short, stable name stored with each finding (e.g. "web.config").</summary>
    string Name { get; }

    /// <summary>Cheap check on the file name/path only. Return true if <see cref="Analyze"/> should be called.</summary>
    bool CanAnalyze(string filePath);

    /// <summary>
    /// Whether a text that no analyzer knows by its name is this analyzer's kind, going by its first few thousand characters. Findings then count as less certain,
    /// and a <see cref="FormatException"/> only means that it was something else after all.
    /// </summary>
    bool Recognizes(string start) => false;

    /// <summary>
    /// True for one that looks through any text for what the others don't know. It only gets text that no other analyzer takes, whatever its name, and files without a
    /// finding aren't listed in the bundle: there can be very many.
    /// </summary>
    bool IsFallback => false;

    /// <summary>
    /// True for one that looks for something the others don't, in files that they read as well, such as the names of vaults. It is asked about every text file and runs beside
    /// whichever analyzers are chosen for it, without changing that choice. A file is listed for it only when it finds something.
    /// </summary>
    bool RunsAlongside => false;

    /// <summary>
    /// True when a piece of a file makes sense without the rest, as in a script. Files over <see cref="Gathering.LargeFileReader.WholeFileBytes"/> are then
    /// given in pieces that overlap, several at the same time, so <see cref="Analyze"/> must not keep anything in fields; findings should have a <see cref="Finding.Position"/>. Without this, such a file is only searched for what can be recognized in any text.
    /// </summary>
    bool ReadsPieces => false;

    /// <summary>
    /// Folders where such files usually are, when the gatherer may not look there by itself. It scans them, with everything below them and for every analyzer, besides the usual
    /// places and the folders in its config; not when it was told where to look (--root). In either spelling: /etc/acme, C:\ProgramData\Acme, or ~/.acme for that folder of every user.
    /// It is asked once on the scanned computer, so this may look up where a program is installed. Folders that the computer doesn't have are skipped, so name those of every system.
    /// </summary>
    IEnumerable<string> Folders => [];

    /// <summary>Returns every credential found. Should not throw for malformed files; throw <see cref="FormatException"/> to record a parse error.</summary>
    IEnumerable<Finding> Analyze(FileAnalysisContext context);
}
