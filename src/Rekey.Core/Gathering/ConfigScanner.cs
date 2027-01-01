using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Logging;
using Rekey.Core.Models;

namespace Rekey.Core.Gathering;

public enum UserSecretsCliMode { Auto, On, Off }

public sealed class ScanOptions
{
    public List<string> Roots { get; init; } = [];
    /// <summary>What couldn't be read while looking for the roots. Goes into the bundle too, so people see what may be missing.</summary>
    public IReadOnlyCollection<GatherError> EarlierErrors { get; init; } = [];
    /// <summary>Larger files are skipped, and listed as such. Below it, a file over <see cref="LargeFileReader.WholeFileBytes"/> is read in pieces.</summary>
    public long MaxFileBytes { get; init; } = 2L * 1024 * 1024 * 1024;
    /// <summary>How many archives inside each other are opened: 1 opens only those on the disk, 0 none. A .tar.gz counts as one.</summary>
    public int ArchiveDepth { get; init; } = 4;
    /// <summary>How much may be unpacked from one archive on the disk, with all the archives in it.</summary>
    public long ArchiveBytes { get; init; } = 1024L * 1024 * 1024;
    /// <summary>How many files one archive on the disk may hold, with all the archives in it.</summary>
    public int ArchiveEntries { get; init; } = 100_000;
    public HashSet<string> ExcludedDirectoryNames { get; init; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".svn", ".hg", "node_modules", "$Recycle.Bin", "System Volume Information", "WinSxS", ".vs", "packages",
    };
    /// <summary>Gets a line for every file and folder that is left out: the reason, a tab and the path. The bundle only gets their number per kind.</summary>
    public TextWriter? SkippedList { get; set; }
    /// <summary>Also scan the files and folders that an analyzer adds because a file names them, such as configSource in a web.config.</summary>
    public bool FollowLinkedFiles { get; init; } = true;
    /// <summary>Resolve the server names found in findings using this machine's DNS.</summary>
    public bool ResolveDns { get; init; } = true;
    public TimeSpan DnsTimeout { get; init; } = TimeSpan.FromSeconds(3);
    /// <summary>Extra DNS suffixes to try for short names, on top of the machine's own.</summary>
    public List<string> ExtraDnsSuffixes { get; init; } = [];
    /// <summary>
    /// Read the current user's dotnet user-secrets through 'dotnet user-secrets list --id' as well as from files.
    /// Auto (default) turns it on when the pre-scan probe finds a .NET SDK.
    /// </summary>
    public UserSecretsCliMode UserSecretsCli { get; init; } = UserSecretsCliMode.Auto;
    /// <summary>The gatherer's own arguments, recorded in the bundle metadata.</summary>
    public IReadOnlyList<string> CommandLine { get; init; } = [];
    /// <summary>Who made the gatherer's config, for the bundle's metadata.</summary>
    public Metadata.RunBy? ConfigCreatedBy { get; init; }
    /// <summary>Report this machine name instead of the real one (for example when the gatherer runs in a container).</summary>
    public string? MachineNameOverride { get; init; }
    /// <summary>Where IIS and the .NET Framework keep their configuration. In WSL that of the Windows around it; null without a Windows.</summary>
    public string? WindowsFolder { get; init; } = MachineKeyReader.WindowsHere();
    /// <summary>Also note which SSH keys may log in to this computer's accounts, whatever folders are scanned. Files of that kind in the scanned folders are always read.</summary>
    public bool TrustedSshKeys { get; init; }

    /// <summary>Also read the environment variables that no file has: see <see cref="SetVariables"/>.</summary>
    public bool SetVariables { get; init; }
    public Serilog.ILogger? Log { get; init; }
}

/// <summary>Walks the roots, runs the matching analyzers on each file and builds a <see cref="GatherBundle"/>.</summary>
public sealed partial class ConfigScanner(AnalyzerRegistry registry)
{
    private bool _useCli;

    /// <summary>What one scan has so far.</summary>
    private sealed record Scan(ScanOptions Options, HostInfo Host, SkippedFiles Skipped)
    {
        public List<ScannedFile> Files { get; } = [];
        public List<Finding> Findings { get; } = [];
        public List<GatherError> Errors { get; } = [];
        public List<AnalyzerLogEntry> AnalyzerLog { get; } = [];
        public ScanQueue Queue { get; } = new();
        /// <summary>The folders to go through. It grows when a file names another one.</summary>
        public List<(string Path, string Real)> Roots { get; } = [];
        /// <summary>Those of them that a file named.</summary>
        public List<string> Added { get; } = [];
        /// <summary>In how many of them the files known by name were read, and in how many the others.</summary>
        public int KnownRead { get; set; }
        public int OthersRead { get; set; }
        /// <summary>The user-secrets that dotnet was asked for. Several projects can have the same.</summary>
        public HashSet<string> SecretsAsked { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int Seen { get; set; }
        public MachineKeyReader MachineKeys { get; } = new(Options.WindowsFolder);
        public SshTrustReader SshTrust => _sshTrust ??= new(Errors);
        private SshTrustReader? _sshTrust;
        /// <summary>What an archive says about other files has nothing to do with the files on this computer.</summary>
        public bool InArchive { get; set; }
    }

    public Task<GatherBundle> ScanAsync(ScanOptions options, CancellationToken ct = default) => Spans.RunAsync("scan", async span =>
    {
        var bundle = await ScanCoreAsync(options, ct);
        span.With("Host", bundle.Host.MachineName).With("Files", bundle.Files.Count).With("Findings", bundle.Findings.Count).With("Errors", bundle.Errors.Count);
        return bundle;
    });

    private async Task<GatherBundle> ScanCoreAsync(ScanOptions options, CancellationToken ct)
    {
        // How long each part took goes into the bundle: the gatherer's own log stays on that computer.
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var timings = new System.Text.Json.Nodes.JsonObject();
        var lap = TimeSpan.Zero;
        void Took(string part) { var now = clock.Elapsed; timings[part] = (long)(now - lap).TotalMilliseconds; lap = now; }

        var host = Spans.Run("identify computer", _ => HostInfoCollector.Collect(options.ExtraDnsSuffixes, options.MachineNameOverride));

        // Pre-scan probe: is a .NET SDK here? It decides whether 'dotnet user-secrets' can be used.
        var sdks = options.UserSecretsCli == UserSecretsCliMode.Off ? [] : Spans.Run("look for .NET SDK", _ => EnvironmentProbe.DotnetSdks(TimeSpan.FromSeconds(20)));
        host = host with { DotnetSdks = sdks };
        _useCli = options.UserSecretsCli == UserSecretsCliMode.On || options.UserSecretsCli == UserSecretsCliMode.Auto && sdks.Count > 0;
        if (sdks.Count > 0) options.Log?.Information(".NET SDK found ({SdkCount}); dotnet user-secrets CLI {UserSecretsCli}", sdks.Count, _useCli ? "on" : "off");
        else options.Log?.Information("No .NET SDK found; user-secrets read from files{Note}", options.UserSecretsCli == UserSecretsCliMode.On ? " (CLI forced on, will fail quietly)" : "");
        var scan = new Scan(options, host, new SkippedFiles(options.SkippedList));
        var (files, findings, errors) = (scan.Files, scan.Findings, scan.Errors);

        options.Log?.Debug("Host {Host}, full name {Fqdn}, {Addresses} address(es), DNS suffixes {DnsSuffixes}, fingerprint of {Parts} part(s)",
            host.MachineName, host.Fqdn, host.IpAddresses.Count, host.DnsSuffixes, host.Identity?.Count ?? 0);
        Took("identifyComputerMs");
        foreach (var root in options.Roots.Select(Path.GetFullPath).Distinct(SamePath))
            if (File.Exists(root) || Directory.Exists(root))
            {
                var real = RealPath.Of(root) ?? root;
                if (!scan.Roots.Exists(r => SamePath.Equals(r.Real, real))) scan.Roots.Add((root, real));
            }
            else errors.Add(new GatherError(root, "Root does not exist, or this account can't see it."));

        await CrawlAsync(scan, ct);
        // A site without a machine key of its own uses the computer's, so that is read whatever folders were asked for.
        foreach (var file in scan.MachineKeys.MachineLevelFiles()) scan.Queue.Add(file, RealPath.Of(file) ?? file);
        await CrawlAsync(scan, ct);
        var machineKeySites = scan.MachineKeys.Sites();
        if (scan.MachineKeys.Problem is { } problem && errors.All(x => !SamePath.Equals(x.Path, problem.Path))) errors.Add(problem);
        if (options.TrustedSshKeys) Spans.Run("read trusted SSH keys", _ => { scan.SshTrust.AddAccounts(); return 0; });
        if (options.SetVariables)
            Spans.Run("read environment variables", _ =>
            {
                foreach (var set in SetVariables.Read(errors))
                {
                    // Written like an .env file. Of running programs there are only names, so nothing but the analyzers beside the usual ones has a use for those.
                    List<IFileAnalyzer> readers = [.. SetVariables.InRegistry(set.Path) ? registry.For(".env").Where(a => !a.IsFallback) : [], .. registry.Alongside(set.Path, pieces: false)];
                    if (readers.Count > 0) Analyze(set.Path, set.Text, set.Text.Length, default, readers, guessed: true, scan);
                }
                return 0;
            });
        await CrawlAsync(scan, ct);
        foreach (var link in scan.Queue.Away) scan.Skipped.Add(link, SkippedFiles.LinkAway, type: "link");
        if (scan.Queue.Full) errors.Add(new GatherError("(files that others name)", $"Over {ScanQueue.MostNamed} files and folders are named in other files. The rest of them were only scanned where they are in a scanned folder."));
        errors.AddRange(options.EarlierErrors.Where(e => errors.All(x => !SamePath.Equals(x.Path, e.Path))).ToList());
        Took("readFilesMs");
        timings["filesSeen"] = scan.Seen;

        var dns = options.ResolveDns ? await Spans.RunAsync("look up server names", async span =>
        {
            var r = await DnsCollector.ResolveAsync(findings, host, options.DnsTimeout, ct);
            span.With("Names", r.Count).With("NotFound", r.Count(x => x.Error is not null));
            return r;
        }) : [];
        foreach (var d in dns) options.Log?.Debug("DNS: {Name} is {Addresses}{Error}", d.Name, d.Addresses, d.Error);
        Took("lookUpNamesMs");
        var metadata = Metadata.MetadataCollector.Collect(Metadata.MetadataCollector.Discover(),
            new Metadata.MetadataContext { CommandLine = options.CommandLine, ConfigCreatedBy = options.ConfigCreatedBy, MachineName = host.MachineName, DotnetSdks = host.DotnetSdks });
        Took("collectMetadataMs");
        timings["totalMs"] = clock.ElapsedMilliseconds;
        metadata["timings"] = timings;
        metadata["skipped"] = scan.Skipped.ToJson();
        if (machineKeySites.Count > 0) metadata[SiteMachineKeys.Section] = SiteMachineKeys.ToJson(machineKeySites);
        if (scan.SshTrust.Found is { } trust) metadata[SshTrust.Section] = SshTrust.ToJson(trust);
        foreach (var e in errors) options.Log?.Debug("Not read: {Path}: {Error}", e.Path, e.Message);

        return new GatherBundle
        {
            Host = host,
            Roots = [.. options.Roots, .. scan.Added],
            Files = files,
            Findings = findings.Select(scan.Queue.WithSource)
                .GroupBy(f => (OperatingSystem.IsWindows() ? f.FilePath.ToLowerInvariant() : f.FilePath, f.Location, f.Kind))
                .Select(g => g.First())
                .ToList(),
            DnsResolutions = dns,
            Errors = errors,
            AnalyzerLog = scan.AnalyzerLog,
            Metadata = metadata,
        };
    }

    /// <summary>On Linux App.env and app.env are two files.</summary>
    private static readonly StringComparer SamePath = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private async Task ScanFileAsync(ScanQueue.Item file, List<IFileAnalyzer> analyzers, Scan scan, CancellationToken ct)
    {
        var path = file.Path;
        scan.Queue.Reading(file.Real, analyzers);
        IEnumerable<IFileAnalyzer> Beside(bool pieces) => file.Again ? [] : registry.Alongside(path, pieces);

        using var span = Spans.Start("read file").With("Path", path);
        if (Length(path) is > LargeFileReader.WholeFileBytes and var size && size <= scan.Options.MaxFileBytes)
        {
            try
            {
                await using var large = OpenFile(path, FileOptions.Asynchronous | FileOptions.SequentialScan);
                await ScanLargeAsync(path, large, size, File.GetLastWriteTimeUtc(path), [.. analyzers, .. Beside(pieces: true)], guessed: false, scan, ct);
                span.With("Bytes", size);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                scan.Errors.Add(new GatherError(path, ex.Message));
                span.Fail("not readable");
            }
            return;
        }
        var content = ReadText(path, scan.Options, scan.Errors, out var info);
        if (content is null) span.Fail("not readable");
        span.With("Bytes", info is { Exists: true } ? info.Length : null).With("Analyzers", string.Join(", ", analyzers.Select(a => a.Name)));
        if (content is not null) scan.MachineKeys.AddLinked(file.Real, content);
        if (content is not null) Analyze(path, content, info!.Length, info.LastWriteTimeUtc, [.. analyzers, .. Beside(pieces: false)], guessed: false, scan);
    }

    /// <summary>A file with a name that says nothing. Its first bytes tell whether it is text, and which kind.</summary>
    private async Task ScanByContentAsync(string path, Scan scan, CancellationToken ct)
    {
        long size = 0;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return; // gone since
            size = info.Length;
            if (size == 0) return; // nothing to find, and on Linux it can be a pipe: opening one waits forever
            if (OperatingSystem.IsWindows() && ((int)info.Attributes & (RecallOnOpen | RecallOnRead)) != 0) { scan.Skipped.Add(path, SkippedFiles.CloudOnly, size); return; }

            await using var file = OpenFile(path, FileOptions.Asynchronous);
            var head = new byte[FileContent.HeadBytes];
            head = head[..await file.ReadAtLeastAsync(head, head.Length, throwOnEndOfStream: false, ct)];
            file.Position = 0;
            if (FileContent.ArchiveOf(head) is { } archive)
            {
                if (scan.Options.ArchiveDepth < 1) scan.Skipped.Add(path, SkippedFiles.Archive, size);
                else if (size > scan.Options.MaxFileBytes) scan.Errors.Add(TooLarge(path, size, scan.Options.MaxFileBytes));
                else await ScanArchiveAsync(path, file, archive, info.LastWriteTimeUtc, scan, ct);
                return;
            }
            await ScanStreamAsync(path, file, head, size, info.LastWriteTimeUtc, scan, ct);
        }
        catch (UnauthorizedAccessException ex) { scan.Errors.Add(new GatherError(path, ex.Message)); } // someone has to know that something may be missing
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { } // gone since, or a link to nothing
        catch (IOException) { scan.Skipped.Add(path, SkippedFiles.InUse, size); }
    }

    // Windows' marks for a file that is downloaded when it is read, such as OneDrive's.
    private const int RecallOnOpen = 0x40000, RecallOnRead = 0x400000;

    /// <param name="content">At its start.</param>
    /// <param name="head">Its first bytes.</param>
    private async Task ScanStreamAsync(string path, Stream content, byte[] head, long size, DateTimeOffset lastWrite, Scan scan, CancellationToken ct)
    {
        if (FileContent.Unopened(head) is { } format) { scan.Skipped.Add(path, SkippedFiles.CantOpen, size, format); return; }
        if (!FileContent.IsText(head)) { scan.Skipped.Add(path, SkippedFiles.NotText, size); return; }
        if (size > scan.Options.MaxFileBytes) { scan.Errors.Add(TooLarge(path, size, scan.Options.MaxFileBytes)); return; }

        var (known, copy) = registry.Recognize(path, FileContent.Start(head));
        var guess = known.ToList();
        var any = registry.ForAnyText(path);
        var beside = registry.Alongside(path, pieces: size > LargeFileReader.WholeFileBytes).ToList();
        if (guess.Count + beside.Count == 0 && any is null) { scan.Skipped.Add(path, SkippedFiles.NoAnalyzer, size); return; }

        using var span = Spans.Start("read file").With("Path", path).With("Bytes", size);
        if (size > LargeFileReader.WholeFileBytes)
        {
            // In pieces there is no structure to go by, so the others are of no use here.
            guess.RemoveAll(a => !a.ReadsPieces);
            if (guess.Count + beside.Count == 0 && any is null) { scan.Skipped.Add(path, SkippedFiles.NoAnalyzer, size); return; }
            await ScanLargeAsync(path, content, size, lastWrite, [.. guess.Count > 0 ? guess : any is null ? [] : [any], .. beside], guessed: true, scan, ct);
            return;
        }
        using var reader = TextEncoding.Open(content);
        var text = await reader.ReadToEndAsync(ct);
        if (!FileContent.IsText(text)) { scan.Skipped.Add(path, SkippedFiles.NotText, size); return; }
        if (!scan.InArchive) scan.Queue.Reading(path, guess);
        if (beside.Count > 0) Analyze(path, text, size, lastWrite, beside, guessed: true, scan);
        if (guess.Count > 0 && Analyze(path, text, size, lastWrite, guess, guessed: true, scan, weigh: !copy)) return;
        if (any is not null) Analyze(path, text, size, lastWrite, [any], guessed: true, scan);
    }

    /// <summary>How an analyzer adds to the queue, or null when it can't.</summary>
    private static Action<string, bool>? Follow(Scan scan, string from, IFileAnalyzer? analyzer) =>
        scan.Options.FollowLinkedFiles && !scan.InArchive ? (path, sameKind) => scan.Queue.AddNamed(path, from, sameKind ? analyzer : null) : null;

    /// <summary>
    /// Goes through the folders, and the files and folders that are added on the way, until nothing is left. In each folder first the files that an analyzer knows by name: those
    /// say the most about other files, and how to read them. Then all others, by what is in them. The folders are gone through again for those: a list of a million names would
    /// take more memory than the scan.
    /// </summary>
    private async Task CrawlAsync(Scan scan, CancellationToken ct)
    {
        await ReadQueueAsync(scan, ct);
        while (true)
        {
            if (scan.KnownRead < scan.Roots.Count) await ScanFolderAsync(scan.Roots[scan.KnownRead++], known: true, scan, ct);
            else if (scan.Queue.NextFolder() is { } folder) AddFolder(folder, scan);
            else if (scan.OthersRead < scan.Roots.Count) await ScanFolderAsync(scan.Roots[scan.OthersRead++], known: false, scan, ct);
            else return;
        }
    }

    private static void AddFolder(ScanQueue.Folder named, Scan scan)
    {
        var (folder, real, from, byLink) = named;
        if (scan.Roots.Exists(r => SamePath.Equals(r.Real, real))) return;
        // Nobody asked for these links, and every Windows has some to Users and ProgramData. So no errors.
        if (byLink && (WideFolders.Has(folder) ? SkippedFiles.LinkWide : IsLeftOut(folder, scan) ? SkippedFiles.LinkLeftOut : null) is { } why) { scan.Skipped.Add(from, why, type: "folder"); return; }
        if (WideFolders.Has(folder) || WideFolders.Has(real))
        {
            scan.Errors.Add(new GatherError(folder, $"Not scanned: {from} names it, but it holds too much that has nothing to do with that. Name the folder that is meant with --root."));
            return;
        }
        scan.Options.Log?.Information("Also scanning {Folder}, because of {File}", folder, from);
        if (byLink) scan.Queue.LedTo(real, from);
        scan.Roots.Add((folder, real));
        scan.Added.Add(folder);
    }

    /// <summary>In a part of the scanned folders that is left out, such as node_modules.</summary>
    private static bool IsLeftOut(string folder, Scan scan) =>
        scan.Roots.Exists(r => Path.GetRelativePath(r.Real, folder) is var below && !Path.IsPathRooted(below) && below.Split(Path.DirectorySeparatorChar) is var parts && parts[0] != ".." && parts.Any(scan.Options.ExcludedDirectoryNames.Contains));

    private async Task ScanFolderAsync((string Path, string Real) folder, bool known, Scan scan, CancellationToken ct)
    {
        var root = folder.Path;
        if (known) scan.Options.Log?.Information("Scanning {Root}", root);
        using var span = Spans.Start(known ? "scan folder" : "scan other files").With("Root", root);
        var (seenBefore, filesBefore, findingsBefore) = (scan.Seen, scan.Files.Count, scan.Findings.Count);
        foreach (var (file, real, link) in File.Exists(root) ? [(root, folder.Real, false)] : EnumerateFiles(folder, scan, report: known, ct))
        {
            if (known) scan.Seen++;
            if (known && SshTrustReader.Knows(file)) scan.SshTrust.Add(file);
            var analyzers = KnownByName(file);
            if (!link)
            {
                if (known != analyzers.Count > 0) continue;
                scan.Queue.Add(file, real);
            }
            else
            {
                var others = KnownByName(real);
                if (known != analyzers.Count + others.Count > 0) continue;
                scan.Queue.AddLink(file, real, underItsName: analyzers.Except(others).Any());
            }
            await ReadQueueAsync(scan, ct);
        }
        span.With("FilesSeen", scan.Seen - seenBefore).With("FilesAnalyzed", scan.Files.Count - filesBefore).With("Findings", scan.Findings.Count - findingsBefore);
    }

    private List<IFileAnalyzer> KnownByName(string file) => registry.For(file).Where(a => !a.IsFallback).ToList();

    /// <summary>Reads what is in the queue. A file in it can add another.</summary>
    private async Task ReadQueueAsync(Scan scan, CancellationToken ct)
    {
        while (scan.Queue.NextFile() is { } file)
        {
            ct.ThrowIfCancellationRequested();
            if (!file.Again && file.From is not null && File.Exists(file.Path)) scan.Options.Log?.Information("Scanning {Path}, because of {File}", file.Path, file.From);
            var analyzers = KnownByName(file.Path);
            if (file.ReadBy is { } own && !analyzers.Contains(own)) analyzers.Insert(0, own);
            if (file.Again)
            {
                analyzers.RemoveAll(a => scan.Queue.HasRead(file.Real, a));
                if (analyzers.Count == 0) continue;
            }
            if (analyzers.Count > 0) await ScanFileAsync(file, analyzers, scan, ct);
            else await ScanByContentAsync(file.Path, scan, ct);
        }
    }

    private static GatherError TooLarge(string path, long size, long limit) => new(path, $"Skipped: {size} bytes is over the {limit} byte limit.");

    private static FileStream OpenFile(string path, FileOptions options) => new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 128 * 1024, options);

    /// <param name="guessed">The analyzers were chosen by content.</param>
    /// <param name="weigh">Nothing but its look says that this is a settings file.</param>
    /// <returns>False when the text wasn't what it looked like.</returns>
    private bool Analyze(string path, string content, long size, DateTimeOffset lastWrite, IReadOnlyList<IFileAnalyzer> analyzers, bool guessed, Scan scan, bool weigh = false)
    {
        var (options, understood) = (scan.Options, true);
        var log = new AnalyzerLog();
        var secrets = new List<Finding>();
        if (!guessed && !scan.InArchive && MachineKeyReader.Knows(path)) scan.MachineKeys.Add(path, content);
        foreach (var analyzer in analyzers)
        {
            var ctx = new FileAnalysisContext
            {
                FilePath = path,
                Content = content,
                MachineName = scan.Host.MachineName,
                Log = log.For(analyzer.Name),
                AddToScan = Follow(scan, path, analyzer),
                ReadUserSecretsViaCli = _useCli && !scan.InArchive ? id => scan.SecretsAsked.Add(id) ? UserSecretsLocator.ReadViaCli(id, TimeSpan.FromSeconds(30)) : null : null,
            };
            using var named = LogContext.InAnalyzer(analyzer.Name);
            using var step = Spans.Start("analyze").With("Path", path).With(LogContext.Analyzer, analyzer.Name);
            try
            {
                var found = new List<Finding>();
                foreach (var f in analyzer.Analyze(ctx)) { secrets.Add(f); found.Add(f); } // known as secrets even when it fails halfway
                if (weigh) found = [.. found.Select(TextSecrets.Weigh).OfType<Finding>()];
                found = [.. found.Select(f => SshFingerprint.Mark(f, pub => scan.InArchive || !File.Exists(pub) ? null : ReadText(pub, options, [], out _)))];
                step.With("Findings", found.Count);
                Add(path, size, lastWrite, analyzer, found, guessed, scan);
            }
            catch (FormatException) when (guessed)
            {
                understood = false;
            }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException or ArgumentException)
            {
                scan.Errors.Add(new GatherError(path, $"{analyzer.Name}: {ex.Message}") { Analyzer = analyzer.Name });
                Failed(options, analyzer, path, ex, step);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // One analyzer's bug doesn't stop the others. Its message may quote the file, so only the kind of error is kept.
                scan.Errors.Add(new GatherError(path, $"{analyzer.Name}: failed with {ex.GetType().Name}") { Analyzer = analyzer.Name });
                Failed(options, analyzer, path, ex, step);
            }
        }
        log.Release(path, secrets, options.Log, scan.AnalyzerLog);
        return understood;
    }

    private static void Add(string path, long size, DateTimeOffset lastWrite, IFileAnalyzer analyzer, List<Finding> found, bool guessed, Scan scan)
    {
        var log = scan.Options.Log;
        scan.Findings.AddRange(found);
        // There can be very many files without anything in them, so of those only the ones known by name are listed.
        if (found.Count > 0 || !guessed && !analyzer.RunsAlongside) scan.Files.Add(new ScannedFile { Path = path, Analyzer = analyzer.Name, Size = size, LastWriteUtc = lastWrite, FindingCount = found.Count(f => SamePath.Equals(f.FilePath, path)) });
        if (found.Count == 0) log?.Debug("{Analyzer}: nothing in {Path}", analyzer.Name, path);
        foreach (var f in found) log?.Debug("{Analyzer}: found {Name} at {Location} in {Path}", analyzer.Name, f.Name, f.Location, f.FilePath);
        if (found.Count > 0) log?.Information("  {Findings,3} finding(s)  {Path}", found.Count, path);
    }

    private static void Failed(ScanOptions options, IFileAnalyzer analyzer, string path, Exception ex, System.Diagnostics.Activity? step)
    {
        step.Fail(ex);
        options.Log?.Warning("{Analyzer}: couldn't read all of {Path} ({ErrorType})", analyzer.Name, path, ex.GetType().Name); // the message may quote the file
    }

    private static long? Length(string path)
    {
        try { return new FileInfo(path).Length; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static async Task ScanLargeAsync(string path, Stream file, long size, DateTimeOffset lastWrite, List<IFileAnalyzer> analyzers, bool guessed, Scan scan, CancellationToken ct)
    {
        scan.Options.Log?.Information("  reading {Path} in pieces ({Megabytes} MB)", path, size / (1024 * 1024));
        var log = new AnalyzerLog();
        var results = await LargeFileReader.ReadAsync(file, analyzers, new FileAnalysisContext { FilePath = path, Content = "", MachineName = scan.Host.MachineName, AddToScan = Follow(scan, path, null), Log = log.All }, ct);
        log.Release(path, results.SelectMany(r => r.Findings), scan.Options.Log, scan.AnalyzerLog);
        foreach (var (analyzer, found, binary, error) in results)
        {
            if (binary) { if (!analyzer.RunsAlongside) scan.Skipped.Add(path, SkippedFiles.NotText, size); continue; }
            using var named = LogContext.InAnalyzer(analyzer.Name);
            if (error is not null)
            {
                scan.Errors.Add(new GatherError(path, $"{analyzer.Name}: failed with {error.GetType().Name}") { Analyzer = analyzer.Name }); // its message may quote the file
                Failed(scan.Options, analyzer, path, error, null);
            }
            Add(path, size, lastWrite, analyzer, found, guessed, scan);
            if (!analyzer.ReadsPieces) scan.Errors.Add(new GatherError(path, $"{analyzer.Name}: too large to read as a whole, so it was only searched for what can be recognized in any text. Check its other settings by hand.") { Analyzer = analyzer.Name });
        }
    }

    private static string? ReadText(string path, ScanOptions options, List<GatherError> errors, out FileInfo? info)
    {
        info = null;
        try
        {
            info = new FileInfo(path);
            if (!info.Exists)
            {
                errors.Add(new GatherError(path, "File not found."));
                return null;
            }
            var limit = Math.Min(options.MaxFileBytes, LargeFileReader.WholeFileBytes); // over the second only a linked file, which needs its structure
            if (info.Length > limit)
            {
                errors.Add(TooLarge(path, info.Length, limit));
                return null;
            }
            if (info.Length == 0) // nothing to find, and on Linux it can be a pipe: opening one waits forever
                return "";
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var bytes = new byte[fs.Length];
            fs.ReadExactly(bytes);
            using var reader = TextEncoding.Open(new MemoryStream(bytes));
            return reader.ReadToEnd();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            errors.Add(new GatherError(path, ex.Message));
            return null;
        }
    }

    /// <returns>Each file, where it really is, and whether it is a link by itself.</returns>
    private static IEnumerable<(string File, string Real, bool Link)> EnumerateFiles((string Path, string Real) root, Scan scan, bool report, CancellationToken ct)
    {
        var others = scan.Roots.Where(r => !SamePath.Equals(r.Real, root.Real)).Select(r => Path.TrimEndingDirectorySeparator(r.Real)).ToHashSet(SamePath);
        // No link is entered on the way down, so what is below the root has the same path below its real place.
        var above = Path.TrimEndingDirectorySeparator(root.Path).Length;
        string At(string path) => root.Path == root.Real ? path : path.Length <= above ? root.Real : Path.Join(root.Real, path.AsSpan(above));
        void Error(string dir, Exception ex) { if (report) scan.Errors.Add(new GatherError(dir, ex.Message)); }
        void Skip(string dir, string reason) { if (report) scan.Skipped.Add(dir, reason, type: reason == SkippedFiles.LeftOut ? Path.GetFileName(dir) : "folder"); }
        // Null when there is nothing to follow it to, and then it is among what was skipped.
        string? Real(string link, string type)
        {
            var real = scan.Options.FollowLinkedFiles ? RealPath.Of(link) : null;
            var why = !scan.Options.FollowLinkedFiles ? SkippedFiles.Link : real is null ? SkippedFiles.LinkBroken : Transport.PrivateNetwork.IsNetworkPath(real) ? SkippedFiles.LinkAway : Path.Exists(real) ? null : SkippedFiles.LinkBroken;
            if (why is null) return real;
            if (report) scan.Skipped.Add(link, why, type: type);
            return null;
        }
        var mounted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var pending = new Stack<string>();
        pending.Push(root.Path);
        while (pending.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = pending.Pop();
            scan.Queue.Entered(At(dir));
            string[] subdirs;
            FileInfo[] files;
            try
            {
                files = new DirectoryInfo(dir).GetFiles();
                subdirs = Directory.GetDirectories(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Error(dir, ex);
                continue;
            }
            foreach (var f in files)
                if (!f.Attributes.HasFlag(FileAttributes.ReparsePoint) || RealPath.LinkOf(f.FullName) is null) yield return (f.FullName, At(f.FullName), false);
                else if (Real(f.FullName, "link") is { } real) yield return (f.FullName, real, true);
            foreach (var d in subdirs)
            {
                if (others.Contains(At(d))) continue; // scanned as a root of its own
                if (scan.Options.ExcludedDirectoryNames.Contains(Path.GetFileName(d)) || !OperatingSystem.IsWindows() && d is "/proc" or "/sys" or "/dev" or "/run") { Skip(d, SkippedFiles.LeftOut); continue; } // the last are the running system, not files
                try
                {
                    if (RealPath.MountedIn(d) is { } drive)
                    {
                        if (!mounted.Add(drive)) continue; // it can be mounted in itself
                    }
                    else if (new DirectoryInfo(d).LinkTarget is not null)
                    {
                        // It goes in the queue by its real place, so loops end and no folder is scanned twice.
                        if (report && Real(d, "folder") is { } real) scan.Queue.AddFolderLink(d, real);
                        continue;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Error(d, ex);
                    continue;
                }
                pending.Push(d);
            }
        }
    }
}

public static class HostInfoCollector
{
    /// <summary>This computer's name with its domain, or null when neither the computer nor its network has one.</summary>
    public static string? FullName() => FindFullName().Name;

    /// <summary>The full name and where its domain came from: "host name", "computer domain", "dns" or "network connection".</summary>
    public static (string? Name, string? Source) FindFullName() => Found.Value;

    private static readonly Lazy<(string? Name, string? Source)> Found = new(() =>
    {
        string? answer = null, domain = null, connection = null;
        string[] byAddress = [];
        var host = Dns.GetHostName();
        try { answer = Dns.GetHostEntry(host).HostName; } catch (SocketException) { }
        try
        {
            domain = IPGlobalProperties.GetIPGlobalProperties().DomainName;
            // Only a connection that leads somewhere: virtual switches and idle adapters have no gateway.
            var connected = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up).Select(n => n.GetIPProperties())
                .Where(p => p.GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any) && !g.Address.Equals(IPAddress.IPv6Any))).ToList();
            // Asking for the computer's name often gives the bare name back; asking for its address gives the name DNS has for it.
            if (FullName(host, answer, domain, null).Name is null)
                byAddress = NamesOf(connected.SelectMany(p => p.UnicastAddresses).Select(a => a.Address).Where(a => !a.IsIPv6LinkLocal && !IPAddress.IsLoopback(a)));
            connection = connected.Select(p => p.DnsSuffix).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
        }
        catch (Exception ex) when (ex is NetworkInformationException or PlatformNotSupportedException) { }
        return FullName(host, answer, domain, connection, byAddress);
    });

    /// <summary>What DNS calls these addresses. Gives up after 3 seconds, so a DNS server that doesn't answer can't hold up a scan.</summary>
    private static string[] NamesOf(IEnumerable<IPAddress> addresses)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var asked = addresses.Take(8).Select(a => Task.Run(() => Dns.GetHostEntry(a).HostName)).ToArray();
        try { Task.WaitAll(asked, limit.Token); } catch (Exception ex) when (ex is AggregateException or OperationCanceledException) { }
        return [.. asked.Where(t => t.IsCompletedSuccessfully).Select(t => t.Result)];
    }

    /// <summary>
    /// The computer's own domain setting wins. Then a DNS answer (for the name, then for the addresses), but only if it is this computer's name plus a domain:
    /// DNS often answers with the bare name, and a hosts file can answer with another name altogether. Last, the suffix the network
    /// gave the connection (DHCP), which is all a computer outside a domain has.
    /// </summary>
    internal static (string? Name, string? Source) FullName(string host, string? dnsAnswer, string? domain, string? connectionSuffix, params string[] dnsNamesOfAddresses)
    {
        // "localdomain" is what Linux and WSL put in the hosts file when there is no domain.
        static bool Real(string name) => !name.EndsWith(".localdomain", StringComparison.OrdinalIgnoreCase);
        host = host.Trim().TrimEnd('.');
        if (host.EndsWith(".localdomain", StringComparison.OrdinalIgnoreCase)) host = host[..^".localdomain".Length];
        if (host.Contains('.')) return (host, "host name"); // some Linux hosts are named in full
        if (domain?.Trim().Trim('.') is { Length: > 0 } d && Real("." + d)) return ($"{host}.{d}", "computer domain");
        foreach (var answer in dnsNamesOfAddresses.Prepend(dnsAnswer ?? "").Select(a => a.Trim().TrimEnd('.')))
            if (answer.StartsWith(host + ".", StringComparison.OrdinalIgnoreCase) && Real(answer)) return (answer, "dns");
        return connectionSuffix?.Trim().Trim('.') is { Length: > 0 } c && Real("." + c) ? ($"{host}.{c}", "network connection") : (null, null);
    }

    /// <param name="name">Reported instead of this computer's own name.</param>
    public static HostInfo Collect(IEnumerable<string>? extraSuffixes = null, string? name = null)
    {
        var machine = string.IsNullOrWhiteSpace(name) ? WslName.MachineName : name.Trim();
        var fqdn = FullName();

        var ips = new List<string>();
        var suffixes = new List<string>();
        try
        {
            var props = IPGlobalProperties.GetIPGlobalProperties();
            if (!string.IsNullOrWhiteSpace(props.DomainName)) suffixes.Add(props.DomainName);
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up))
            {
                var ipProps = nic.GetIPProperties();
                foreach (var ua in ipProps.UnicastAddresses)
                    if (!IPAddress.IsLoopback(ua.Address)) ips.Add(ua.Address.ToString());
                try
                {
                    if (!string.IsNullOrWhiteSpace(ipProps.DnsSuffix)) suffixes.Add(ipProps.DnsSuffix);
                }
                catch (PlatformNotSupportedException) { }
            }
        }
        catch (NetworkInformationException) { }

        suffixes.AddRange(DnsSuffixSources.SearchList());
        if (fqdn is not null) suffixes.Add(fqdn[(fqdn.IndexOf('.') + 1)..]);
        if (extraSuffixes is not null) suffixes.AddRange(extraSuffixes);

        return new HostInfo
        {
            MachineName = machine,
            Fqdn = fqdn,
            Identity = MachineIdentity.Collect(), IdentityVersion = MachineIdentity.Version,
            OsDescription = RuntimeInformation.OSDescription,
            UserName = Environment.UserDomainName + "\\" + Environment.UserName,
            IpAddresses = ips.Distinct().ToList(),
            DnsSuffixes = suffixes.Select(s => s.Trim().Trim('.').ToLowerInvariant()).Where(s => s.Length > 0).Distinct().ToList(),
        };
    }
}

internal static class DnsSuffixSources
{
    public static IEnumerable<string> SearchList()
    {
        var result = new List<string>();
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
                foreach (var name in new[] { "SearchList", "Domain", "NV Domain" })
                    if (key?.GetValue(name) is string v) result.AddRange(v.Split(',', ' ', StringSplitOptions.RemoveEmptyEntries));
                using var policy = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient");
                if (policy?.GetValue("SearchList") is string pv) result.AddRange(pv.Split(',', ' ', StringSplitOptions.RemoveEmptyEntries));
            }
            else if (File.Exists("/etc/resolv.conf"))
            {
                foreach (var line in File.ReadLines("/etc/resolv.conf"))
                {
                    var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 1 && parts[0] is "search" or "domain") result.AddRange(parts.Skip(1));
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        return result;
    }
}

/// <summary>Resolves the server names seen in findings from this machine, trying DNS suffixes for short names.</summary>
public static class DnsCollector
{
    public static async Task<List<DnsResolution>> ResolveAsync(IEnumerable<Finding> findings, HostInfo host, TimeSpan timeout, CancellationToken ct)
    {
        var names = findings
            .Select(f => f.Endpoint)
            .Where(e => e is { IsLocal: false } && e.Host != "(unspecified)" && !EndpointParser.IsIpAddress(e.Host))
            .Select(e => e!.Host)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .SelectMany(n => n.Contains('.') ? [n] : new[] { n }.Concat(host.DnsSuffixes.Select(s => $"{n}.{s}")))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        using var gate = new SemaphoreSlim(8);
        var tasks = names.Select(async name =>
        {
            await gate.WaitAsync(ct);
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(timeout);
                var addrs = await Dns.GetHostAddressesAsync(name, cts.Token);
                return new DnsResolution { Name = name, Addresses = addrs.Select(a => a.ToString()).Distinct().ToList() };
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return new DnsResolution { Name = name, Error = "timeout" };
            }
            catch (SocketException ex)
            {
                return new DnsResolution { Name = name, Error = ex.SocketErrorCode.ToString() };
            }
            finally
            {
                gate.Release();
            }
        });
        return (await Task.WhenAll(tasks)).ToList();
    }
}

/// <summary>Checks the machine before analyzers run, so analyzers can use tools that are present.</summary>
public static class EnvironmentProbe
{
    /// <summary>Lines of 'dotnet --list-sdks', e.g. "10.0.116 [/usr/lib/dotnet/sdk]"; empty when dotnet or an SDK is missing.</summary>
    public static List<string> DotnetSdks(TimeSpan timeout) =>
        (ToolFinder.Dotnet("--list-sdks") is { } dotnet ? ToolFinder.Run(dotnet, timeout) : null)
            ?.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList() ?? [];
}
