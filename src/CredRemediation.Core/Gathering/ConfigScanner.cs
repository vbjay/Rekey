using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Logging;
using CredRemediation.Core.Models;

namespace CredRemediation.Core.Gathering;

public enum UserSecretsCliMode { Auto, On, Off }

public sealed class ScanOptions
{
    public List<string> Roots { get; init; } = [];
    /// <summary>What couldn't be read while looking for the roots. Goes into the bundle too, so people see what may be missing.</summary>
    public IReadOnlyCollection<GatherError> EarlierErrors { get; init; } = [];
    /// <summary>Larger files are skipped, and listed as such. Below it, a file over <see cref="LargeFileReader.WholeFileBytes"/> is read in pieces.</summary>
    public long MaxFileBytes { get; init; } = 2L * 1024 * 1024 * 1024;
    public HashSet<string> ExcludedDirectoryNames { get; init; } = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", ".svn", ".hg", "node_modules", "$Recycle.Bin", "System Volume Information", "WinSxS", ".vs", "packages",
    };
    /// <summary>Follow web.config configSource / appSettings file links.</summary>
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
    /// <summary>Azure Key Vaults to read through the Azure CLI.</summary>
    public List<string> KeyVaults { get; init; } = [];
    /// <summary>Also read every vault the Azure CLI can list in the subscription.</summary>
    public bool AllKeyVaults { get; init; }
    /// <summary>Subscription name or id for Key Vault commands; null for the Azure CLI's default.</summary>
    public string? AzureSubscription { get; init; }
    /// <summary>How to run the Azure CLI. Needed when key vaults are asked for.</summary>
    public AzureCliRunner? AzureCli { get; init; }
    public Serilog.ILogger? Log { get; init; }
}

/// <summary>Walks the roots, runs the matching analyzers on each file and builds a <see cref="GatherBundle"/>.</summary>
public sealed class ConfigScanner(AnalyzerRegistry registry)
{
    private bool _useCli;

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
        var files = new List<ScannedFile>();
        var findings = new List<Finding>();
        var errors = new List<GatherError>();
        var seenFiles = new HashSet<string>(SamePath);

        options.Log?.Debug("Host {Host}, full name {Fqdn}, {Addresses} address(es), DNS suffixes {DnsSuffixes}, fingerprint of {Parts} part(s)",
            host.MachineName, host.Fqdn, host.IpAddresses.Count, host.DnsSuffixes, host.Identity?.Count ?? 0);
        Took("identifyComputerMs");
        var seen = 0;
        foreach (var root in options.Roots.Select(Path.GetFullPath).Distinct(SamePath))
        {
            if (File.Exists(root))
            {
                seen++;
                await ScanFileAsync(root, options, host, files, findings, errors, seenFiles, ct);
                continue;
            }
            if (!Directory.Exists(root))
            {
                errors.Add(new GatherError(root, "Root does not exist, or this account can't see it."));
                continue;
            }
            options.Log?.Information("Scanning {Root}", root);
            using var span = Spans.Start("scan folder").With("Root", root);
            var (seenBefore, filesBefore, findingsBefore) = (seen, files.Count, findings.Count);
            // Files that only the plain text analyzer takes come last: a web.config may link to one and read it better, and then it isn't read or listed twice.
            var later = new List<string>();
            foreach (var file in EnumerateFiles(root, options, errors, ct))
            {
                seen++;
                if (registry.For(file).All(a => a.IsFallback)) later.Add(file);
                else await ScanFileAsync(file, options, host, files, findings, errors, seenFiles, ct);
            }
            foreach (var file in later) await ScanFileAsync(file, options, host, files, findings, errors, seenFiles, ct);
            span.With("FilesSeen", seen - seenBefore).With("FilesAnalyzed", files.Count - filesBefore).With("Findings", findings.Count - findingsBefore);
        }
        errors.AddRange(options.EarlierErrors.Where(e => errors.All(x => !SamePath.Equals(x.Path, e.Path))).ToList());
        Took("readFilesMs");
        timings["filesSeen"] = seen;

        if (options.KeyVaults.Count > 0 || options.AllKeyVaults)
        {
            var az = options.AzureCli ?? throw new InvalidOperationException("Reading Key Vaults needs the Azure CLI.");
            var (vaultFindings, vaultErrors) = await Spans.RunAsync("read key vaults", async span =>
            {
                var r = await KeyVaultCollector.CollectAsync(az, options.KeyVaults, options.AllKeyVaults, options.AzureSubscription, host.MachineName, options.Log, ct);
                span.With("Findings", r.Findings.Count).With("Errors", r.Errors.Count);
                return r;
            });
            Took("readKeyVaultsMs");
            findings.AddRange(vaultFindings);
            errors.AddRange(vaultErrors);
        }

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
        foreach (var e in errors) options.Log?.Debug("Not read: {Path}: {Error}", e.Path, e.Message);

        return new GatherBundle
        {
            Host = host,
            Roots = [.. options.Roots, .. options.KeyVaults.Select(v => $"keyvault:{v}"), .. options.AllKeyVaults ? new[] { "keyvault:*" } : []],
            Files = files,
            Findings = findings
                .GroupBy(f => (OperatingSystem.IsWindows() ? f.FilePath.ToLowerInvariant() : f.FilePath, f.Location, f.Kind))
                .Select(g => g.First())
                .ToList(),
            DnsResolutions = dns,
            Errors = errors,
            Metadata = metadata,
        };
    }

    /// <summary>On Linux App.env and app.env are two files.</summary>
    private static readonly StringComparer SamePath = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;

    private async Task ScanFileAsync(string path, ScanOptions options, HostInfo host, List<ScannedFile> files, List<Finding> findings,
        List<GatherError> errors, HashSet<string> seenFiles, CancellationToken ct)
    {
        var analyzers = registry.For(path).ToList();
        if (analyzers.Count == 0 || !seenFiles.Add(path)) return;

        using var span = Spans.Start("read file").With("Path", path);
        if (Length(path) is > LargeFileReader.WholeFileBytes and var size && size <= options.MaxFileBytes)
        {
            await ScanLargeFileAsync(path, analyzers, options, host, files, findings, errors, span.With("Bytes", size), ct);
            return;
        }
        var content = ReadText(path, options, errors, out var info);
        if (content is null) span.Fail("not readable");
        span.With("Bytes", info is { Exists: true } ? info.Length : null).With("Analyzers", string.Join(", ", analyzers.Select(a => a.Name)));
        if (content is null) return;

        foreach (var analyzer in analyzers)
        {
            if (analyzer.IsFallback && content.Contains('\0')) continue; // not text, whatever its name says
            var ctx = new FileAnalysisContext
            {
                FilePath = path,
                Content = content,
                MachineName = host.MachineName,
                ReadUserSecretsViaCli = _useCli ? id => UserSecretsLocator.ReadViaCli(id, TimeSpan.FromSeconds(30)) : null,
                ReadLinkedFile = options.FollowLinkedFiles
                    ? linked =>
                    {
                        var text = ReadText(linked, options, errors, out var li);
                        if (text is not null && seenFiles.Add(linked) && li is not null)
                            files.Add(new ScannedFile { Path = linked, Analyzer = analyzer.Name + " (linked)", Size = li.Length, LastWriteUtc = li.LastWriteTimeUtc });
                        return text;
                    }
                    : null,
            };
            using var named = LogContext.InAnalyzer(analyzer.Name);
            using var step = Spans.Start("analyze").With("Path", path).With(LogContext.Analyzer, analyzer.Name);
            try
            {
                var found = analyzer.Analyze(ctx).ToList();
                step.With("Findings", found.Count);
                findings.AddRange(found);
                if (found.Count > 0 || !analyzer.IsFallback) files.Add(new ScannedFile
                {
                    Path = path, Analyzer = analyzer.Name, Size = info!.Length, LastWriteUtc = info.LastWriteTimeUtc,
                    FindingCount = found.Count(f => SamePath.Equals(f.FilePath, path)),
                });
                if (found.Count == 0) options.Log?.Debug("{Analyzer}: nothing in {Path}", analyzer.Name, path);
                foreach (var f in found) options.Log?.Debug("{Analyzer}: found {Name} at {Location} in {Path}", analyzer.Name, f.Name, f.Location, f.FilePath);
                if (found.Count > 0) options.Log?.Information("  {Findings,3} finding(s)  {Path}", found.Count, path);
            }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException or ArgumentException)
            {
                errors.Add(new GatherError(path, $"{analyzer.Name}: {ex.Message}") { Analyzer = analyzer.Name });
                Failed(options, analyzer, path, ex, step);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // One analyzer's bug doesn't stop the others. Its message may quote the file, so only the kind of error is kept.
                errors.Add(new GatherError(path, $"{analyzer.Name}: failed with {ex.GetType().Name}") { Analyzer = analyzer.Name });
                Failed(options, analyzer, path, ex, step);
            }
        }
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

    private static async Task ScanLargeFileAsync(string path, List<IFileAnalyzer> analyzers, ScanOptions options, HostInfo host, List<ScannedFile> files, List<Finding> findings,
        List<GatherError> errors, System.Diagnostics.Activity? span, CancellationToken ct)
    {
        try
        {
            var info = new FileInfo(path);
            options.Log?.Information("  reading {Path} in pieces ({Megabytes} MB)", path, info.Length / (1024 * 1024));
            await using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 128 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var results = await LargeFileReader.ReadAsync(file, analyzers, new FileAnalysisContext { FilePath = path, Content = "", MachineName = host.MachineName }, ct);
            foreach (var (analyzer, found, binary, error) in results)
            {
                if (binary) continue;
                using var named = LogContext.InAnalyzer(analyzer.Name);
                if (error is not null)
                {
                    errors.Add(new GatherError(path, $"{analyzer.Name}: failed with {error.GetType().Name}") { Analyzer = analyzer.Name }); // its message may quote the file
                    Failed(options, analyzer, path, error, null);
                }
                foreach (var f in found) options.Log?.Debug("{Analyzer}: found {Name} at {Location} in {Path}", analyzer.Name, f.Name, f.Location, f.FilePath);
                findings.AddRange(found);
                if (found.Count > 0 || !analyzer.IsFallback) files.Add(new ScannedFile { Path = path, Analyzer = analyzer.Name, Size = info.Length, LastWriteUtc = info.LastWriteTimeUtc, FindingCount = found.Count });
                if (!analyzer.ReadsPieces) errors.Add(new GatherError(path, $"{analyzer.Name}: too large to read as a whole, so it was only searched for what can be recognized in any text. Check its other settings by hand.") { Analyzer = analyzer.Name });
                if (found.Count > 0) options.Log?.Information("  {Findings,3} finding(s)  {Path}", found.Count, path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            errors.Add(new GatherError(path, ex.Message));
            span.Fail("not readable");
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
                errors.Add(new GatherError(path, $"Skipped: {info.Length} bytes is over the {limit} byte limit."));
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

    private static IEnumerable<string> EnumerateFiles(string root, ScanOptions options, List<GatherError> errors, CancellationToken ct)
    {
        var pending = new Stack<string>();
        pending.Push(root);
        while (pending.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var dir = pending.Pop();
            string[] subdirs, files;
            try
            {
                files = Directory.GetFiles(dir);
                subdirs = Directory.GetDirectories(dir);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                errors.Add(new GatherError(dir, ex.Message));
                continue;
            }
            foreach (var f in files) yield return f;
            foreach (var d in subdirs)
            {
                if (options.ExcludedDirectoryNames.Contains(Path.GetFileName(d))) continue;
                if (!OperatingSystem.IsWindows() && d is "/proc" or "/sys" or "/dev" or "/run") continue; // the running system, not files
                try
                {
                    // Don't follow junctions/symlinks: avoids loops and scanning the same tree twice.
                    if (new DirectoryInfo(d).LinkTarget is not null) continue;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    errors.Add(new GatherError(d, ex.Message));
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
