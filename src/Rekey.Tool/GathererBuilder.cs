using Rekey.Core;
using Rekey.Core.Bundles;
using Rekey.Core.Logging;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Rekey.Core.Gathering;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>Builds a rekey-scan with a signed config inside, for 'rekey setup' and 'rekey build-gatherer'. Needs the .NET SDK and the source code; in Docker the builder container has those.</summary>
internal static class GathererBuilder
{
    private const string Project = "src/Rekey.Gatherer/Rekey.Gatherer.csproj", Marker = "Rekey.slnx";

    /// <summary>
    /// The source tree this program was built in, or null. Building runs code from there, so only the exact places a build puts rekey count
    /// (dist/&lt;runtime&gt; and a project's bin folder), never just any folder above it: others may be able to write to those.
    /// </summary>
    internal static string? FindSource(string programFolder)
    {
        var parts = Path.TrimEndingDirectorySeparator(Path.GetFullPath(programFolder)).Split(Path.DirectorySeparatorChar);
        var up = -1;
        if (parts.Length > 2 && parts[^2].Equals("dist", StringComparison.OrdinalIgnoreCase)) up = parts.Length - 2;
        for (var i = parts.Length - 3; up < 0 && i > 0; i--)
            if (parts[i] is "src" or "tests" && parts[i + 1].StartsWith("Rekey.", StringComparison.OrdinalIgnoreCase) && parts[i + 2] == "bin") up = i;
        if (up < 1) return null;
        var root = string.Join(Path.DirectorySeparatorChar, parts[..up]);
        return IsSource(root) ? root : null;
    }

    internal static bool InContainer => Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";

    /// <summary>The image runs by itself, with 'docker run' and its deployment in /deploy. Compose's intake doesn't get that folder.</summary>
    internal static bool Alone => InContainer && File.Exists("/deploy/config/deployment.json");

    /// <summary>Systems to choose from in the viewers. A container is Linux, but the servers to scan are mostly Windows.</summary>
    public static IReadOnlyList<string> Runtimes => [.. new[] { DefaultRuntime, "win-x64", "linux-x64" }.Distinct()];
    public static string DefaultRuntime => InContainer ? "win-x64" : RuntimeInformation.RuntimeIdentifier;

    internal static bool IsSource(string folder) => File.Exists(Path.Combine(folder, Marker)) && File.Exists(Path.Combine(folder, Project));

    /// <summary>Builds gatherers/&lt;name&gt;/rekey-scan from gatherers/&lt;name&gt;.json. Returns what is missing or went wrong, or null when it worked.</summary>
    public static string? Build(Deployment d, string name, string? source, string? runtime, string? outFolder) => Spans.Run("build gatherer", span =>
    {
        span.With("Gatherer", name).With("Runtime", runtime ?? DefaultRuntime);
        var problem = BuildCore(d, name, source, runtime, outFolder);
        if (problem is not null) span.Fail("not built");
        return problem;
    });

    private static string? BuildCore(Deployment d, string name, string? source, string? runtime, string? outFolder)
    {
        if (source is not null && !IsSource(source)) return $"{source} is not the rekey source folder";
        runtime ??= DefaultRuntime;
        if (!IsRuntime(runtime)) return $"'{runtime}' is not a system name such as win-x64";
        var target = Path.GetFullPath(outFolder ?? Path.Combine(d.Gatherers, name));
        var packs = new AnalyzerPacks(d);
        var elsewhere = source is null ? BuilderService.Address : null;
        // The intake image says where its copy of the source is.
        var image = InContainer && source is null && Environment.GetEnvironmentVariable("REKEY_SOURCE") is { Length: > 0 } s && IsSource(s) ? s : null;
        var root = image ?? (source is null ? FindSource(AppContext.BaseDirectory) : Path.GetFullPath(source));
        if (elsewhere is null && root is null)
            return InContainer ? $"this container can't compile. Run it in the API's: docker compose exec api rekey build-gatherer --name {name} --runtime {runtime} --current" : "the source code isn't here (add --source with its folder)";
        var packsFile = Path.Combine(d.Gatherers, $"{name}.{Guid.NewGuid():N}.props"); // two builds can run at the same time
        var signed = Path.ChangeExtension(packsFile, ".signed.json");
        try
        {
            var config = Setup.Signed(d, name);
            if (packs.List() is { Count: > 0 } added) Console.WriteLine($"Analyzer packs: {AnalyzerPacks.Describe(added)}");
            if (GathererConfig.Load(Path.Combine(d.Gatherers, name + ".json")).Folders is { Count: > 0 } own) Console.WriteLine($"Also scans: {string.Join(", ", own.Select(ExtraFolders.Shown))}");
            Console.WriteLine($"Building rekey-scan with the config '{name}' inside. This can take a minute...");
            string? problem;
            if (elsewhere is not null)
                problem = BuilderService.BuildAsync(elsewhere, ServiceKeys.Read(ServiceKeys.Builder), new(name, AskedBy, runtime, config, File.ReadAllText(d.ConfigSigningPublicKey), packs.SignedList, packs.Dlls()),
                    Path.Combine(target, ProgramName(runtime))).GetAwaiter().GetResult();
            else
            {
                Setup.WritePrivate(signed, config);
                packs.WriteBuildFile(packsFile);
                problem = Compile(root!, image is not null, runtime, signed, d.ConfigSigningPublicKey, packsFile, target);
            }
            if (problem is not null) return problem;
        }
        finally { foreach (var f in new[] { signed, packsFile }) Warn(Remove(f)); }
        var exe = ProgramIn(target, runtime);
        if (exe is null) return $"the build left no rekey-scan in {target}";
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(exe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); // it holds the token
        using var file = File.OpenRead(exe);
        Console.WriteLine($"Built {exe}");
        Console.WriteLine($"  SHA-256 of this build only: {Sha256Hex.Of(file)}");
        Console.WriteLine("  Copy only this file to a server and run it there. Check that it shows the config key id above; that stays the same when you rebuild.");
        Console.WriteLine("  It holds the upload token: keep it as private as the config file.");
        return null;
    }

    /// <summary>The viewer that asked the API, or who runs this command.</summary>
    private static string AskedBy => System.Diagnostics.Activity.Current?.GetBaggageItem("Viewer") is { } viewer ? $"viewer {viewer}"
        : Rekey.Core.Metadata.RunBy.Names(TimeSpan.FromSeconds(2)) is var by ? $"{by.User} on {by.Machine}" : "";

    /// <summary>The upload token in a build request, to keep it out of the log.</summary>
    internal static string? TokenIn(BuildRequest r) => SignedConfig.Read(r.SignedConfig, r.PublicKey).Config.UploadToken;

    private static bool IsRuntime(string runtime) => runtime.Length is > 0 and <= 40 && runtime.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.');

    /// <summary>The builder container's part: compiles what another container sent. The folder has everything of this build and is deleted afterwards.</summary>
    internal static (string? File, string Folder, string? Problem) CompileFor(BuildRequest r, string source)
    {
        var folder = Directory.CreateTempSubdirectory("rekey-gatherer-").FullName;
        try
        {
            if (!IsRuntime(r.Runtime)) return (null, folder, "that is not a system name such as win-x64");
            SignedConfig.Read(r.SignedConfig, r.PublicKey); // never one that rekey-scan would refuse
            var d = new Deployment(Path.Combine(folder, "deployment"));
            var packs = new AnalyzerPacks(d);
            packs.Restore(r.Packs, r.PublicKey, r.Dlls);
            var (signed, key, packsFile, target) = (Path.Combine(folder, "config.signed.json"), Path.Combine(folder, "key.pem"), Path.Combine(folder, "analyzers.props"), Path.Combine(folder, "out"));
            File.WriteAllText(signed, r.SignedConfig);
            File.WriteAllText(key, r.PublicKey);
            packs.WriteBuildFile(packsFile);
            var problem = Compile(source, true, r.Runtime, signed, key, packsFile, target);
            return (problem is null ? ProgramIn(target, r.Runtime) : null, folder, problem);
        }
        catch { Warn(Remove(folder)); throw; }
    }

    private static void Warn(List<string> left)
    {
        foreach (var file in left) Console.Error.WriteLine($"WARNING: could not delete {file}. It may hold an upload token: delete it yourself.");
    }

    /// <param name="inCopy">Builds in a copy of the source: the image's disk is read-only.</param>
    private static string? Compile(string root, bool inCopy, string runtime, string signed, string publicKey, string packsFile, string target)
    {
        var copy = inCopy ? Path.Combine(Path.GetTempPath(), "rekey-build") : null;
        var project = Path.Combine(copy ?? root, Project);
        if (ToolFinder.Dotnet("publish", project, "-c", "Release", "-r", runtime, "--self-contained", "-p:PublishSingleFile=true",
                "-p:IncludeNativeLibrariesForSelfExtract=true", "-p:DebugType=none", "-nodeReuse:false", "-p:UseSharedCompilation=false", $"-p:BuiltInConfig={signed}", $"-p:BuiltInConfigKey={publicKey}", $"-p:AnalyzerPacks={(File.Exists(packsFile) ? packsFile : "")}", "-o", target) is not { } psi)
            return "the .NET SDK isn't installed";
        FileStream one; // builds share folders in the source tree
        var lockFile = copy is null ? Path.Combine(Path.GetDirectoryName(project)!, "obj", "builtin.lock") : copy + ".lock";
        try { Directory.CreateDirectory(Path.GetDirectoryName(lockFile)!); one = new(lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException) { return "another gatherer is being built; try again when it is done"; }
        using var building = one;
        try
        {
            if (copy is not null) { Remove(copy); CopySource(root, copy); }
            using var p = System.Diagnostics.Process.Start(psi)!;
            var (output, errors) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
            if (!p.WaitForExit(TimeSpan.FromMinutes(10))) { p.Kill(entireProcessTree: true); return "the build took longer than 10 minutes"; }
            if (p.ExitCode != 0)
            {
                var lines = (output.Result + "\n" + errors.Result).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return "the build failed: " + (lines.FirstOrDefault(l => l.Contains("error", StringComparison.OrdinalIgnoreCase)) ?? lines.LastOrDefault() ?? $"exit code {p.ExitCode}");
            }
        }
        finally
        {
            foreach (var used in copy is not null ? [copy] : new[] { "obj", "bin" }.Select(x => Path.Combine(Path.GetDirectoryName(project)!, x, "builtin"))) Warn(Remove(used));
        }
        return null;
    }

    private static string ProgramName(string runtime) => runtime.StartsWith("win", StringComparison.OrdinalIgnoreCase) ? "rekey-scan.exe" : "rekey-scan";

    /// <summary>The finished program for a system in a folder, or null. A Windows and a Linux one can be side by side.</summary>
    internal static string? ProgramIn(string folder, string runtime) =>
        Path.Combine(folder, ProgramName(runtime)) is var f && File.Exists(f) ? f : null;

    /// <summary>Without src/Analyzers/3rdParty: a gatherer gets only the finished DLLs of analyzers that were added.</summary>
    internal static void CopySource(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var f in Directory.GetFiles(from)) File.Copy(f, Path.Combine(to, Path.GetFileName(f)));
        foreach (var sub in Directory.GetDirectories(from).Where(x => Path.GetFileName(x) is not ("bin" or "obj" or ".git" or "3rdParty"))) CopySource(sub, Path.Combine(to, Path.GetFileName(sub)));
    }

    /// <summary>
    /// Deletes what a build left, since it holds the upload token, and returns the files that are still there and may hold it. Security software can keep
    /// a new program from deleting source and text files; the compiler's own lists have no token in them, so those can stay until the next build.
    /// </summary>
    internal static List<string> Remove(string path, int attempts = 40)
    {
        for (var i = 1; ; i++)
        {
            try
            {
                if (Directory.Exists(path)) Directory.Delete(path, recursive: true);
                else File.Delete(path);
                return [];
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                var left = (Directory.Exists(path) ? Directory.GetFiles(path, "*", SearchOption.AllDirectories) : [path]).Where(MayHoldToken).ToList();
                if (left.Count == 0 || i >= attempts) return left;
                Thread.Sleep(250);
            }
        }
    }

    private static bool MayHoldToken(string file)
    {
        if (Path.GetExtension(file).ToLowerInvariant() is not (".cs" or ".txt")) return true;
        try { return File.ReadAllText(file).Contains("crt_", StringComparison.Ordinal); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }
    }
}

/// <summary>"Get gatherer" in the viewers: a rekey-scan that sends to this intake as it is running now.</summary>
internal sealed class GathererMaker(Deployment? deployment, IntakeConfig? running, string? certificateSha256) : IGatherers
{
    public GathererInfo Info => new(Unavailable, Address);

    /// <summary>Why there is no gatherer to get here, or null.</summary>
    public string? Unavailable => deployment is null || running is null ? "The API wasn't started from a rekey setup folder." : null;

    /// <summary>Where a new gatherer sends its results.</summary>
    public string Address => deployment is null || running is null ? "" : SetupDefaults.AddressOf(SetupDefaults.Before(deployment)!, running);

    /// <summary>Names become file and folder names.</summary>
    internal static bool IsName(string name) => SetupScript.IsGathererName(name);

    /// <summary>An address chosen for a config stays while it is one of this intake's names on its present port.</summary>
    private bool ReachesThisIntake(string url) => Uri.TryCreate(url, UriKind.Absolute, out var u) && !u.IsLoopback && u.Port == new Uri(Address).Port
        && SetupDefaults.Before(deployment!)!.PublicHosts.Contains(u.Host, StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<SetupGatherer> Existing => deployment is null || !Directory.Exists(deployment.Gatherers) ? [] :
        [.. Directory.GetFiles(deployment.Gatherers, "*.json").Where(f => IsName(Path.GetFileNameWithoutExtension(f))).Order(StringComparer.OrdinalIgnoreCase).Select(f =>
        {
            var url = GathererConfig.Load(f).IntakeUrl;
            var host = url is not null && ReachesThisIntake(url) ? new Uri(url).Host : null;
            return new SetupGatherer(Path.GetFileNameWithoutExtension(f), host, url is null);
        })];

    public SetupComputer? Computer
    {
        get
        {
            if (GathererBuilder.InContainer || deployment is null || running is null || SetupDefaults.Before(deployment) is not { Mode: "local" } info) return null;
            var program = Environment.ProcessPath is { } p && Path.GetFileNameWithoutExtension(p) == "rekey" ? p : "rekey";
            return new(OperatingSystem.IsWindows(), Path.GetFullPath(deployment.Dir), program, info.PublicHosts, running.Port, running.GuiPort, running.ApiPortInUse, running.SeqUrl, running.Provider == StoreProvider.Sqlite);
        }
    }

    public (string Url, string? Certificate) TimeServer => running switch
    {
        null => (SetupScript.Public, null),
        { TimestampUrl: null } => (SetupScript.Off, null),
        { TimestampUrl: PublicTimeServers.Setting } => (SetupScript.Public, null),
        var c => (c.TimestampUrl, c.TimestampCertificates.LastOrDefault(x => x != PublicTimeServers.Setting)),
    };

    private AnalyzerPacks Packs => new(deployment ?? throw new InvalidOperationException(Unavailable));

    public IReadOnlyList<ExtraAnalyzers> Analyzers => deployment is null ? [] : Packs.Overview();

    public IReadOnlyList<string> AddAnalyzers(string name, string? version) => Said(() => (version is null ? Packs.AddProject(name) : Packs.AddPackage(name, version)).Select(p => p.Sha256 is { } s ? $"{p.Name} (SHA-256 {s})" : p.Name).ToList());

    public bool RemoveAnalyzers(string name) => Said(() => Packs.Undo(name));

    /// <summary>What is wrong with the code is for the viewer to show, like a wrong name.</summary>
    private static T Said<T>(Func<T> change)
    {
        try { return change(); }
        catch (InvalidDataException ex) { throw new ArgumentException(ex.Message, ex); }
    }

    public string? FileFor(string name, string? runtime) =>
        deployment is not null && IsName(name) ? GathererBuilder.ProgramIn(Path.Combine(deployment.Gatherers, name), runtime ?? GathererBuilder.DefaultRuntime) : null;

    /// <summary>The address with another host name. The port stays: it is the one the intake was set up with.</summary>
    internal static string WithHost(string address, string host)
    {
        host = host.Trim().TrimEnd('.');
        if (host.Contains('/') || Uri.CheckHostName(host.Trim('[', ']')) is UriHostNameType.Unknown or UriHostNameType.Basic || host is "0.0.0.0" or "::" or "[::]")
            throw new ArgumentException($"'{host}' isn't a host name. Give only the name or IP address, such as intake.corp.example.com; the port stays {new Uri(address).Port}.");
        return new UriBuilder("https", host, new Uri(address).Port).Uri.GetLeftPart(UriPartial.Authority);
    }

    /// <summary>Later gatherers and 'rekey setup' use the name too. The certificate is pinned by fingerprint, so it needn't list it.</summary>
    private void Remember(string url)
    {
        var (u, info) = (new Uri(url), SetupDefaults.Before(deployment!)!);
        if (u.IsLoopback || info.PublicHosts.Contains(u.Host, StringComparer.OrdinalIgnoreCase)) return;
        File.WriteAllText(deployment!.Info, JsonSerializer.Serialize(info with { PublicHosts = [.. info.PublicHosts, u.Host] }, IntakeConfig.Json));
    }

    /// <summary>Makes the config or brings it up to date with the running intake, then builds. Takes a minute or so.</summary>
    /// <param name="host">The name or address gatherers use for this computer. Blank keeps the config's, or the setup's for a new one.</param>
    public GathererMade Make(string name, string? runtime, string? host, IReadOnlyList<string> folders) => Make(name, null, runtime, host, folders);

    /// <param name="folders">Null keeps those the config has.</param>
    public GathererMade Make(string name, string? source, string? runtime = null, string? host = null, IReadOnlyList<string>? folders = null)
    {
        name = name.Trim();
        if (Unavailable is { } why) return new(null, why);
        if (!IsName(name)) return new(null, "Use letters, digits, - and _ for the name (at most 40).");
        try
        {
            var chosen = string.IsNullOrWhiteSpace(host) ? null : WithHost(Address, host);
            if (chosen is not null)
            {
                PrivateNetwork.CheckHostAsync(new Uri(chosen).IdnHost).GetAwaiter().GetResult();
                Remember(chosen);
            }
            var problem = SetupDefaults.MakeConfig(deployment!, name, old => chosen is not null ? chosen : old is not null && ReachesThisIntake(old) ? old : Address, certificateSha256!, running!.TimestampUrl, folders) ?? GathererBuilder.Build(deployment!, name, source, runtime, null);
            if (problem is not null) return new(null, $"No gatherer was built: {problem.TrimEnd('.')}.");
            var to = GathererConfig.Load(Path.Combine(deployment!.Gatherers, name + ".json")).IntakeUrl;
            var file = FileFor(name, runtime);
            var extra = Packs.List() is { Count: > 0 } packs ? $" Its analyzers: the usual ones, {AnalyzerPacks.Describe(packs)}." : "";
            return new(Path.GetFileName(file), to is null ? $"Built. Its config is offline: it writes bundles to a file and uploads nothing.{extra}" : $"Built. It sends to {to}.{extra}", file);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or CryptographicException or InternetAddressException)
        {
            return new(null, $"No gatherer was built: {ex.Message}");
        }
    }
}
