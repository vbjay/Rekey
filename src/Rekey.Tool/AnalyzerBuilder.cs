using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml.Linq;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Rekey.Core.Gathering;
using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>A project in src/Analyzers/3rdParty. The hash changes with its code.</summary>
internal sealed record AnalyzerProject(string Name, string Sha256);

/// <param name="Name">A project in src/Analyzers/3rdParty or, with a version, a NuGet package.</param>
internal sealed record AnalyzerRequest(string Name, string? Version);

/// <summary>The DLLs with the analyzers, and those they need.</summary>
/// <param name="Sha256">Of the project's source; null for a package.</param>
internal sealed record AnalyzerBuild(IReadOnlyList<byte[]> Dlls, string? Sha256);

/// <summary>
/// Makes DLLs of analyzers of your own: tests and compiles a project in src/Analyzers/3rdParty, or downloads a NuGet package. In Docker the 'analyzers' container does it
/// ('rekey analyzer-builder'), which reaches only the NuGet servers that the firewall allows, and has nothing of the deployment but the key that others must send (<see cref="ServiceKeys"/>). Without Docker rekey does it here.
/// </summary>
internal static class AnalyzerBuilder
{
    public const int Port = 8448;
    private const int MostAnswer = 256 * 1024 * 1024;

    /// <summary>The address of the container, in those that use it.</summary>
    private static string? Address => Environment.GetEnvironmentVariable("REKEY_ANALYZER_BUILDER") is { Length: > 0 } a ? a : null;

    /// <summary>Set in the 'analyzers' container: the Rekey.Core.dll to compile against, without Rekey's source.</summary>
    private static string? CoreDll => Environment.GetEnvironmentVariable("REKEY_CORE") is { Length: > 0 } c ? c : null;

    /// <summary>Whoever can write there decides what can be added. A viewer only chooses from it.</summary>
    public static string? Folder => Environment.GetEnvironmentVariable("REKEY_ANALYZERS") is { Length: > 0 } f ? Path.GetFullPath(f)
        : GathererBuilder.FindSource(AppContext.BaseDirectory) is { } source ? Path.Combine(source, "src", "Analyzers", "3rdParty") : null;

    /// <summary>Of NuGet feeds. Only the steps that download packages get them, and no code of a project or package runs in those.</summary>
    private static readonly IReadOnlyDictionary<string, string> Logins = NugetFeeds.Logins(Environment.GetEnvironmentVariable(LoginsSetting));
    private const string LoginsSetting = "REKEY_NUGET_LOGINS";

    private const int PR_SET_DUMPABLE = 4;
    [System.Runtime.InteropServices.DllImport("libc")]
    private static extern int prctl(int option, nuint a, nuint b, nuint c, nuint d);

    private static (DateTime Until, IReadOnlyList<AnalyzerProject> Projects) _last;

    /// <summary>What can be built. Nothing when the container is off.</summary>
    public static IReadOnlyList<AnalyzerProject> Projects()
    {
        if (Address is not { } address) return Folder is { } f ? ProjectsIn(f) : [];
        if (_last.Projects is { } known && DateTime.UtcNow < _last.Until) return known; // the viewers ask at every refresh
        IReadOnlyList<AnalyzerProject> found = [];
        try
        {
            using var http = new HttpClient(PrivateNetwork.CreateHandler()) { Timeout = TimeSpan.FromSeconds(2) }.With(ServiceKeys.Read(ServiceKeys.Analyzers));
            found = http.GetFromJsonAsync<List<AnalyzerProject>>(address, IntakeConfig.Json).GetAwaiter().GetResult() ?? [];
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException) { }
        _last = (DateTime.UtcNow.AddSeconds(5), found);
        return found;
    }

    /// <summary>Builds it here or in the container. Takes a minute or so.</summary>
    public static AnalyzerBuild Build(AnalyzerRequest request)
    {
        if (Address is not { } address) return BuildHere(request, Folder);
        using var http = new HttpClient(PrivateNetwork.CreateHandler()) { Timeout = TimeSpan.FromMinutes(20), MaxResponseContentBufferSize = MostAnswer }.With(ServiceKeys.Read(ServiceKeys.Analyzers));
        try
        {
            using var answer = http.PostAsJsonAsync(address, request, IntakeConfig.Json).GetAwaiter().GetResult();
            if (answer.StatusCode == HttpStatusCode.UnprocessableEntity) throw new InvalidDataException(answer.Content.ReadAsStringAsync().GetAwaiter().GetResult());
            if (!answer.IsSuccessStatusCode) throw new InvalidOperationException($"The analyzers container answered {(int)answer.StatusCode}.");
            return answer.Content.ReadFromJsonAsync<AnalyzerBuild>(IntakeConfig.Json).GetAwaiter().GetResult() ?? throw new InvalidOperationException("The analyzers container sent nothing.");
        }
        catch (TaskCanceledException) { throw new InvalidOperationException("The analyzers container took longer than 20 minutes."); }
        catch (HttpRequestException) { throw new InvalidOperationException("The analyzers container isn't running. Start it with 'scripts/docker-up.sh --analyzers' and try again."); }
    }

    /// <summary>The 'analyzers' container's part.</summary>
    public static async Task<int> RunAsync(CancellationToken ct)
    {
        if (!GathererBuilder.InContainer || Folder is not { } folder) throw new InvalidOperationException("This is for the 'analyzers' container. Without Docker, 'rekey analyzers add' builds by itself.");
        // The code it tests runs as the same user: that could otherwise read the logins of feeds from this program's memory and variables.
        if (OperatingSystem.IsLinux() && prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) throw new InvalidOperationException("The logins of NuGet feeds can't be protected here.");
        var key = ServiceKeys.Read(ServiceKeys.Analyzers); // the code it tests could read this file too, but the key opens nothing else than this container
        var secrets = new KnownSecrets().Add(Logins.Values).Add(key);
        await using var log = SeqLogs.Create("rekey-analyzers", secrets, null, () => null, part: Parts.AnalyzerBuilder); // it gets no key for Seq; docker-compose.yml has the container 'log-sender' pass on what it logs
        await using var app = Create(r => BuildHere(r, folder), () => ProjectsIn(folder), key, log, k => k.Listen(IPAddress.Any, Port, l => l.OnlyPrivateNetworks(log)));
        await app.StartAsync(ct);
        log.Information("ready to build analyzers; projects in the folder: {Projects}", ProjectsIn(folder).Select(p => p.Name));
        try { await Task.Delay(Timeout.Infinite, ct); } catch (OperationCanceledException) { }
        await app.StopAsync(CancellationToken.None);
        return 0;
    }

    internal static WebApplication Create(Func<AnalyzerRequest, AnalyzerBuild> build, Func<IReadOnlyList<AnalyzerProject>> projects, string key, Serilog.ILogger log,
        Action<Microsoft.AspNetCore.Server.Kestrel.Core.KestrelServerOptions> listen)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => { k.AddServerHeader = false; k.Limits.MaxRequestBodySize = 16 * 1024; listen(k); });
        var app = builder.Build();
        var one = new SemaphoreSlim(1);
        app.RequireKey(key, log);
        app.MapGet("/", ctx => ctx.Response.WriteAsJsonAsync(projects(), IntakeConfig.Json));
        app.MapPost("/", async ctx =>
        {
            AnalyzerRequest? request = null;
            try { request = await JsonSerializer.DeserializeAsync<AnalyzerRequest>(ctx.Request.Body, IntakeConfig.Json, ctx.RequestAborted); }
            catch (JsonException) { }
            if (request?.Name is null) { await Refuse("the request can't be read"); return; }
            var clock = Stopwatch.StartNew();
            await one.WaitAsync(ctx.RequestAborted);
            try
            {
                log.Information("building analyzers {Name} {Version}", request.Name, request.Version ?? "from source");
                var made = await Task.Run(() => build(request));
                log.Information("analyzers {Name} built in {Seconds:0.0} s, {Count} DLL(s)", request.Name, clock.Elapsed.TotalSeconds, made.Dlls.Count);
                await ctx.Response.WriteAsJsonAsync(made, IntakeConfig.Json, ctx.RequestAborted);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException or InvalidOperationException or UnauthorizedAccessException)
            {
                log.Warning("analyzers {Name} were not built: {Problem}", request.Name, ex.Message);
                await Refuse(ex.Message);
            }
            finally { one.Release(); }

            Task Refuse(string why) { ctx.Response.StatusCode = 422; return ctx.Response.WriteAsync(why); }
        });
        return app;
    }

    /// <summary>The project files in the folders of <paramref name="folder"/>, without those with tests.</summary>
    internal static IReadOnlyList<AnalyzerProject> ProjectsIn(string folder)
    {
        try
        {
            return !Directory.Exists(folder) ? [] : [.. Directory.GetDirectories(folder).Select(ProjectFile).OfType<string>()
                .Select(p => new AnalyzerProject(Path.GetFileNameWithoutExtension(p), Hash(p))).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; } // it is being changed
    }

    /// <summary>The one project in a folder, or null.</summary>
    internal static string? ProjectFile(string folder) =>
        Directory.GetFiles(folder, "*.csproj") is [var one] && Path.GetFileNameWithoutExtension(one) is var name && IsName(name) && !name.EndsWith(".Tests", StringComparison.OrdinalIgnoreCase) ? one : null;

    private static bool IsName(string name) => name.Length is > 0 and <= 100 && char.IsAsciiLetterOrDigit(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    /// <summary>Of everything a build reads: the project's own files, and those beside its folder.</summary>
    private static string Hash(string project)
    {
        var folder = Path.GetDirectoryName(project)!;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        void Add(string at, bool below)
        {
            foreach (var f in new DirectoryInfo(at).GetFiles().Where(f => f.LinkTarget is null).OrderBy(f => f.Name, StringComparer.Ordinal))
            {
                hash.AppendData(Encoding.UTF8.GetBytes(Path.GetRelativePath(folder, f.FullName).Replace('\\', '/') + "\0"));
                hash.AppendData(SHA256.HashData(File.ReadAllBytes(f.FullName)));
            }
            if (below) foreach (var d in new DirectoryInfo(at).GetDirectories().Where(d => d.LinkTarget is null && d.Name is not ("bin" or "obj") && d.Name[0] != '.').OrderBy(d => d.Name, StringComparer.Ordinal)) Add(d.FullName, true);
        }
        Add(folder, true);
        Add(Path.GetDirectoryName(folder)!, false);
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    internal static AnalyzerBuild BuildHere(AnalyzerRequest request, string? folder)
    {
        if (request.Version is null)
        {
            var project = folder is null || !Directory.Exists(folder) ? null : Directory.GetDirectories(folder).Select(ProjectFile).FirstOrDefault(p => p is not null && Path.GetFileNameWithoutExtension(p).Equals(request.Name, StringComparison.OrdinalIgnoreCase));
            return BuildProject(project ?? throw new ArgumentException(folder is null ? "The folder src/Analyzers/3rdParty is not here. REKEY_ANALYZERS can say where it is." : $"There is no project named '{request.Name}' in src/Analyzers/3rdParty."));
        }
        CheckPackage(request.Name, request.Version);
        if (NugetHosts.None) throw new InvalidOperationException($"Packages can't be downloaded here: {NugetHosts.Setting} is 'none'.");
        return InTemp(work =>
        {
            var core = Environment.GetEnvironmentVariable("REKEY_SOURCE") is { Length: > 0 } s && GathererBuilder.IsSource(s) ? s : GathererBuilder.FindSource(AppContext.BaseDirectory);
            var project = Shell(work, "package", [(request.Name, $"[{request.Version}]")], folder, core);
            string[] where = ["--artifacts-path", Path.Combine(work, "obj")];
            Dotnet(work, $"The package {request.Name} {request.Version} can't be downloaded", ["restore", project, .. where], Logins);
            Dotnet(work, $"The package {request.Name} {request.Version} can't be used", ["build", project, "--no-restore", "-c", "Release", "-o", Path.Combine(work, "out"), .. where]);
            File.Delete(Path.Combine(work, "out", "package.dll"));
            return new AnalyzerBuild(AnalyzerPacks.Pick(Path.Combine(work, "out"), $"the package {request.Name}"), null);
        });
    }

    /// <summary>A project with nothing in it but packages. Only their DLLs are used: no code of a package runs when it is built.</summary>
    /// <param name="core">Rekey's source, to take the place of a package named Rekey.Core, which nobody publishes.</param>
    private static string Shell(string work, string name, IEnumerable<(string Id, string Version)> packages, string? folder, string? core)
    {
        var project = Path.Combine(Directory.CreateDirectory(Path.Combine(work, name)).FullName, name + ".csproj");
        new XDocument(new XElement("Project", new XAttribute("Sdk", "Microsoft.NET.Sdk"),
            new XElement("PropertyGroup", new XElement("TargetFramework", "net10.0"), new XElement("CopyLocalLockFileAssemblies", "true"), new XElement("SatelliteResourceLanguages", "en"),
                NugetConfig(folder) is { } sources ? new XElement("RestoreConfigFile", sources) : null),
            new XElement("ItemGroup", packages.Select(p => new XElement("PackageReference", new XAttribute("Include", p.Id), new XAttribute("Version", p.Version), new XAttribute("IncludeAssets", "runtime"))),
                core is null ? null : new XElement("ProjectReference", new XAttribute("Include", Path.Combine(core, "src", "Rekey.Core", "Rekey.Core.csproj")))))).Save(project);
        return project;
    }

    private static string? NugetConfig(string? folder) => folder is null ? null : new[] { "nuget.config", "NuGet.config", "NuGet.Config" }.Select(n => Path.Combine(folder, n)).FirstOrDefault(File.Exists);

    /// <summary>The packages a project names, with their versions. Read as text: evaluating a project can run code in it.</summary>
    internal static IReadOnlyList<(string Id, string Version)> PackagesOf(params string[] projects) => [.. projects.Where(File.Exists)
        .SelectMany(p => XDocument.Load(p).Descendants().Where(e => e.Name.LocalName == "PackageReference"))
        .Select(e => (Id: e.Attribute("Include")?.Value ?? "", Version: e.Attribute("Version")?.Value ?? e.Elements().FirstOrDefault(v => v.Name.LocalName == "Version")?.Value ?? ""))
        .Where(p => IsName(p.Id) && p.Version.Length > 0 && !p.Version.Contains('$')).DistinctBy(p => p.Id, StringComparer.OrdinalIgnoreCase)];

    /// <summary>Runs the tests beside it (name.Tests), then compiles it. Leaves nothing in the source.</summary>
    internal static AnalyzerBuild BuildProject(string project) => InTemp(work =>
    {
        var (name, hash) = (Path.GetFileNameWithoutExtension(project), Hash(project));
        string[] where = ["--artifacts-path", Path.Combine(work, "obj"), .. CoreDll is { } core ? new[] { $"-p:REKEY_CORE={core}" } : []];
        var tests = Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(project))!, name + ".Tests", name + ".Tests.csproj");
        // Its build runs code of the project, so it gets no logins. The packages that need one are here already then.
        if (Logins.Count > 0 && PackagesOf(project, tests) is { Count: > 0 } packages)
            Dotnet(work, $"The packages of {name} can't be downloaded", ["restore", Shell(work, "packages", packages, Path.GetDirectoryName(Path.GetDirectoryName(project)), null), "--artifacts-path", Path.Combine(work, "restored")], Logins);
        if (File.Exists(tests)) Dotnet(work, $"The tests of {name} failed", ["test", tests, .. where]);
        Dotnet(work, $"{name} can't be compiled", ["build", project, "-c", "Release", "-o", Path.Combine(work, "out"), .. where]);
        return new AnalyzerBuild(AnalyzerPacks.Pick(Path.Combine(work, "out"), name), hash);
    });

    internal static void CheckPackage(string id, string version)
    {
        if (!IsName(id)) throw new ArgumentException($"'{id}' isn't a package name.");
        if (version.Length is 0 or > 100 || !char.IsAsciiDigit(version[0]) || !version.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+')) throw new ArgumentException($"'{version}' isn't an exact version, such as 1.2.0.");
    }

    /// <summary>In the 'analyzers' container only: what an earlier project left running could read the logins from the program that downloads.</summary>
    private static void EndTheRest()
    {
        foreach (var other in Process.GetProcesses())
            using (other)
                if (other.Id != 1 && other.Id != Environment.ProcessId)
                    try { other.Kill(); } catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { } // it has ended
    }

    private static AnalyzerBuild InTemp(Func<string, AnalyzerBuild> build)
    {
        var work = Directory.CreateTempSubdirectory("rekey-analyzers-").FullName;
        try { return build(work); }
        finally { GathererBuilder.Remove(work); }
    }

    private static void Dotnet(string work, string problem, string[] arguments, IReadOnlyDictionary<string, string>? logins = null)
    {
        if (ToolFinder.Dotnet([.. arguments, "-nodeReuse:false", "-p:UseSharedCompilation=false"]) is not { } psi) throw new InvalidOperationException("The .NET SDK isn't installed.");
        psi.Environment.Remove(LoginsSetting);
        if (GathererBuilder.InContainer)
        {
            // Packages for this build only: code of one project can't change those that the next one uses.
            psi.Environment["NUGET_FALLBACK_PACKAGES"] = Environment.GetEnvironmentVariable("NUGET_FALLBACK_PACKAGES") ?? Environment.GetEnvironmentVariable("NUGET_PACKAGES");
            psi.Environment["NUGET_PACKAGES"] = Path.Combine(work, "packages");
            if (logins is { Count: > 0 } && CoreDll is not null) EndTheRest();
        }
        foreach (var (variable, login) in logins ?? new Dictionary<string, string>()) psi.Environment[variable] = login;
        using var p = Process.Start(psi)!;
        var (output, errors) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
        if (!p.WaitForExit(TimeSpan.FromMinutes(10))) { p.Kill(entireProcessTree: true); throw new InvalidOperationException($"{problem}: it took longer than 10 minutes."); }
        if (p.ExitCode == 0) return;
        var lines = (output.Result + "\n" + errors.Result).Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().ToList();
        var said = lines.Where(l => (l.Contains("error ", StringComparison.OrdinalIgnoreCase) && !l.StartsWith("Error Message", StringComparison.Ordinal)) || l.StartsWith("Failed ", StringComparison.Ordinal)).Take(5).ToList();
        throw new InvalidDataException($"{problem}: {(said.Count > 0 ? string.Join("\n", said) : lines.LastOrDefault() ?? $"exit code {p.ExitCode}")}");
    }
}
