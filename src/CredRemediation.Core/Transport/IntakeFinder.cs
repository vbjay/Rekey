using System.Globalization;
using System.Net;
using System.Security.Authentication;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Logging;

namespace CredRemediation.Core.Transport;

/// <summary>
/// Finds the intake when its address means "this computer" and the gatherer runs on the other side of WSL or Docker, where the same address means
/// something else: in WSL, localhost and the computer's own name are WSL itself, not Windows. The other places are safe to try, because only the
/// intake has the certificate that is pinned in the config. Nothing but a request for its health is sent before that is checked.
/// </summary>
public static class IntakeFinder
{
    /// <param name="Gateway">The default gateway. For WSL (with its usual NAT) that is Windows, for a container the computer it runs on.</param>
    internal sealed record Here(string MachineName, bool Wsl, bool Container, IPAddress? Gateway)
    {
        public static Here Current()
        {
            var container = File.Exists("/.dockerenv") || File.Exists("/run/.containerenv");
            var wsl = WslName.Current is not null;
            return new(Environment.MachineName, wsl, container, wsl || container ? DefaultGateway() : null);
        }
    }

    /// <summary>The configured address first, then the others that can mean the same computer. Only the first for an intake somewhere else.</summary>
    internal static IReadOnlyList<Uri> Candidates(Uri configured, Here here)
    {
        var host = configured.IdnHost;
        var own = configured.IsLoopback || !IPAddress.TryParse(host.Trim('[', ']'), out _) && host.Split('.')[0].Equals(here.MachineName.Split('.')[0], StringComparison.OrdinalIgnoreCase);
        var hosts = new List<string>();
        if (own) hosts.Add("localhost");
        // A bridged container has a made-up name, so it can't tell whether the address means the computer it runs on.
        if (here.Container) hosts.Add("host.docker.internal");
        if ((own && here.Wsl || here.Container) && here.Gateway is { } gateway && PrivateNetwork.IsPrivate(gateway)) hosts.Add(gateway.ToString());
        return [configured, .. hosts.Where(h => !h.Equals(host, StringComparison.OrdinalIgnoreCase)).Select(h => new UriBuilder(configured) { Host = h }.Uri)];
    }

    /// <summary>The config with the address where its intake answers, or as it was when it doesn't answer anywhere: uploading then says what is wrong.</summary>
    /// <returns>Also the other addresses that were tried without an answer, for the message.</returns>
    public static Task<(GathererConfig Config, IReadOnlyList<Uri> AlsoTried)> FindAsync(GathererConfig config, Serilog.ILogger? log, CancellationToken ct = default) =>
        FindAsync(config, Here.Current(), log, null, ct);

    internal static async Task<(GathererConfig Config, IReadOnlyList<Uri> AlsoTried)> FindAsync(GathererConfig config, Here here, Serilog.ILogger? log, HttpClient? http, CancellationToken ct)
    {
        if (config.IntakeUrl is null) return (config, []);
        var candidates = Candidates(new Uri(config.IntakeUrl), here);
        if (candidates.Count == 1) return (config, []);
        using var span = Spans.Start("find intake").With("Candidates", candidates.Count);
        using var own = http is null ? BundleUploader.CreateClient(config.ServerCertificateSha256!, TimeSpan.FromSeconds(5)) : null;
        Uri? wrongCertificate = null;
        foreach (var url in candidates)
        {
            try
            {
                using var answer = await (http ?? own!).GetAsync(new Uri(url.AbsoluteUri.TrimEnd('/') + "/api/v1/health"), ct);
                log?.Debug("{Url} answers {StatusCode}", url, (int)answer.StatusCode);
                if (answer.IsSuccessStatusCode) return (url == candidates[0] ? config : config with { IntakeUrl = url.AbsoluteUri.TrimEnd('/') }, []);
            }
            catch (Exception ex) when (ex is HttpRequestException || ex is TaskCanceledException && !ct.IsCancellationRequested)
            {
                if (ex.InnerException is AuthenticationException) wrongCertificate ??= url;
                log?.Debug("The intake doesn't answer at {Url}: {Error}", url, ex.InnerException?.Message ?? ex.Message);
            }
        }
        // Something that opens the connection on the way, such as antivirus, explains more than an address where nothing listens.
        if (wrongCertificate is not null) return (wrongCertificate == candidates[0] ? config : config with { IntakeUrl = wrongCertificate.AbsoluteUri.TrimEnd('/') }, []);
        return (config, candidates.Skip(1).ToList());
    }

    private static IPAddress? DefaultGateway()
    {
        try { return ParseGateway(File.ReadLines("/proc/net/route")); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>/proc/net/route: interface, destination and gateway as hexadecimal numbers in the computer's byte order. Destination 0 is the default.</summary>
    internal static IPAddress? ParseGateway(IEnumerable<string> lines)
    {
        foreach (var f in lines.Skip(1).Select(l => l.Split('\t', StringSplitOptions.TrimEntries)))
            if (f.Length > 2 && f[1] == "00000000" && uint.TryParse(f[2], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var g) && g != 0)
                return new IPAddress(BitConverter.GetBytes(g));
        return null;
    }
}
