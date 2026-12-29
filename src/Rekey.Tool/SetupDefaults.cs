using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using Rekey.Core.Bundles;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>What 'rekey setup' uses for options that aren't given, and the gatherer it makes at the end.</summary>
internal static class SetupDefaults
{
    public const string GathererName = "default";
    private static bool InContainer => GathererBuilder.InContainer;

    /// <summary>The current folder when it is a deployment or empty; otherwise "rekey" below it, so keys never land between other files.</summary>
    internal static string Folder(string current) =>
        File.Exists(new Deployment(current).Info) || !Directory.EnumerateFileSystemEntries(current).Any() ? current : Path.Combine(current, "rekey");

    internal static DeploymentInfo? Before(Deployment d) =>
        File.Exists(d.Info) ? JsonSerializer.Deserialize<DeploymentInfo>(File.ReadAllText(d.Info), IntakeConfig.Json) : null;

    /// <summary>What was given, then what this deployment already uses, then this computer without Docker. The database is SQLite, or with Docker its own PostgreSQL.</summary>
    internal static Setup.Options Options(string dir, DeploymentInfo? before, StoreProvider? provider, string? sqlServerFile, IReadOnlyList<string> hosts, int? port, string? mode,
        IReadOnlyList<string> suffixes, bool force, string? postgresFile, Func<int, bool>? usable = null, int? guiPort = null,
        int? seqPort = null, bool noSeq = false, string? seqUrl = null, string? seqKeyFile = null, bool noTimestamp = false, int? apiPort = null)
    {
        if ((seqPort is not null ? 1 : 0) + (noSeq ? 1 : 0) + (seqUrl is not null ? 1 : 0) > 1) throw new ArgumentException("Use only one of --seq-port, --no-seq and --seq-url.");
        if (seqKeyFile is not null && seqUrl is null) throw new ArgumentException("--seq-api-key-file goes with --seq-url.");
        mode ??= before?.Mode ?? "local";
        provider ??= sqlServerFile is not null ? StoreProvider.SqlServer : postgresFile is not null ? StoreProvider.Postgres : before?.Provider ?? (mode == "docker" ? StoreProvider.Postgres : StoreProvider.Sqlite);
        var same = before?.Mode == mode ? before : null; // ports chosen for the other mode don't carry over
        var intake = port ?? same?.Port ?? (mode == "local" ? PickPort(p => p != guiPort && (usable ?? IsUsable)(p)) : new[] { IntakeConfig.DockerPort, 8546, 8547 }.First(p => p != guiPort && p != seqPort));
        // A viewer port chosen earlier stays, unless the intake now takes it.
        guiPort ??= same?.GuiPort == intake ? null : same?.GuiPort;
        var seq = seqUrl is not null ? SeqChoice.External : noSeq ? SeqChoice.None : seqPort is not null ? SeqChoice.Docker : same?.Seq;
        seqPort ??= same?.SeqPort == intake || same?.SeqPort == guiPort ? null : same?.SeqPort;
        apiPort ??= same?.ApiPort is { } was && was != intake && was != guiPort && was != seqPort ? was : null;
        return new(dir, provider, sqlServerFile, hosts.Count > 0 ? hosts : before?.PublicHosts ?? [], intake,
            mode, suffixes.Count > 0 ? suffixes : before?.DnsSuffixes ?? [], force, postgresFile, guiPort,
            seq, seqPort, seqUrl, seqKeyFile, noTimestamp ? false : before is null ? true : null, apiPort); // a deployment from before keeps what it has
    }

    internal static int PickPort(Func<int, bool> usable)
    {
        int[] ports = [8443, 8444, 8445, 9443];
        var port = ports.FirstOrDefault(usable, ports[0]);
        if (port != ports[0]) Console.WriteLine($"Port {ports[0]} is taken or blocked on this computer, so the intake gets {port}. Use --port to choose another.");
        return port;
    }

    /// <summary>Listens on the port for a moment and connects to it over this computer's network address, as a gatherer would. Security software can block one port.</summary>
    internal static bool IsUsable(int port)
    {
        try
        {
            using var listener = new TcpListener(IPAddress.Any, port);
            listener.Start();
            var address = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up).Select(n => n.GetIPProperties())
                .Where(p => p.GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any))).SelectMany(p => p.UnicastAddresses).Select(a => a.Address)
                .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && PrivateNetwork.IsPrivate(a)) ?? IPAddress.Loopback;
            using var client = new TcpClient(AddressFamily.InterNetwork);
            return client.ConnectAsync(address, port).Wait(TimeSpan.FromSeconds(2));
        }
        catch (Exception ex) when (ex is SocketException or AggregateException or NetworkInformationException) { return false; }
    }

    public static int Run(Setup.Options options, DeploymentInfo? before, bool hostGiven, bool noGatherer, string? source)
    {
        var result = Setup.Run(options);
        if (result != 0 || noGatherer) return result;
        var d = new Deployment(options.Dir);
        Console.WriteLine();
        string? problem;
        if (InContainer && !hostGiven && before is null) problem = "setup ran in a container and doesn't know this computer's name (add --public-host)";
        else
        {
            // With compose the builder starts after setup, so 'rekey setup-gatherer' has it built then. An earlier one may have an old address inside.
            var later = InContainer && options.Mode == "docker" && source is null;
            try
            {
                problem = MakeConfig(d, before, before is null ? null : Setup.SavedFolders(d));
                if (problem is null && later)
                {
                    foreach (var left in GathererBuilder.Remove(Path.Combine(d.Gatherers, GathererName))) Console.Error.WriteLine($"WARNING: could not delete {left}.");
                    Console.WriteLine($"The gatherer '{GathererName}' is built once the builder container runs; that takes a minute or so.");
                }
                else problem ??= GathererBuilder.Build(d, GathererName, source, null, null);
            }
            catch (InternetAddressException ex) { problem = ex.Message; }
        }
        if (problem is null) return 0;
        // The deployment itself is complete, so this is no failure.
        Console.WriteLine($"No default gatherer was built: {problem.TrimEnd('.')}.");
        if (File.Exists(ConfigFile(d))) Console.WriteLine($"  Its config is ready: rekey-scan --config {ConfigFile(d)}\n  To build it later, where the source code and the .NET SDK are: rekey build-gatherer --dir {d.Dir} --name {GathererName}");
        return 0;
    }

    private static string ConfigFile(Deployment d) => Path.Combine(d.Gatherers, GathererName + ".json");

    /// <summary>The default gatherer's config. An address given to 'gatherer-config --url' stays; the one setup chose follows setup.</summary>
    internal static string? MakeConfig(Deployment d, DeploymentInfo? before, IReadOnlyList<string>? folders = null)
    {
        var (info, cfg) = (Before(d)!, IntakeConfig.Load(d.IntakeConfig));
        return MakeConfig(d, GathererName, old => old is null || before is not null && old == Url(before) ? Url(info) : FollowPort(old, info), File.ReadAllText(d.CertificateHash).Trim(), cfg.TimestampUrl, folders);
    }

    /// <summary>
    /// Makes gatherers/&lt;name&gt;.json with a new token, or brings it up to date and keeps its token. <paramref name="address"/> gets the config's
    /// current address (null for a new one). Without <paramref name="folders"/> it keeps those it has. A config made offline stays offline. Returns why it can't, or null.
    /// </summary>
    internal static string? MakeConfig(Deployment d, string name, Func<string?, string> address, string certificateSha256, string? timestampUrl, IReadOnlyList<string>? folders = null)
    {
        var file = Path.Combine(d.Gatherers, name + ".json");
        var live = UploadToken.Load(d.Tokens).Where(t => t.RevokedAtUtc is null).ToList();
        var old = File.Exists(file) ? GathererConfig.Load(file) : null;
        if (old is null || old.UploadToken is { } token && live.All(t => t.Sha256 != UploadToken.Hash(token)))
        {
            if (live.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
                return $"there is an upload token named '{name}' but not its config; use another name, or run 'rekey token revoke {name} --dir {d.Dir}' and try again";
            Setup.GathererConfigCommand(d.Dir, name, address(null), null, offline: false, folders ?? []);
            old = GathererConfig.Load(file);
        }
        using var pub = BundleKeys.LoadPublic(File.ReadAllText(d.PublicKey));
        var fresh = old with
        {
            IntakeUrl = old.IntakeUrl is null ? null : address(old.IntakeUrl), ServerCertificateSha256 = old.IntakeUrl is null ? null : certificateSha256,
            PublicKeyPem = File.ReadAllText(d.PublicKey), KeyId = BundleKeys.KeyId(pub), DnsSuffixes = Before(d)!.DnsSuffixes, TimestampUrl = timestampUrl,
            Folders = folders?.ToList() ?? old.Folders,
        };
        if (fresh.ToJson() != old.ToJson()) File.WriteAllText(file, fresh.ToJson());
        Console.WriteLine($"Using the gatherer config {file}{(fresh.IntakeUrl is null ? "" : $" (uploads to {fresh.IntakeUrl})")}");
        return null;
    }

    /// <summary>A name of this intake with a port it no longer has gets the present port. Any other address was chosen on purpose.</summary>
    private static string FollowPort(string url, DeploymentInfo info) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Port != info.Port && info.PublicHosts.Contains(u.Host, StringComparer.OrdinalIgnoreCase) ? $"https://{u.Host}:{info.Port}" : url;

    private static string Url(DeploymentInfo i) => $"https://{i.PublicHosts.First()}:{i.Port}";

    /// <summary>Where other computers reach the running intake. "localhost" would be the scanned computer itself; the certificate is pinned, so any name works.</summary>
    internal static string AddressOf(DeploymentInfo info, IntakeConfig running)
    {
        var host = info.PublicHosts.FirstOrDefault(h => !h.Equals("localhost", StringComparison.OrdinalIgnoreCase) && !(IPAddress.TryParse(h, out var ip) && IPAddress.IsLoopback(ip)));
        // In a container the intake's own port is not the one other computers use.
        return $"https://{host ?? (InContainer ? "localhost" : Dns.GetHostName())}:{(info.Mode == "docker" ? info.Port : running.Port)}";
    }
}
