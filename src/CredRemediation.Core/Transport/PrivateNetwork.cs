using System.Net;
using System.Net.Sockets;

namespace CredRemediation.Core.Transport;

/// <summary>Thrown when something would send credentials to, or take them from, an internet address.</summary>
public sealed class InternetAddressException(string message) : IOException(message);

/// <summary>
/// credrem works inside one organization's network. Gathered credentials never cross the internet: the gatherer sends only to private
/// addresses and the intake answers only private addresses. There is deliberately no option to turn this off; carry bundles by hand instead.
/// </summary>
public static class PrivateNetwork
{
    private static readonly IPNetwork[] Allowed =
    [
        IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("100.64.0.0/10"), // shared address space, used by VPN overlays; not routed on the internet
        IPNetwork.Parse("::1/128"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"),
    ];

    /// <summary>Anything not known to be private counts as internet.</summary>
    public static bool IsPrivate(IPAddress? address)
    {
        if (address is null) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetworkV6) address = new IPAddress(address.GetAddressBytes()); // without the scope id
        return Allowed.Any(n => n.Contains(address));
    }

    /// <summary>
    /// Refuses a host whose addresses are all on the internet. A name that can't be looked up passes: <see cref="ConnectAsync"/> checks the
    /// address actually used, so this early check only saves gathering for nothing.
    /// </summary>
    public static async Task CheckHostAsync(string host, CancellationToken ct = default)
    {
        IPAddress[] found;
        try { found = await ResolveAsync(host, ct); }
        catch (SocketException) { return; }
        if (found.Length > 0 && !found.Any(IsPrivate)) throw Refused(host, found);
    }

    /// <summary>Connects only to a private address of the host. The address checked is the one connected to, so DNS can't change in between.</summary>
    public static async ValueTask<Stream> ConnectAsync(DnsEndPoint target, CancellationToken ct)
    {
        var found = await ResolveAsync(target.Host, ct);
        var usable = found.Where(IsPrivate).ToArray();
        if (usable.Length == 0) throw Refused(target.Host, found);
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(usable, target.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>
    /// For every connection credrem makes itself: private addresses only, no redirects to somewhere else, and no proxy, which could carry
    /// it out to the internet where the address can't be checked.
    /// </summary>
    public static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false, UseProxy = false, ConnectCallback = (c, ct) => ConnectAsync(c.DnsEndPoint, ct),
    };

    /// <summary>\\server\share, //server/share and \\?\UNC\... paths: reading or writing one contacts another computer.</summary>
    public static bool IsNetworkPath(string path)
    {
        var p = path.Trim().Replace('/', '\\');
        if (!p.StartsWith(@"\\", StringComparison.Ordinal)) return false;
        return !(p.StartsWith(@"\\?\", StringComparison.Ordinal) || p.StartsWith(@"\\.\", StringComparison.Ordinal))
               || p[4..].StartsWith(@"UNC\", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) =>
        IPAddress.TryParse(host.Trim('[', ']'), out var ip) ? [ip] : await Dns.GetHostAddressesAsync(host, ct);

    private static InternetAddressException Refused(string host, IPAddress[] found) =>
        new($"{host} is an internet address ({string.Join(", ", found.Take(3).Select(a => a.ToString()))}). credrem sends credentials only inside a private network. Use the intake's private address or a VPN, or carry the encrypted bundle by hand.");
}
