using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Rekey.Core;
using Rekey.Core.Models;

namespace Rekey.Tool;

/// <summary>Whether the network agrees that a bundle is from the computer it names: the address that sent it and what DNS says, compared with the addresses in the bundle.</summary>
/// <param name="From">Null when it was copied in by hand, or when something in between hides the sender.</param>
/// <param name="Problem">What doesn't fit. A reason to look, not to refuse: address translation, a VPN or an old DNS entry can explain it.</param>
internal sealed record Arrival(IPAddress? From, string Name, IReadOnlyList<string> Dns, string? DnsError, string? Problem)
{
    public static Arrival Check(HostInfo host, IPAddress? from, Func<string, IReadOnlyList<IPAddress>> lookup)
    {
        var (name, dns, error) = Find(host.Fqdn, host.MachineName, lookup);
        var own = host.IpAddresses.Select(a => IPAddress.TryParse(a, out var ip) ? Plain(ip) : null).OfType<IPAddress>().ToHashSet();
        from = Seen(from);
        var problems = new List<string>();
        if (own.Count > 0)
        {
            var reports = string.Join(", ", own.Take(5)) + (own.Count > 5 ? $" and {own.Count - 5} more" : "");
            if (dns.Count > 0 && !dns.Any(own.Contains)) problems.Add($"DNS says {name} is {string.Join(", ", dns.Take(5))}, but the computer reports {reports}.");
            if (from is not null && !own.Contains(from)) problems.Add($"It was sent from {from}, but the computer reports {reports}.");
        }
        return new(from, name, dns.Select(a => a.ToString()).ToList(), error, problems.Count == 0 ? null : string.Join(" ", problems));
    }

    /// <summary>Asks DNS for the first of the names that can be one.</summary>
    public static (string Name, IReadOnlyList<IPAddress> Dns, string? Error) Find(string? fqdn, string? machine, Func<string, IReadOnlyList<IPAddress>> lookup)
    {
        var name = new[] { fqdn, machine }.Select(n => n?.Trim().TrimEnd('.')).FirstOrDefault(n => n is { Length: > 0 and <= 253 } && Uri.CheckHostName(n) == UriHostNameType.Dns) ?? "";
        if (name.Length == 0) return (name, [], "the bundle holds no usable name");
        try
        {
            var dns = lookup(name).Select(Plain).Where(a => !IPAddress.IsLoopback(a)).Distinct().ToList();
            return (name, dns, dns.Count == 0 ? "DNS has no address for it" : null);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ArgumentException) { return (name, [], ex is OperationCanceledException ? "DNS didn't answer in time" : ex.Message); }
    }

    /// <summary>The sender's address, or null when it is of something in between.</summary>
    public static IPAddress? Seen(IPAddress? from) => from is null || IsHidden(from) ? null : Plain(from);

    public JsonObject ToJson()
    {
        var o = new JsonObject { ["sentFrom"] = From?.ToString() ?? "not known (copied by hand, or hidden by the network in between)", ["lookedUp"] = PlainText.OneLine(Name) };
        if (Dns.Count > 0) o["dnsAddresses"] = new JsonArray([.. Dns.Select(a => (JsonNode)a)]);
        if (DnsError is not null) o["dnsError"] = PlainText.OneLine(DnsError);
        if (Problem is not null) o[Rekey.Store.AddressWarning.Field] = Problem;
        return o;
    }

    /// <summary>Asks once in five minutes for a name, also when DNS doesn't answer: many bundles can come from one computer.</summary>
    public static Func<string, IReadOnlyList<IPAddress>> Remembering(Func<string, IReadOnlyList<IPAddress>> lookup)
    {
        var answers = new System.Collections.Concurrent.ConcurrentDictionary<string, (DateTime At, Lazy<IReadOnlyList<IPAddress>> Answer)>(StringComparer.OrdinalIgnoreCase);
        return name =>
        {
            if (answers.Count > 1000) answers.Clear();
            (DateTime, Lazy<IReadOnlyList<IPAddress>>) New() => (DateTime.UtcNow, new(() => lookup(name))); // it also remembers an error
            return answers.AddOrUpdate(name, _ => New(), (_, old) => DateTime.UtcNow - old.At > TimeSpan.FromMinutes(5) ? New() : old).Answer.Value;
        };
    }

    /// <summary>The lookup for a running intake. Short, because the sender waits for it.</summary>
    public static IReadOnlyList<IPAddress> LookUp(string name)
    {
        using var time = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        return Task.Run(() => System.Net.Dns.GetHostAddressesAsync(name, time.Token)).WaitAsync(time.Token).GetAwaiter().GetResult();
    }

    private static IPAddress Plain(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a.AddressFamily == AddressFamily.InterNetworkV6 && a.ScopeId != 0 ? new IPAddress(a.GetAddressBytes()) : a;

    // Docker can pass uploads on under its own address, which is then the container's gateway.
    private static bool IsHidden(IPAddress from) => IPAddress.IsLoopback(from) || GathererBuilder.InContainer && Gateways().Contains(Plain(from));

    private static IEnumerable<IPAddress> Gateways()
    {
        try { return NetworkInterface.GetAllNetworkInterfaces().SelectMany(n => n.GetIPProperties().GatewayAddresses).Select(g => Plain(g.Address)).ToList(); }
        catch (NetworkInformationException) { return []; }
    }
}
