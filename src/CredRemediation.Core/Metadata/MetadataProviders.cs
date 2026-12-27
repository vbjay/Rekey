using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json.Nodes;

namespace CredRemediation.Core.Metadata;

/// <summary>Context handed to metadata providers.</summary>
public sealed class MetadataContext
{
    public required IReadOnlyList<string> CommandLine { get; init; }
    public required string MachineName { get; init; }
    public IReadOnlyList<string> DotnetSdks { get; init; } = [];
    /// <summary>Who made the gatherer's config. Null without a config, or with one from before this was recorded.</summary>
    public RunBy? ConfigCreatedBy { get; init; }
}

/// <summary>
/// Collects facts about the gathered machine into the bundle's metadata (section = <see cref="Name"/>).
/// Like analyzers: a public class with a parameterless constructor in CredRemediation.Core is picked up automatically.
/// Must not collect secrets (no environment variables, no file contents).
/// </summary>
public interface IMetadataProvider
{
    string Name { get; }
    JsonNode? Collect(MetadataContext context);
}

public static class MetadataCollector
{
    public static IReadOnlyList<IMetadataProvider> Discover(params Assembly[] assemblies)
    {
        if (assemblies.Length == 0) assemblies = [typeof(MetadataCollector).Assembly];
        return assemblies.SelectMany(a => a.GetTypes())
            .Where(t => t is { IsClass: true, IsAbstract: false, IsPublic: true } && typeof(IMetadataProvider).IsAssignableFrom(t) && t.GetConstructor(Type.EmptyTypes) is not null)
            .OrderBy(t => t.FullName, StringComparer.Ordinal)
            .Select(t => (IMetadataProvider)Activator.CreateInstance(t)!)
            .ToList();
    }

    /// <summary>Runs every provider; a provider that throws records its error instead of stopping the gather.</summary>
    public static JsonObject Collect(IEnumerable<IMetadataProvider> providers, MetadataContext ctx)
    {
        var result = new JsonObject();
        foreach (var p in providers)
        {
            try { result[p.Name] = p.Collect(ctx); }
            catch (Exception ex) { result[p.Name] = new JsonObject { ["error"] = ex.Message }; }
        }
        return result;
    }
}

/// <summary>How the gatherer was run: version, arguments, process, time.</summary>
public sealed class GathererRunMetadata : IMetadataProvider
{
    public string Name => "gatherer";

    public JsonNode Collect(MetadataContext ctx)
    {
        var entry = Assembly.GetEntryAssembly();
        using var proc = Process.GetCurrentProcess();
        return new JsonObject
        {
            ["runBy"] = RunBy.Current.ToJson(),
            ["configCreatedBy"] = ctx.ConfigCreatedBy?.ToJson(),
            ["version"] = entry?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? entry?.GetName().Version?.ToString(),
            ["arguments"] = new JsonArray(ctx.CommandLine.Select(a => (JsonNode?)JsonValue.Create(a)).ToArray()),
            ["executable"] = Environment.ProcessPath,
            ["processId"] = Environment.ProcessId,
            ["workingDirectory"] = Environment.CurrentDirectory,
            ["startedAtUtc"] = proc.StartTime.ToUniversalTime().ToString("O"),
            ["runtime"] = RuntimeInformation.FrameworkDescription,
            ["processArchitecture"] = RuntimeInformation.ProcessArchitecture.ToString(),
            ["inContainer"] = Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true",
        };
    }
}

/// <summary>Who and what the machine is: names, OS, user, elevation, uptime, time zone, .NET SDKs.</summary>
public sealed class SystemMetadata : IMetadataProvider
{
    public string Name => "system";

    public JsonNode Collect(MetadataContext ctx)
    {
        var props = IPGlobalProperties.GetIPGlobalProperties();
        var (fqdn, fqdnSource) = Gathering.HostInfoCollector.FindFullName();
        return new JsonObject
        {
            ["hostName"] = Dns.GetHostName(),
            ["machineName"] = Environment.MachineName,
            ["reportedMachineName"] = ctx.MachineName,
            ["fqdn"] = fqdn,
            ["fqdnSource"] = fqdnSource,
            ["wsl"] = Gathering.WslName.Metadata(Gathering.WslName.Current),
            ["domainName"] = props.DomainName,
            ["userDomainName"] = Environment.UserDomainName,
            ["userName"] = Environment.UserName,
            ["elevated"] = IsElevated(),
            ["os"] = RuntimeInformation.OSDescription,
            ["osVersion"] = Environment.OSVersion.VersionString,
            ["osArchitecture"] = RuntimeInformation.OSArchitecture.ToString(),
            ["is64BitOs"] = Environment.Is64BitOperatingSystem,
            ["processorCount"] = Environment.ProcessorCount,
            ["uptimeSeconds"] = (long)(Environment.TickCount64 / 1000),
            ["timeZone"] = TimeZoneInfo.Local.Id,
            ["utcOffset"] = TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow).ToString(),
            ["collectedAtUtc"] = DateTimeOffset.UtcNow.ToString("O"),
            ["dotnetSdks"] = new JsonArray(ctx.DotnetSdks.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray()),
        };
    }

    /// <summary>True for an administrator (with elevation) or root.</summary>
    public static bool IsElevated()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            return Environment.UserName == "root";
        }
        catch (Exception) { return false; }
    }
}

/// <summary>Which parts the machine fingerprint was made from. Names only: the values are hashed and kept out of reports.</summary>
public sealed class FingerprintMetadata : IMetadataProvider
{
    public string Name => "fingerprint";

    public JsonNode Collect(MetadataContext ctx)
    {
        var used = Gathering.MachineIdentity.Collect().Select(i => i.Split(':')[0]).ToList();
        JsonArray Names(IEnumerable<string> n) => new(n.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray());
        return new JsonObject
        {
            ["version"] = Gathering.MachineIdentity.Version,
            ["parts"] = Names(used.Distinct()),
            ["notAvailable"] = Names(Gathering.MachineIdentity.PartsByVersion[Gathering.MachineIdentity.Version].Except(used)),
            ["networkCards"] = used.Count(k => k == "network"),
        };
    }
}

/// <summary>Network configuration, like 'ipconfig /all': interfaces, addresses, gateways, DNS servers and suffixes.</summary>
public sealed class NetworkMetadata : IMetadataProvider
{
    public string Name => "network";

    public JsonNode Collect(MetadataContext ctx)
    {
        var interfaces = new JsonArray();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            IPInterfaceProperties ip;
            try { ip = nic.GetIPProperties(); } catch (NetworkInformationException) { continue; }
            interfaces.Add(new JsonObject
            {
                ["name"] = nic.Name,
                ["description"] = nic.Description,
                ["type"] = nic.NetworkInterfaceType.ToString(),
                ["status"] = nic.OperationalStatus.ToString(),
                ["mac"] = FormatMac(nic),
                ["speedMbps"] = SafeSpeed(nic),
                ["dnsSuffix"] = Try(() => ip.DnsSuffix),
                ["addresses"] = new JsonArray(ip.UnicastAddresses.Select(a => (JsonNode?)new JsonObject
                {
                    ["address"] = a.Address.ToString(),
                    ["family"] = a.Address.AddressFamily == AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4",
                    ["prefixLength"] = a.PrefixLength,
                }).ToArray()),
                ["gateways"] = new JsonArray(ip.GatewayAddresses.Select(g => (JsonNode?)JsonValue.Create(g.Address.ToString())).ToArray()),
                ["dnsServers"] = new JsonArray(ip.DnsAddresses.Select(d => (JsonNode?)JsonValue.Create(d.ToString())).ToArray()),
                ["dhcpServers"] = new JsonArray(Try(() => OperatingSystem.IsMacOS() ? null : ip.DhcpServerAddresses.Select(d => (JsonNode?)JsonValue.Create(d.ToString())).ToArray()) ?? []),
                ["dhcpEnabled"] = Try(() => OperatingSystem.IsWindows() ? ip.GetIPv4Properties()?.IsDhcpEnabled : null),
            });
        }
        return new JsonObject
        {
            ["interfaces"] = interfaces,
            ["dnsSearchList"] = new JsonArray(Gathering.HostInfoCollector.Collect().DnsSuffixes.Select(s => (JsonNode?)JsonValue.Create(s)).ToArray()),
        };
    }

    private static string? FormatMac(NetworkInterface nic)
    {
        var bytes = Try(() => nic.GetPhysicalAddress().GetAddressBytes());
        return bytes is { Length: > 0 } ? string.Join(':', bytes.Select(b => b.ToString("X2"))) : null;
    }

    private static long? SafeSpeed(NetworkInterface nic)
    {
        var s = Try(() => (long?)nic.Speed);
        return s is > 0 ? s / 1_000_000 : null;
    }

    private static T? Try<T>(Func<T> f)
    {
        try { return f(); }
        catch (Exception ex) when (ex is PlatformNotSupportedException or NetworkInformationException or NotImplementedException) { return default; }
    }
}
