using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Rekey.Core.Metadata;

namespace Rekey.Store;

/// <summary>An open port of a host as both viewers show it.</summary>
/// <param name="Services">What the port is registered for, "name: description" on a line for each service, or null. The program behind it can be another.</param>
public sealed record OpenPort(int Port, string? Services, bool OnlyLocal, string Addresses, string? Process, string? Program)
{
    /// <summary>465 (urd, submissions)</summary>
    public string Label => Services is null ? Port.ToString(CultureInfo.InvariantCulture) : $"{Port} ({string.Join(", ", Services.Split('\n').Select(s => s.Split(": ")[0]))})";
    public string From => OnlyLocal ? "This computer only" : "Network";
    public string By => Process ?? "unknown";
}

public static class HostPorts
{
    // Programs that everybody meets there, where the registry has nothing, another program, or one that nobody knows.
    private static readonly Dictionary<int, string> Familiar = new()
    {
        [53] = "dns: Domain Name System", [135] = "rpc: Windows RPC endpoint mapper", [445] = "smb: Windows file sharing", [1433] = "sql server: Microsoft SQL Server",
        [1434] = "sql server browser: Microsoft SQL Server", [1521] = "oracle: Oracle Database listener", [2049] = "nfs: Network File System", [3000] = "http-dev: Often Node.js or Grafana",
        [3389] = "rdp: Remote Desktop", [5000] = "http-dev: Often ASP.NET Core or Flask", [5001] = "https-dev: Often ASP.NET Core", [5341] = "seq: Seq log server",
        [5601] = "kibana: Kibana", [5985] = "winrm: Windows Remote Management", [5986] = "winrm-https: Windows Remote Management over TLS", [6443] = "kubernetes: Kubernetes API",
        [8000] = "http-alt: Often a web server", [8005] = "tomcat: Tomcat shutdown port", [8009] = "ajp: Tomcat's connector for Apache", [8081] = "http-alt: Often a web server",
        [8443] = "https-alt: Often a web server, also the rekey intake", [8444] = "https-alt: Often a web server, also the rekey viewer", [8543] = "rekey: rekey intake in Docker",
        [8544] = "rekey: rekey viewer in Docker", [8545] = "rekey: Seq of rekey in Docker", [8888] = "http-alt: Often Jupyter or a proxy", [9000] = "php-fpm: Often PHP-FPM or SonarQube",
        [9090] = "http-alt: Often Prometheus or Cockpit", [9092] = "kafka: Apache Kafka", [9200] = "elasticsearch: Elasticsearch or OpenSearch", [9300] = "elasticsearch: Elasticsearch between nodes",
        [10250] = "kubelet: Kubernetes node agent", [15672] = "rabbitmq: RabbitMQ management", [50000] = "db2: Often IBM Db2 or Jenkins agents",
    };

    /// <summary>The registry is a file inside the program (ports.tsv, IANA's own text; scripts/ports.cs updates it): nothing is looked up online.</summary>
    private static readonly Lazy<Dictionary<int, string>> Registered = new(() =>
    {
        var all = new Dictionary<int, string>();
        using var reader = new StreamReader(typeof(HostPorts).Assembly.GetManifestResourceStream("ports.tsv")!);
        while (reader.ReadLine() is { } line)
        {
            if (line.StartsWith('#') || line.Split('\t') is not { Length: 3 } c) continue;
            var text = c[2].Length > 0 ? $"{c[1]}: {c[2]}" : c[1]; // a few have only a name
            var ends = c[0].Split('-').Select(p => int.Parse(p, CultureInfo.InvariantCulture)).ToArray(); // one port, or a range
            for (var port = ends[0]; port <= ends[^1]; port++)
                all[port] = all.TryGetValue(port, out var before) ? $"{before}\n{text}" : text; // some are registered for several services
        }
        return all;
    });

    public static string? ServicesOf(int port) => Familiar.GetValueOrDefault(port) ?? Registered.Value.GetValueOrDefault(port);

    /// <summary>The open ports in a bundle's metadata, one row for each port and program. Null when it doesn't have them. The text comes from another computer, so anything odd in it is left out.</summary>
    public static IReadOnlyList<OpenPort>? From(JsonNode? metadata)
    {
        if ((metadata as JsonObject)?[OpenPortsMetadata.Section] is not JsonArray all) return null;
        static string? Text(JsonNode? n) => n?.GetValueKind() == JsonValueKind.String ? n.GetValue<string>() : null;
        return all.OfType<JsonObject>()
            .Select(o => (Port: o["port"] is JsonValue v && v.TryGetValue(out int p) && p is > 0 and < 65536 ? p : 0, Address: Text(o["address"]) ?? "", Process: Text(o["process"]), Program: Text(o["program"])))
            .Where(x => x.Port > 0).GroupBy(x => (x.Port, x.Process, x.Program)).OrderBy(g => g.Key.Port)
            .Select(g => new OpenPort(g.Key.Port, ServicesOf(g.Key.Port),
                g.All(x => IPAddress.TryParse(x.Address, out var a) && IPAddress.IsLoopback(a)), string.Join(", ", g.Select(x => x.Address).Where(a => a.Length > 0).Distinct()), g.Key.Process, g.Key.Program))
            .ToList();
    }

    /// <summary>The metadata without the ports, which have a section of their own.</summary>
    public static JsonNode? Rest(JsonNode? metadata)
    {
        if (metadata is not JsonObject o || o[OpenPortsMetadata.Section] is not JsonArray) return metadata;
        var rest = o.DeepClone().AsObject();
        rest.Remove(OpenPortsMetadata.Section);
        return rest;
    }
}
