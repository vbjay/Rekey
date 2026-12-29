using System.Net;
using System.Net.Sockets;
using System.Text;
using Rekey.Core.Logging;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// The firewall of the 'analyzers' container ('rekey nuget-gate', a container of its own): a proxy that connects only to the NuGet servers in REKEY_NUGET_HOSTS, over HTTPS.
/// The analyzers container has no other way out. It goes by name and doesn't open the encryption, so it can't see what is sent to a server that is allowed.
/// </summary>
internal sealed class NugetGate(IReadOnlyList<string> allowed, Serilog.ILogger log, Func<string, int, CancellationToken, Task<Stream>>? connect = null)
{
    public const int Port = 8449;
    public const string Usual = "api.nuget.org";
    public const string Setting = "REKEY_NUGET_HOSTS";
    private const int MostHeader = 8 * 1024;
    private readonly SemaphoreSlim _open = new(64);
    private readonly Func<string, int, CancellationToken, Task<Stream>> _connect = connect ?? ConnectAsync;

    /// <summary>Names separated by commas, with a port when it isn't 443. '*.example.com' is every name below example.com. 'none' is nothing.</summary>
    public static IReadOnlyList<string> Parse(string? hosts)
    {
        if (string.IsNullOrWhiteSpace(hosts)) return [Usual + ":443"];
        if (hosts.Trim().Equals("none", StringComparison.OrdinalIgnoreCase)) return [];
        return [.. hosts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(h =>
        {
            var name = h.StartsWith("*.", StringComparison.Ordinal) ? h[2..] : h;
            // A pattern needs two parts below it: '*.com' would be no firewall.
            if (Split(name) is not { } at || (name != h && !at.Host.Contains('.'))) throw new ArgumentException($"{Setting}: '{h}' isn't a server name, such as {Usual} or *.example.com.");
            return $"{(name == h ? "" : "*.")}{at.Host}:{at.Port}";
        }).Distinct()];
    }

    public static bool IsAllowed(IReadOnlyList<string> allowed, string host, int port) => allowed.Any(a =>
        a.StartsWith("*.", StringComparison.Ordinal) ? $"{host}:{port}".EndsWith(a[1..], StringComparison.OrdinalIgnoreCase) && host.Length > 0 && host[0] != '.' : a.Equals($"{host}:{port}", StringComparison.OrdinalIgnoreCase));

    /// <summary>A name with or without a port. Null when it is something else.</summary>
    internal static (string Host, int Port)? Split(string at)
    {
        var parts = at.Split(':');
        var port = 443;
        if (parts.Length > 2 || (parts.Length == 2 && (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, null, out port) || port is < 1 or > 65535))) return null;
        var host = parts[0].ToLowerInvariant();
        return host.Length is > 0 and <= 253 && host.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') && !host.StartsWith('.') && !host.EndsWith('.') && !host.Contains("..") ? (host, port) : null;
    }

    public static async Task<int> RunAsync(CancellationToken ct)
    {
        if (!GathererBuilder.InContainer) throw new InvalidOperationException("This is for the 'nuget-gate' container.");
        var allowed = Parse(Environment.GetEnvironmentVariable(Setting));
        await using var log = SeqLogs.Create("rekey-nuget-gate", new KnownSecrets(), null, () => null, part: Parts.Builder);
        log.Information("NuGet servers that can be reached: {Servers}", allowed);
        var listener = new TcpListener(IPAddress.Any, Port);
        listener.Start();
        try { await new NugetGate(allowed, log).ServeAsync(listener, ct); } catch (OperationCanceledException) { }
        listener.Stop();
        return 0;
    }

    internal async Task ServeAsync(TcpListener listener, CancellationToken ct)
    {
        while (true)
        {
            await _open.WaitAsync(ct);
            try
            {
                var client = await listener.AcceptTcpClientAsync(ct);
                _ = Task.Run(async () => { try { using (client) await OneAsync(client.GetStream(), ct); } finally { _open.Release(); } }, CancellationToken.None);
            }
            catch (SocketException) { _open.Release(); }
        }
    }

    private async Task OneAsync(NetworkStream client, CancellationToken ct)
    {
        try
        {
            using var time = CancellationTokenSource.CreateLinkedTokenSource(ct);
            time.CancelAfter(TimeSpan.FromSeconds(15));
            var asked = (await HeaderAsync(client, time.Token)).Split("\r\n")[0].Split(' ');
            if (asked is ["GET", "/", _]) { await SayAsync(client, "200 OK", ct); return; } // is it running?
            if (asked is not ["CONNECT", var target, _] || Split(target) is not { } at) { await SayAsync(client, "405 Only HTTPS", ct); return; }
            if (!IsAllowed(allowed, at.Host, at.Port))
            {
                log.Warning("refused {Server}: not in " + Setting, $"{at.Host}:{at.Port}");
                await SayAsync(client, "403 Not a NuGet server you allowed", ct);
                return;
            }
            Stream server;
            try { server = await _connect(at.Host, at.Port, time.Token); }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                log.Warning("{Server} can't be reached", $"{at.Host}:{at.Port}");
                await SayAsync(client, "502 Can't be reached", ct);
                return;
            }
            await using (server)
            {
                log.Information("connected to {Server}", $"{at.Host}:{at.Port}");
                await client.WriteAsync("HTTP/1.1 200 Connection established\r\n\r\n"u8.ToArray(), ct);
                using var both = CancellationTokenSource.CreateLinkedTokenSource(ct);
                both.CancelAfter(TimeSpan.FromMinutes(20)); // longer than a build may take
                await Task.WhenAny(client.CopyToAsync(server, both.Token), server.CopyToAsync(client, both.Token));
                both.Cancel();
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or InvalidDataException or ObjectDisposedException) { } // it hung up
    }

    /// <summary>Byte by byte, so nothing after the header is taken.</summary>
    private static async Task<string> HeaderAsync(NetworkStream client, CancellationToken ct)
    {
        var (text, one) = (new StringBuilder(), new byte[1]);
        while (text.Length < MostHeader)
        {
            if (await client.ReadAsync(one, ct) == 0) break;
            text.Append((char)one[0]);
            if (one[0] == '\n' && text.Length > 3 && text.ToString(text.Length - 4, 4) == "\r\n\r\n") return text.ToString();
        }
        throw new InvalidDataException("no request");
    }

    private static Task SayAsync(NetworkStream client, string status, CancellationToken ct) =>
        client.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), ct).AsTask();

    private static async Task<Stream> ConnectAsync(string host, int port, CancellationToken ct)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try { await socket.ConnectAsync(host, port, ct); return new NetworkStream(socket, ownsSocket: true); }
        catch { socket.Dispose(); throw; }
    }
}
