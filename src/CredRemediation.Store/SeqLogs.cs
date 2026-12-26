using CredRemediation.Core.Logging;
using CredRemediation.Core.Transport;
using Serilog;
using Serilog.Core;
using Serilog.Debugging;
using Serilog.Events;

namespace CredRemediation.Store;

/// <summary>The log of the intake and the viewers: the console, plus Seq when intake.json names one. They work the same when Seq is down.</summary>
public static class SeqLogs
{
    private static readonly TimeSpan RepeatProblemAfter = TimeSpan.FromMinutes(10);

    /// <param name="url">Seq's address as seen from this program, or null for the console only.</param>
    /// <param name="readKey">Reads the API key, which may only add events. A key that can't be read leaves the console.</param>
    /// <param name="connection">For tests: answers in Seq's place, without a network.</param>
    public static Logger Create(string program, KnownSecrets secrets, string? url, Func<string?> readKey, HttpMessageHandler? connection = null,
        LogEventLevel level = LogEventLevel.Debug, LogEventLevel consoleLevel = LogEventLevel.Information)
    {
        consoleLevel = Logs.ConsoleLevel(consoleLevel);
        var console = Logs.Create(program, secrets, to => Logs.ToConsole(to, consoleLevel), consoleLevel);
        if (string.IsNullOrWhiteSpace(url)) return console;
        string? key;
        try
        {
            CheckUrl(url);
            key = readKey();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            console.Warning("Logs go to the console only, not to Seq: {Error}", ex.Message);
            return console;
        }
        secrets.Add(key);
        // The sink reports its own trouble here. It keeps events and retries, so saying it now and then is enough.
        var said = DateTime.MinValue;
        SelfLog.Enable(m =>
        {
            if (DateTime.UtcNow - said < RepeatProblemAfter) return;
            said = DateTime.UtcNow;
            var lines = m.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeWhile(l => !l.StartsWith("at ", StringComparison.Ordinal));
            console.Warning("Seq isn't taking logs right now; they are still shown here. {Error}", string.Join(" ", lines)); // what and why, without the stack trace
        });
        return Logs.Create(program, secrets, to =>
        {
            Logs.ToConsole(to, consoleLevel);
            to.Seq(url, restrictedToMinimumLevel: level, apiKey: key, messageHandler: connection ?? new SocketsHttpHandler
            {
                ActivityHeadersPropagator = null, // sending logs must not be logged itself
                AllowAutoRedirect = false, UseProxy = false, // as for uploads: logs name hosts and accounts, so they stay on the private network too
                ConnectCallback = (c, ct) => PrivateNetwork.ConnectAsync(c.DnsEndPoint, ct),
            });
        }, level < consoleLevel ? level : consoleLevel);
    }

    /// <summary>For a program outside Docker, such as the desktop viewer: the address and key file of <paramref name="configPath"/> as seen from here.</summary>
    public static Logger ForDeployment(string program, KnownSecrets secrets, string configPath)
    {
        var cfg = IntakeConfig.Load(configPath);
        return Create(program, secrets, cfg.SeqLocalUrl ?? cfg.SeqUrl,
            () => cfg.SeqApiKeyFile is { } f ? File.ReadAllText(IntakeConfigHost.MapPath(configPath, f)).Trim() : null, level: cfg.LogLevel, consoleLevel: cfg.ConsoleLogLevel);
    }

    public static void CheckUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || u.UserInfo.Length > 0)
            throw new ArgumentException("The Seq address must look like http://localhost:8545, without a user name or password.");
    }
}
