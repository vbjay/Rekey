using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Serilog;
using Serilog.Core;
using Serilog.Debugging;
using Serilog.Events;

namespace Rekey.Store;

/// <summary>The log of the intake and the viewers: the console, plus Seq when intake.json names one. They work the same when Seq is down.</summary>
public static class SeqLogs
{
    private static readonly TimeSpan RepeatProblemAfter = TimeSpan.FromMinutes(10);

    /// <param name="url">Seq's address as seen from this program, or null for the console only.</param>
    /// <param name="readKey">Reads the API key, which may only add events. A key that can't be read leaves the console.</param>
    /// <param name="connection">For tests: answers in Seq's place, without a network.</param>
    public static Logger Create(string program, KnownSecrets secrets, string? url, Func<string?> readKey, HttpMessageHandler? connection = null,
        LogEventLevel level = LogEventLevel.Debug, LogEventLevel consoleLevel = LogEventLevel.Information, string part = Parts.Intake)
    {
        consoleLevel = Logs.ConsoleLevel(consoleLevel);
        var file = Environment.GetEnvironmentVariable(LogFile.Variable) is { Length: > 0 } f ? f : null;
        var console = Logs.Create(program, secrets, to =>
        {
            Logs.ToConsole(to, consoleLevel);
            if (file is not null) to.Sink(new LogFile(file), LogEventLevel.Information);
        }, consoleLevel, part);
        if (file is not null || string.IsNullOrWhiteSpace(url)) return console; // with a file it has no network with Seq, whatever intake.json says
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
            var handler = PrivateNetwork.CreateHandler(); // logs name hosts and accounts, so they stay on the private network too
            handler.ActivityHeadersPropagator = null; // sending logs must not be logged itself
            to.Seq(url, restrictedToMinimumLevel: level, apiKey: key, messageHandler: connection ?? handler, payloadFormatter: new WithService());
        }, level < consoleLevel ? level : consoleLevel, part);
    }

    /// <summary>Seq groups the steps of a trace by service, and calls it "unknown_service" when an entry names none. The sink has no setting for it, so the part of rekey is added here.</summary>
    private sealed class WithService : Serilog.Formatting.ITextFormatter
    {
        private readonly Serilog.Sinks.Seq.SeqCompactJsonFormatter _usual = new();

        public void Format(LogEvent e, TextWriter output)
        {
            using var text = new StringWriter();
            _usual.Format(e, text);
            var json = text.ToString();
            if (json.StartsWith('{') && e.Properties.TryGetValue(LogContext.Part, out var p) && p is ScalarValue { Value: string part })
                json = $$$"""{"@ra":{"service":{"name":{{{System.Text.Json.JsonSerializer.Serialize(part)}}}}},{{{json[1..]}}}""";
            output.Write(json);
        }
    }

    /// <summary>For a command run beside the intake: the address and key file of <paramref name="configPath"/> as seen from here.</summary>
    public static Logger ForDeployment(string program, string part, KnownSecrets secrets, string configPath)
    {
        var cfg = IntakeConfig.Load(configPath);
        return Create(program, secrets, IntakeConfigHost.InContainer ? cfg.SeqUrl : cfg.SeqLocalUrl ?? cfg.SeqUrl,
            () => cfg.SeqApiKeyFile is { } f ? LockedFile.Read(IntakeConfigHost.MapPath(configPath, f)) : null, level: cfg.LogLevel, consoleLevel: Serilog.Events.LogEventLevel.Error, part: part);
    }

    public static void CheckUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || u.UserInfo.Length > 0)
            throw new ArgumentException("The Seq address must look like http://localhost:8545, without a user name or password.");
    }
}
