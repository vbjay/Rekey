using CredRemediation.Core;

namespace CredRemediation.Tool;

/// <summary>What can be typed in the window of a running 'credrem serve'.</summary>
/// <param name="openWeb">Starts the web viewer if it isn't running, opens it, and says so.</param>
/// <param name="openDesktop">The same for the desktop viewer.</param>
internal sealed class ServeCommands(Func<Task<string>> openWeb, Func<string> openDesktop)
{
    public const string Help = """
        Commands:
          gui           open the web viewer in your browser (starts it if needed)
          gui desktop   open the desktop viewer
          ?             show this list
          Ctrl+C        stop the intake
        """;

    /// <summary>The answer to one line; null for an empty one. A viewer that can't start never stops the intake.</summary>
    public async Task<string?> AnswerAsync(string line)
    {
        var words = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(w => w.ToLowerInvariant()).ToArray();
        try
        {
            return words switch
            {
                [] => null,
                ["?"] or ["help"] => Help,
                ["gui"] or ["gui", "web"] => await openWeb(),
                ["gui", "desktop"] => openDesktop(),
                _ => $"Unknown command: {PlainText.OneLine(line.Trim())}. Type ? for the list.",
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return $"That viewer couldn't be opened: {ex.Message}"; }
    }

    /// <summary>Answers until the input ends or the intake stops. Reading a line can't be cancelled, so nothing should wait for this.</summary>
    public async Task RunAsync(TextReader input, TextWriter output, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && await Task.Run(input.ReadLine, ct) is { } line)
                if (await AnswerAsync(line) is { } answer) output.WriteLine(answer);
        }
        catch (OperationCanceledException) { }
        catch (IOException) { } // the terminal is gone; the intake goes on
    }
}
