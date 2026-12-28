using System.Globalization;

namespace Rekey.Tool;

/// <summary>
/// One of the demo's servers: a container that sees only its own folder and runs what is put there (docker/demo-host.sh). The demo reaches it through
/// that folder, so it needs no access to Docker.
/// </summary>
/// <param name="folder">Its folder, as the demo sees it.</param>
/// <param name="inside">The same folder, as the server sees it.</param>
internal sealed class DemoHost(string name, string folder, string inside = "/srv")
{
    public string Name => name;
    public string Folder => folder;

    /// <summary>A path in its folder, as the server sees it.</summary>
    public string Inside(string path) => $"{inside}/{path}";

    /// <summary>Everything in the folder goes. The folder itself stays: the container has it mounted, and a next one can't start without it.</summary>
    public IReadOnlyList<string> Empty() => [.. Directory.GetFileSystemEntries(folder).SelectMany(e => GathererBuilder.Remove(e))];

    public void SignOfLife() => File.WriteAllText(Path.Combine(folder, "alive"), "");

    /// <summary>Ends the container, and what it is running.</summary>
    public void Stop() => File.WriteAllText(Path.Combine(folder, "stop"), "");

    /// <summary>Runs a command line there and hands on what it prints, line by line. Returns its exit code.</summary>
    public async Task<int> RunAsync(string command, Action<string> print, CancellationToken ct)
    {
        string At(string file) => Path.Combine(folder, file);
        File.Delete(At("result"));
        File.Delete(At("log"));
        await File.WriteAllTextAsync(At("job.new"), command + "\n", ct);
        File.Move(At("job.new"), At("job"), overwrite: true);

        var read = 0L;
        for (var started = DateTime.UtcNow; ; await Task.Delay(200, ct))
        {
            var done = File.Exists(At("result")); // before the log is read, so that nothing of it is missed
            if (File.Exists(At("log")))
            {
                await using var log = new FileStream(At("log"), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                log.Position = read;
                var bytes = new byte[log.Length - read];
                await log.ReadExactlyAsync(bytes, ct);
                // Only whole lines, so that no character is cut in two either.
                var whole = done ? bytes.Length : Array.LastIndexOf(bytes, (byte)'\n') + 1;
                read += whole;
                var text = System.Text.Encoding.UTF8.GetString(bytes, 0, whole);
                if (text.Length > 0) foreach (var line in text.TrimEnd('\n').Split('\n')) print(line.TrimEnd('\r'));
            }
            if (done) return int.Parse(await File.ReadAllTextAsync(At("result"), ct), CultureInfo.InvariantCulture);
            if (File.Exists(At("job")) && DateTime.UtcNow - started > TimeSpan.FromSeconds(30))
                throw new InvalidOperationException($"The demo's server {name} isn't running. Start the demo with scripts/demo.sh; 'docker compose logs {name}' may say more.");
        }
    }
}
