using CredRemediation.Store;

namespace CredRemediation.Tool;

/// <summary>
/// The web viewer's current link, for 'docker compose exec intake get-viewer' after 'up -d', where nobody sees what the intake prints.
/// Kept in the container's memory-backed /tmp, readable by the intake's user only, and gone when the container stops.
/// </summary>
internal static class ViewerLink
{
    public static string DefaultFile => Path.Combine(Path.GetTempPath(), "credrem-viewer-link");

    public const string DesktopHelp = "Desktop viewer in WSL (run it there, from the source folder):\n  bash scripts/desktop-wsl.sh\n  For a deployment in a folder, put CREDREM_DIR=<folder> in front.";

    /// <summary>Where to read the logs, or null when they only go to the console. </summary>
    /// <param name="passwordFile">Holds the bundled Seq's admin password, which is shown. For the terminal only, never for a log.</param>
    public static string? LogViewer(IntakeConfig cfg, string passwordFile = "/run/secrets/seq/admin_password.txt") =>
        cfg.SeqUrl is null ? null
        : cfg.SeqUrl != IntakeConfig.DockerSeqUrl ? $"Log viewer:\n  {cfg.SeqLocalUrl ?? cfg.SeqUrl}"
        : $"Log viewer (Seq):\n  {cfg.SeqLocalUrl}\n  User:     admin\n  Password: {Password(passwordFile)}";

    private static string Password(string file)
    {
        try { return File.ReadAllText(file).Trim(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return "in secrets/seq/admin_password.txt of the deployment (it can't be read from here)"; }
    }

    /// <summary>Null when the web viewer is off.</summary>
    public static void Save(string file, string? url)
    {
        File.Delete(file);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using var w = new StreamWriter(file + ".new", options);
        w.WriteLine(url ?? "off");
        w.Close();
        File.Move(file + ".new", file, overwrite: true); // never seen half written
    }

    /// <summary>Waits for an intake that is still starting. Throws when there is no link.</summary>
    public static async Task<string> ReadAsync(string file, TimeSpan wait, CancellationToken ct = default)
    {
        for (var until = DateTime.UtcNow + wait; !File.Exists(file); await Task.Delay(250, ct))
            if (DateTime.UtcNow >= until) throw new InvalidOperationException("The intake has not started its web viewer. See its log ('docker compose logs intake'). This command is for the intake container; without Docker, 'credrem serve' shows the link.");
        var link = (await File.ReadAllTextAsync(file, ct)).Trim();
        return link != "off" ? link : throw new InvalidOperationException("The web viewer is off. Set INTAKE_GUI=web (for compose in .env) and start the container again.");
    }
}
