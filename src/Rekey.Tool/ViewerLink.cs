using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// The web viewer's current link, for 'docker compose exec intake get-viewer' after 'up -d', where nobody sees what the intake prints.
/// Readable by the containers' user only: in the memory-backed /tmp, or with compose in the folder that the web viewer shares with the intake for this.
/// </summary>
internal static class ViewerLink
{
    public static string DefaultFile => Environment.GetEnvironmentVariable("REKEY_LINK_FILE") is { Length: > 0 } f ? f : Path.Combine(Path.GetTempPath(), "rekey-viewer-link");

    /// <summary>Shows this again, with a new link.</summary>
    public static string Command => GathererBuilder.Alone ? $"docker exec {Environment.MachineName} get-viewer" : ComposeCommand.GetViewer(ComposeCommand.Demo);

    public static string DesktopHelp(bool demo) => demo ? "Desktop viewer, from the source folder:\n  bash scripts/desktop-wsl.sh --demo" : """
        Desktop viewer, from the source folder:
          bash scripts/desktop-wsl.sh
          For a deployment in a folder, put REKEY_DIR=<folder> in front.
          To use the Windows program instead, see "How viewers get the findings" in docs/docker.md.
        """;

    /// <summary>Where to read the logs, or null when they only go to the console. </summary>
    /// <param name="passwordFile">Holds the password of the bundled Seq's login, which is shown. For the terminal only, never for a log.</param>
    public static string? LogViewer(IntakeConfig cfg, string passwordFile = "/run/secrets/seq/admin_password.txt") =>
        cfg.SeqUrl is null ? null
        : cfg.SeqUrl != IntakeConfig.DockerSeqUrl ? $"Log viewer:\n  {cfg.SeqLocalUrl ?? cfg.SeqUrl}"
        : $"Log viewer (Seq):\n  {SeqAddress(cfg.SeqLocalUrl, ComposeCommand.Demo)}\n  User:     {SeqKey.User}\n  Password: {Password(passwordFile)}\n  This login can only read. To change things in Seq for a while:\n    {SeqKey.AdminCommand}";

    /// <summary>Seq's sign-in counts for a whole host name, so on localhost the demo's would end the one in your own Seq.</summary>
    internal static string? SeqAddress(string? url, bool demo) => demo ? url?.Replace("//localhost:", "//127.0.0.1:") : url;

    /// <summary>How to look into the database with another program, or null when it isn't the one in Docker. Says how to get the password, and doesn't show it.</summary>
    /// <param name="address">The container's own: the database has no port on this computer.</param>
    public static string? Database(IntakeConfig cfg, string? address, string folder = "/run/secrets/postgres") =>
        !File.Exists(Path.Combine(folder, DatabaseLogin.PasswordFile)) || !DatabaseLogin.IsOwn(cfg.Provider, DatabaseTarget.Read(cfg.Database)) ? null
        : $"""
        Database (PostgreSQL), with a login that can only read:
          Address:  {address ?? "not known, because the database doesn't run"}
          Port:     5432
          Database: rekey
          User:     {DatabaseLogin.User}
          Password: this shows it:
            {ComposeCommand.Start} exec db cat /run/secrets/{DatabaseLogin.PasswordFile}
          Only WSL or Linux on this computer reaches that address, so in VS Code connect from its WSL window. It can change when the containers start again.
        """;

    /// <summary>'logs' in the window of 'rekey serve': opens Seq, and says where it is and who can sign in.</summary>
    /// <param name="secrets">The secrets folder of the deployment.</param>
    /// <param name="open">Null when browsers aren't to be opened.</param>
    public static string OpenLogs(IntakeConfig cfg, string? secrets, Action<string>? open)
    {
        var text = secrets is null ? LogViewer(cfg) : LogViewer(cfg, Path.Combine(secrets, "seq", "admin_password.txt"));
        if (text is null) return "There is no log viewer here: logs only go to this window. To send them to a Seq of yours: rekey setup --seq-url <address>.";
        var url = cfg.SeqLocalUrl ?? cfg.SeqUrl!;
        SeqLogs.CheckUrl(url); // it goes to the system to open
        open?.Invoke(url);
        return text;
    }

    private static string Password(string file)
    {
        try { return LockedFile.Read(file); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { return "in secrets/seq/admin_password.txt of the deployment (it can't be read from here)"; }
    }

    /// <summary>The link of an earlier start.</summary>
    public static void Forget(string file) { if (File.Exists(file)) File.Delete(file); File.Delete(file + ".new"); }

    /// <summary>Null when the web viewer is off.</summary>
    public static void Save(string file, string? url)
    {
        File.Delete(file + ".new");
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
            if (DateTime.UtcNow >= until) throw new InvalidOperationException($"The web viewer has not started. See its log ('{ComposeCommand.Start} logs web'). This command is for the intake container; without Docker, 'rekey serve' shows the link.");
        var link = (await File.ReadAllTextAsync(file, ct)).Trim();
        return link != "off" ? link : throw new InvalidOperationException("The web viewer is off. Set INTAKE_GUI=web (for compose in .env) and start the container again.");
    }
}
