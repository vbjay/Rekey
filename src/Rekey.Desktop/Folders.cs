using Avalonia.Controls;
using Avalonia.Platform.Storage;

namespace Rekey.Desktop;

/// <summary>Shows a folder in the file manager of this computer.</summary>
public static class Folders
{
    /// <summary>
    /// A container has no file manager. What starts a line with this is a request to scripts/desktop-wsl.sh, which reads this program's output: it opens the folder in
    /// Windows, or on the Linux desktop. It says that it does with <see cref="Variable"/>.
    /// </summary>
    public const string Request = "rekey-open-folder ", Variable = "REKEY_OPENS_FOLDERS";

    /// <returns>What went wrong, or null.</returns>
    public static async Task<string?> OpenAsync(TopLevel? window, string folder) => await OpenAsync(window, folder, Program.InContainer);

    public static async Task<string?> OpenAsync(TopLevel? window, string folder, bool inContainer)
    {
        if (!Directory.Exists(folder)) return $"{folder} is gone.";
        if (!inContainer) return window is not null && await window.Launcher.LaunchDirectoryInfoAsync(new DirectoryInfo(folder)) ? null : $"This computer has no program to show folders with. It is in {folder}";
        if (Environment.GetEnvironmentVariable(Variable) != "1") return $"This viewer runs in a container and can't show folders of the computer around it. It is in {folder}";
        if (folder.Any(char.IsControl) || !Within(Environment.GetEnvironmentVariable("HOME"), folder)) return $"This viewer only shares the folder {Environment.GetEnvironmentVariable("HOME")} with you. What was saved in {folder} goes away when it closes: save it there instead.";
        Console.WriteLine(Request + folder);
        return null;
    }

    /// <summary>Where a save dialog begins. In a container that is the only folder it shares (HOME there); elsewhere the system knows better (null).</summary>
    public static async Task<IStorageFolder?> StartAsync(IStorageProvider storage) =>
        Program.InContainer && Environment.GetEnvironmentVariable("HOME") is { Length: > 0 } home ? await storage.TryGetFolderFromPathAsync(home) : null;

    private static bool Within(string? home, string folder) => !string.IsNullOrEmpty(home) && (folder + "/").StartsWith(home.TrimEnd('/') + "/", StringComparison.Ordinal);
}
