using System.CommandLine;
using Avalonia;
using Avalonia.Dialogs;
using Rekey.Core.Logging;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>rekey-desktop: the Avalonia findings viewer. It gets everything from the API of 'rekey serve', on this computer or in Docker and WSL on it.</summary>
public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        Rekey.Core.CrashDumps.Off();
        var configOpt = new Option<string?>("--config", "-c") { Description = "A viewer config: viewers/desktop.json of a deployment, or one made with 'rekey viewer-config'. Also REKEY_VIEWER_CONFIG. Default: desktop.json beside this program." };
        var root = new RootCommand("rekey-desktop: inspect credential findings and track rotation. 'rekey serve --gui desktop' opens it with the right config.") { configOpt };

        var exit = 0;
        root.SetAction(p =>
        {
            ApiConnection connection;
            var secrets = new KnownSecrets();
            try
            {
                var config = ViewerConfig.Load(Find(p.GetValue(configOpt)));
                secrets.Add(config.Token);
                connection = new ApiConnection(config);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or ArgumentException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine("rekey-desktop: " + ex.Message);
                App.Problem = ex.Message; // started from a desktop, nobody sees the line above
                BuildAvaloniaApp().StartWithClassicDesktopLifetime([]);
                exit = 2;
                return;
            }
            using (connection)
            using (var log = ViewerLog.Create("rekey-desktop", Parts.DesktopViewer, secrets, connection))
            using (Spans.Listen(log))
            {
                App.Log = log;
                log.Audit("OpenViewer").Information("desktop viewer opened by {User} on {Computer}", Environment.UserName, Environment.MachineName);
                (App.Viewer, App.Address) = (FindingsClient.Create(connection), InContainer ? null : new Uri(connection.Address).Authority);
                exit = BuildAvaloniaApp().StartWithClassicDesktopLifetime([]);
            }
        });
        var rc = root.Parse(args).Invoke();
        return rc != 0 ? rc : exit;
    }

    private static string Find(string? given)
    {
        given ??= Environment.GetEnvironmentVariable("REKEY_VIEWER_CONFIG");
        var file = Path.GetFullPath(string.IsNullOrEmpty(given) ? Path.Combine(AppContext.BaseDirectory, "desktop.json") : given);
        if (Path.GetFileName(file) == "intake.json")
            throw new ArgumentException($"Viewers no longer open the database themselves. Use {Path.Combine(Path.GetDirectoryName(Path.GetDirectoryName(file)) ?? "", "viewers", "desktop.json")} instead, while 'rekey serve' runs.");
        return File.Exists(file) ? file : throw new FileNotFoundException($"There is no viewer config {file}. Give one with --config: 'rekey setup' makes viewers/desktop.json in its folder. Or start this viewer with 'rekey serve --gui desktop'.");
    }

    // Tooltips and menus are drawn inside the window in WSL. As windows of their own they are windows for Windows too, and when a refresh replaces what is under a resting
    // mouse, its tooltip opens anew: that could take the focus from the program someone is working in.
#pragma warning disable AVALONIA_X11_CSD // Marked experimental: try the title bar's buttons in WSL after updating Avalonia.
    public static AppBuilder BuildAvaloniaApp()
    {
        var app = AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace().With(new X11PlatformOptions { EnableDrawnDecorations = TitleBar.Own, OverlayPopups = TitleBar.Own });
        return InContainer && OperatingSystem.IsLinux() ? app.UseManagedSystemDialogs() : app; // no desktop around it whose file dialogs it could use
    }
#pragma warning restore AVALONIA_X11_CSD

    /// <summary>scripts/desktop-wsl.sh runs it in a container. Only one folder, HOME there, is shared with the computer around it.</summary>
    internal static bool InContainer => Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";
}
