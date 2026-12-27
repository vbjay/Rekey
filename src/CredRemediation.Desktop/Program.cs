using System.CommandLine;
using Avalonia;
using Avalonia.Dialogs;
using CredRemediation.Core.Logging;
using CredRemediation.Store;

namespace CredRemediation.Desktop;

/// <summary>credrem-desktop: the Avalonia findings viewer. Opens the same database as 'credrem serve' (via intake.json) or one named directly.</summary>
public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        var configOpt = new Option<string?>("--config", "-c") { Description = "intake.json of a deployment (what 'credrem serve' uses). Also CREDREM_CONFIG." };
        var providerOpt = new Option<StoreProvider>("--provider") { Description = "Database type when not using --config.", DefaultValueFactory = _ => StoreProvider.Sqlite };
        var dbOpt = new Option<string?>("--db") { Description = "Database file or connection string (file:<path> or env:<VAR> to read it from a file or variable). Also CREDREM_DB." };
        var keyOpt = new Option<string?>("--db-key-file") { Description = "File holding the database key. Also CREDREM_DB_KEY (the key itself)." };
        var credremOpt = new Option<string?>("--credrem") { Description = "The credrem program that builds gatherers, when it is not beside this one." };
        var root = new RootCommand("credrem-desktop: inspect credential findings and track rotation.") { configOpt, providerOpt, dbOpt, keyOpt, credremOpt };

        var exit = 0;
        Serilog.Core.Logger? log = null;
        root.SetAction(p =>
        {
            try
            {
                App.Viewer = OpenViewer(p.GetValue(configOpt), p.GetValue(providerOpt), p.GetValue(dbOpt), p.GetValue(keyOpt), out var title, out log);
                App.Title = title;
                if ((p.GetValue(configOpt) ?? Environment.GetEnvironmentVariable("CREDREM_CONFIG")) is { Length: > 0 } config && Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(config))) is { } deployment)
                    App.Gatherer = new GathererRequest(deployment, p.GetValue(credremOpt)).MakeAsync;
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or System.Data.Common.DbException)
            {
                Console.Error.WriteLine("credrem-desktop: " + ex.Message);
                exit = 2;
                return;
            }
            using (log)
            using (Spans.Listen(log)) exit = BuildAvaloniaApp().StartWithClassicDesktopLifetime([]); // sends the last events on the way out
        });
        var rc = root.Parse(args).Invoke();
        return rc != 0 ? rc : exit;
    }

#pragma warning disable AVALONIA_X11_CSD // Marked experimental: try the title bar's buttons in WSL after updating Avalonia.
    public static AppBuilder BuildAvaloniaApp()
    {
        var app = AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace().With(new X11PlatformOptions { EnableDrawnDecorations = TitleBar.Own });
        return InContainer && OperatingSystem.IsLinux() ? app.UseManagedSystemDialogs() : app; // no desktop around it whose file dialogs it could use
    }
#pragma warning restore AVALONIA_X11_CSD

    /// <summary>scripts/desktop-wsl.sh runs it in a container, where the keys are. Only the home folder is shared with the computer around it.</summary>
    internal static bool InContainer => Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";

    public static FindingsViewer OpenViewer(string? config, StoreProvider provider, string? db, string? keyFile, out string title, out Serilog.Core.Logger log)
    {
        config ??= Environment.GetEnvironmentVariable("CREDREM_CONFIG");
        CredentialStore store;
        string? inbox = null;
        var secrets = new KnownSecrets();
        if (!string.IsNullOrEmpty(config))
        {
            var (prov, target, key) = IntakeConfigHost.Resolve(Path.GetFullPath(config));
            store = CredentialStore.Open(prov, target, key, createIfMissing: false);
            secrets.Add(key);
            if (prov != StoreProvider.Sqlite) secrets.AddConnectionString(target);
            log = SeqLogs.ForDeployment("credrem-desktop", secrets, config);
            inbox = IntakeConfigHost.MapPath(config, IntakeConfig.Load(config).Inbox);
            title = InContainer ? "Credential Remediation" : $"Credential Remediation - {Path.GetFileName(Path.GetDirectoryName(Path.GetDirectoryName(Path.GetFullPath(config))) ?? "")}";
        }
        else
        {
            db ??= Environment.GetEnvironmentVariable("CREDREM_DB") ?? throw new ArgumentException("Pass --config <intake.json> or --db with --db-key-file.");
            db = DatabaseTarget.Read(db);
            var key = keyFile is not null ? File.ReadAllText(keyFile).Trim()
                : Environment.GetEnvironmentVariable("CREDREM_DB_KEY") ?? throw new ArgumentException("Pass --db-key-file or set CREDREM_DB_KEY.");
            store = CredentialStore.Open(provider, db, key, createIfMissing: false);
            secrets.Add(key);
            if (provider != StoreProvider.Sqlite) secrets.AddConnectionString(db);
            log = SeqLogs.Create("credrem-desktop", secrets, null, () => null);
            title = "Credential Remediation";
        }
        return new FindingsViewer(store, log.ForContext(Logs.Area, "viewer"), inbox);
    }
}
