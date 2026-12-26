using System.CommandLine;
using Avalonia;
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
        var root = new RootCommand("credrem-desktop: inspect credential findings and track rotation.") { configOpt, providerOpt, dbOpt, keyOpt };

        var exit = 0;
        root.SetAction(p =>
        {
            try
            {
                App.Viewer = OpenViewer(p.GetValue(configOpt), p.GetValue(providerOpt), p.GetValue(dbOpt), p.GetValue(keyOpt), out var title);
                App.Title = title;
            }
            catch (Exception ex) when (ex is IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or System.Data.Common.DbException)
            {
                Console.Error.WriteLine("credrem-desktop: " + ex.Message);
                exit = 2;
                return;
            }
            exit = BuildAvaloniaApp().StartWithClassicDesktopLifetime([]);
        });
        var rc = root.Parse(args).Invoke();
        return rc != 0 ? rc : exit;
    }

    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UsePlatformDetect().WithInterFont().LogToTrace();

    public static FindingsViewer OpenViewer(string? config, StoreProvider provider, string? db, string? keyFile, out string title)
    {
        config ??= Environment.GetEnvironmentVariable("CREDREM_CONFIG");
        CredentialStore store;
        if (!string.IsNullOrEmpty(config))
        {
            var (prov, target, key) = IntakeConfigHost.Resolve(Path.GetFullPath(config));
            store = CredentialStore.Open(prov, target, key, createIfMissing: false);
            title = $"Credential Remediation - {Path.GetFileName(Path.GetDirectoryName(Path.GetFullPath(config)) ?? "")}";
        }
        else
        {
            db ??= Environment.GetEnvironmentVariable("CREDREM_DB") ?? throw new ArgumentException("Pass --config <intake.json> or --db with --db-key-file.");
            if (db.StartsWith("file:", StringComparison.Ordinal)) db = File.ReadAllText(db[5..]).Trim();
            else if (db.StartsWith("env:", StringComparison.Ordinal)) db = Environment.GetEnvironmentVariable(db[4..]) ?? throw new ArgumentException($"{db[4..]} is not set.");
            var key = keyFile is not null ? File.ReadAllText(keyFile).Trim()
                : Environment.GetEnvironmentVariable("CREDREM_DB_KEY") ?? throw new ArgumentException("Pass --db-key-file or set CREDREM_DB_KEY.");
            store = CredentialStore.Open(provider, db, key, createIfMissing: false);
            title = "Credential Remediation";
        }
        return new FindingsViewer(store, m => Console.WriteLine($"{DateTime.UtcNow:O} viewer: {m}"));
    }
}
