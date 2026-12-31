using System.CommandLine;
using System.Net;
using System.Security.Cryptography;
using Rekey.Core.Bundles;
using Rekey.Store;
using Rekey.Tool;

Rekey.Core.CrashDumps.Off();

// ------------------------------------------------------------------ shared options
var dbOpt = new Option<string>("--db", "-d")
{
    Description = "SQLite: path to the encrypted database file. SQL Server / PostgreSQL: a connection string, env:NAME to read it from an environment variable, or file:PATH to read it from a file such as a Docker secret (keeps server passwords off the command line).",
    Recursive = true,
};
var providerOpt = new Option<StoreProvider>("--provider", "-p")
{
    Description = "Database engine: Sqlite (default, SQLCipher-encrypted file), SqlServer or Postgres.",
    DefaultValueFactory = _ => StoreProvider.Sqlite,
    Recursive = true,
};
var dbKeyFileOpt = new Option<string?>("--db-key-file") { Description = $"File holding the database key. Otherwise ${Secrets.DbKeyEnv}, otherwise you are prompted.", Recursive = true };

// Without --db: the deployment in the current folder, as in Docker.
string? Here(ParseResult p) => p.GetValue(dbOpt) is null && File.Exists(Path.Combine("config", "intake.json")) ? Path.Combine("config", "intake.json") : null;

string DbTarget(ParseResult p) => p.GetValue(dbOpt) is { } db ? DatabaseTarget.Read(db)
    : Here(p) is { } config ? IntakeConfigHost.Resolve(config).Target : throw new InvalidOperationException("--db is required for this command, or run it in a deployment's folder.");

StoreProvider Provider(ParseResult p) => Here(p) is { } config ? IntakeConfig.Load(config).Provider : p.GetValue(providerOpt);

bool IsNewSqlite(ParseResult p) => Provider(p) == StoreProvider.Sqlite && !File.Exists(DbTarget(p));

CredentialStore OpenStore(ParseResult p, bool create = false)
{
    var key = Here(p) is { } config ? IntakeConfigHost.Resolve(config).Key : Secrets.Get("Database key", Secrets.DbKeyEnv, p.GetValue(dbKeyFileOpt), confirm: create && IsNewSqlite(p));
    var store = CredentialStore.Open(Provider(p), DbTarget(p), key, createIfMissing: create);
    if (GathererBuilder.InContainer && Directory.Exists("/data")) store.ProjectsFolder = "/data/projects"; // where the viewers look; the current folder is read-only there
    return store;
}

var root = new RootCommand("Rekey: find stored credentials and replace them safely. Tracks what was found on compromised systems until it is rotated.");

// ------------------------------------------------------------------ keygen (no --db needed)
var keygen = new Command("keygen", "Create the RSA key pair that gatherer bundles are encrypted to. Give the .pub.pem to rekey-scan; keep the private key here.");
var kgOut = new Option<string>("--out", "-o") { Description = "Folder for the key files.", DefaultValueFactory = _ => "." };
var kgName = new Option<string>("--name", "-n") { Description = "File name prefix.", DefaultValueFactory = _ => "rekey" };
var kgNoPw = new Option<bool>("--no-password") { Description = "Store the private key without a password (not recommended)." };
var kgPwFile = new Option<string?>("--password-file") { Description = $"File holding the private key password. Otherwise ${Secrets.PrivateKeyPasswordEnv}, otherwise you are prompted." };
var kgIfMissing = new Option<bool>("--if-missing") { Description = "Do nothing (exit 0) when the key files already exist. For automated setup." };
keygen.Options.Add(kgOut); keygen.Options.Add(kgName); keygen.Options.Add(kgNoPw); keygen.Options.Add(kgPwFile); keygen.Options.Add(kgIfMissing);
keygen.SetAction(p =>
{
    Directory.CreateDirectory(p.GetValue(kgOut)!);
    var pub = Path.Combine(p.GetValue(kgOut)!, p.GetValue(kgName) + ".pub.pem");
    var priv = Path.Combine(p.GetValue(kgOut)!, p.GetValue(kgName) + ".key.pem");
    if (File.Exists(priv))
    {
        if (p.GetValue(kgIfMissing))
        {
            Console.WriteLine($"Key pair already present. Key id: {BundleKeys.KeyId(BundleKeys.LoadPublic(File.ReadAllText(pub)))}");
            return 0;
        }
        Console.Error.WriteLine($"{priv} already exists; not overwriting.");
        return 1;
    }
    var pw = p.GetValue(kgNoPw) ? null : Secrets.Get("Private key password", Secrets.PrivateKeyPasswordEnv, p.GetValue(kgPwFile), confirm: true);
    var pair = BundleKeys.Generate(pw);
    File.WriteAllText(pub, pair.PublicKeyPem);
    File.WriteAllText(priv, pair.PrivateKeyPem);
    if (OperatingSystem.IsWindows()) FolderAccess.LockFile(priv);
    else File.SetUnixFileMode(priv, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    Console.WriteLine($"Public key:  {Path.GetFullPath(pub)}  (copy to the machines you gather from)");
    Console.WriteLine($"Private key: {Path.GetFullPath(priv)}  (keep on this workstation{(pw is null ? ", UNPROTECTED" : ", password protected")})");
    Console.WriteLine($"Key id:      {pair.KeyId}");
    return 0;
});
root.Subcommands.Add(keygen);

// Commands below all use the database.
Command DbCommand(string name, string description)
{
    var c = new Command(name, description);
    root.Subcommands.Add(c);
    return c;
}
root.Options.Add(dbOpt);
root.Options.Add(providerOpt);
root.Options.Add(dbKeyFileOpt);

string RequireDb(ParseResult p) => DbTarget(p);

// ------------------------------------------------------------------ init / reset-db-key
var init = DbCommand("init", "Create a new database, or the schema in an empty server database (you choose its key).");
var initIfMissing = new Option<bool>("--if-missing") { Description = "Do nothing (exit 0) when it exists already." };
init.Options.Add(initIfMissing);
init.SetAction(p =>
{
    var path = RequireDb(p);
    if (Provider(p) == StoreProvider.Sqlite && File.Exists(path) && p.GetValue(initIfMissing)) return 0;
    if (Provider(p) == StoreProvider.Sqlite && File.Exists(path)) { Console.Error.WriteLine($"{path} already exists."); return 1; }
    using var s = OpenStore(p, create: true);
    Console.WriteLine($"Ready: {s.DatabasePath} ({(s.Provider == StoreProvider.Sqlite ? "SQLCipher-encrypted file" : s.Provider + "; hashes of secrets encrypted by rekey")})");
    return 0;
});

var resetDbKey = DbCommand("reset-db-key", "Change the database key.");
var newKeyFile = new Option<string?>("--new-key-file") { Description = "File holding the new key. Otherwise REKEY_NEW_DB_KEY, otherwise you are prompted." };
resetDbKey.Options.Add(newKeyFile);
resetDbKey.SetAction(p =>
{
    if (p.GetValue(dbOpt) is null) throw new InvalidOperationException("--db is required for this command."); // a deployment keeps its key in a file, which would then be the old one
    var current = Secrets.Get("Current database key", Secrets.DbKeyEnv, p.GetValue(dbKeyFileOpt));
    using var s = CredentialStore.Open(p.GetValue(providerOpt), DbTarget(p), current, createIfMissing: false);
    s.ResetDbKey(current, Secrets.Get("New database key", "REKEY_NEW_DB_KEY", p.GetValue(newKeyFile), confirm: true));
    Console.WriteLine("Database key changed.");
    return 0;
});

// ------------------------------------------------------------------ project
var project = DbCommand("project", "The database holds one project at a time. Show it, or start a new one, export it, or import an exported one.");
var prName = new Option<string?>("--name", "-n") { Description = "Project name." };
var prDiscard = new Option<bool>("--discard-current") { Description = $"Don't save the current project first. Asks you to type {CredentialStore.DiscardWord}." };
var prYes = new Option<bool>("--yes") { Description = "With --discard-current: don't ask. For scripts." };
var prClearDns = new Option<bool>("--clear-dns") { Description = "Start without the current DNS suffixes and aliases." };
var prPassword = new Option<bool>("--password") { Description = "Protect the file with its own password, so it can be opened on another computer or by someone else. Prompts, or reads REKEY_PROJECT_PASSWORD." };
var prPasswordFile = new Option<string?>("--password-file") { Description = "File holding that password." };

string? ProjectPassword(ParseResult p, bool confirm) => p.GetValue(prPassword) || p.GetValue(prPasswordFile) is not null
    ? Secrets.Get("Project password", "REKEY_PROJECT_PASSWORD", p.GetValue(prPasswordFile), confirm) : null;

static string ProjectLabel(string name) => name.Length == 0 ? "(unnamed project)" : name;

void ShowProject(CredentialStore s)
{
    var sum = s.Summary();
    Console.WriteLine($"Project: {ProjectLabel(s.ProjectName)}");
    Console.WriteLine($"{s.DatabasePath}: {sum.Credentials} credential(s) ({sum.NeedsRotation} still to rotate), {sum.Hosts} host(s), {sum.Bundles} bundle(s), {sum.Groups} linked group(s).");
}

ProjectOptions? ReplaceOptions(ParseResult p, CredentialStore s)
{
    var discard = p.GetValue(prDiscard);
    if (!s.ProjectHasData) return new ProjectOptions { SaveCurrent = false };
    if (discard && !p.GetValue(prYes))
    {
        if (Console.IsInputRedirected) throw new InvalidOperationException("Discarding a project needs confirmation: run it in a terminal, or add --yes.");
        ShowProject(s);
        Console.Write($"This project will NOT be saved and can't be brought back. Type {CredentialStore.DiscardWord} to continue: ");
        if (!CredentialStore.IsDiscard(Console.ReadLine())) { Console.Error.WriteLine("Nothing was changed."); return null; }
    }
    return new ProjectOptions { SaveCurrent = !discard };
}

project.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    ShowProject(s);
    var files = s.ProjectFiles();
    if (files.Count > 0)
    {
        Console.WriteLine($"\nExported projects in {s.ProjectsFolder}:");
        Output.Table(["FILE", "SAVED", "SIZE"], files.Select(f => (IReadOnlyList<string?>)[f.Name, f.Saved.ToString("yyyy-MM-dd HH:mm"), $"{f.Size / 1024:N0} KB"]));
    }
    return 0;
});

var prNew = new Command("new", "Start an empty project. The current one is exported to the projects folder first. Keys, configuration and bundle files are not touched.") { prName, prClearDns, prDiscard, prYes };
prNew.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    if (ReplaceOptions(p, s) is not { } options) return 1;
    var r = s.NewProject(p.GetValue(prName), options with { KeepDnsSettings = !p.GetValue(prClearDns) });
    if (r.SavedTo is not null) Console.WriteLine($"Saved the previous project: {r.SavedTo}");
    Console.WriteLine($"New project: {ProjectLabel(r.Project)}");
    return 0;
});

var prOut = new Option<string?>("--out", "-o") { Description = "File to write. Default: the projects folder (beside a SQLite file, otherwise in the current folder), with the project name and time." };
var prExport = new Command("export", "Save the current project to one encrypted file, with the hashes of the secrets, not the secrets. Without a password, it can only be opened from this database.") { prOut, prPassword, prPasswordFile };
prExport.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var password = ProjectPassword(p, confirm: true);
    Console.WriteLine($"Exported: {s.ExportProject(p.GetValue(prOut), password)}");
    Console.WriteLine(password is null ? "It can only be opened from this database. To open it on another computer or send it to someone, export with --password." : "It opens with the password you gave.");
    return 0;
});

var prFile = new Argument<string>("file") { Description = "The .credproj file, or just its name when it is in the projects folder." };
var prImport = new Command("import", "Replace the current project with an exported one. The current one is exported to the projects folder first.") { prFile, prPassword, prPasswordFile, prDiscard, prYes };
prImport.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var file = p.GetValue(prFile)!;
    if (!File.Exists(file) && s.ProjectFiles().FirstOrDefault(f => f.Name.Equals(file, StringComparison.OrdinalIgnoreCase)) is { } known) file = known.Path;
    var password = ProjectPassword(p, confirm: false);
    if (ReplaceOptions(p, s) is not { } options) return 1;
    var r = s.ImportProject(file, password, options);
    if (r.SavedTo is not null) Console.WriteLine($"Saved the previous project: {r.SavedTo}");
    Console.WriteLine($"Imported: {ProjectLabel(r.Project)}, {r.Credentials} credential(s) on {r.Hosts} host(s).");
    return 0;
});

var prNewName = new Argument<string>("name") { Description = "The new name." };
var prRename = new Command("rename", "Name the current project.") { prNewName };
prRename.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    s.RenameProject(p.GetValue(prNewName));
    Console.WriteLine($"Project: {ProjectLabel(s.ProjectName)}");
    return 0;
});
foreach (var c in new[] { prNew, prExport, prImport, prRename }) project.Subcommands.Add(c);

// ------------------------------------------------------------------ ingest
var ingest = DbCommand("ingest", "Load one or more .credbundle files from rekey-scan.");
var bundlesArg = new Argument<string[]>("bundles") { Description = "Bundle files or folders containing *.credbundle.", Arity = ArgumentArity.OneOrMore };
var privKeyOpt = new Option<string?>("--private-key", "-k") { Description = "Private key PEM from 'rekey keygen' (needed for encrypted bundles)." };
var privKeyPwFile = new Option<string?>("--private-key-password-file") { Description = $"File with the private key password. Otherwise ${Secrets.PrivateKeyPasswordEnv}, otherwise you are prompted." };
var autoLinkOpt = new Option<bool>("--auto-link") { Description = "Link matches by DNS and by same secret after ingest without asking. By default they are only counted, for you to approve in a viewer." };
var noAutoLinkOpt = new Option<bool>("--no-auto-link") { Description = "Now the default; still accepted so older scripts keep working.", Hidden = true };
var expectHashOpt = new Option<string?>("--sha256") { Description = "Expected SHA-256 printed by rekey-scan (single bundle only). Ingest stops if the file differs." };
var acceptOpt = new Option<bool>("--accept") { Description = "Load bundles that would be held (not signed with a token the intake issued, or from a different computer than before) and remember their computers." };
var tokensOpt = new Option<string?>("--upload-tokens") { Description = "The intake's upload-tokens.json (config folder), to check that bundles were signed with a token it issued. Without it, signatures are not checked." };
Func<IReadOnlyList<UploadToken>>? TokensFrom(ParseResult p) => p.GetValue(tokensOpt) is not { } f ? null
    : File.Exists(f) ? () => UploadToken.Load(f) : throw new FileNotFoundException($"No upload tokens file at {f}.", f);
ingest.Arguments.Add(bundlesArg);
ingest.Options.Add(acceptOpt); ingest.Options.Add(tokensOpt);
ingest.Options.Add(privKeyOpt); ingest.Options.Add(privKeyPwFile); ingest.Options.Add(autoLinkOpt); ingest.Options.Add(noAutoLinkOpt); ingest.Options.Add(expectHashOpt);
Func<RSA> PrivateKeyLoader(ParseResult p) => () =>
{
    var keyPath = p.GetValue(privKeyOpt) ?? throw new InvalidOperationException("Bundles are encrypted; give --private-key.");
    var pem = File.ReadAllText(keyPath);
    var pw = pem.Contains("ENCRYPTED", StringComparison.Ordinal)
        ? Secrets.Get("Private key password", Secrets.PrivateKeyPasswordEnv, p.GetValue(privKeyPwFile))
        : null;
    return BundleKeys.LoadPrivate(pem, pw);
};

ingest.SetAction(async (p, ct) =>
{
    RequireDb(p);
    var files = p.GetValue(bundlesArg)!.SelectMany(x => Directory.Exists(x) ? Directory.GetFiles(x, "*.credbundle") : [x]).ToList();
    var expected = p.GetValue(expectHashOpt);
    if (expected is not null && files.Count != 1) throw new ArgumentException("--sha256 checks a single bundle; give one file.");
    using var s = OpenStore(p, create: true);
    var intake = new Intake(s, PrivateKeyLoader(p), TokensFrom(p), lookup: Arrival.LookUp);
    try
    {
        foreach (var file in files) Console.WriteLine(intake.IngestFile(file, expected, p.GetValue(acceptOpt)));
        if (await intake.MatchAsync(p.GetValue(autoLinkOpt) && !p.GetValue(noAutoLinkOpt), ct) is { } matches) Console.WriteLine(matches);
        var sum = s.Summary();
        Console.WriteLine($"Database: {sum.Credentials} credential(s), {sum.NeedsRotation} to rotate, {sum.Rotated} rotated, {sum.Hosts} host(s), {sum.Groups} linked group(s).");
        return 0;
    }
    finally
    {
        intake.Dispose();
    }
});

// ------------------------------------------------------------------ watch (long-running intake, used by docker compose)
var watch = DbCommand("watch", "Keep running: load every bundle dropped in an inbox folder, one at a time in order of arrival, then move it to processed/ or failed/.");
var inboxOpt = new Option<string>("--inbox", "-i") { Description = "Folder to watch.", Required = true };
var intervalOpt = new Option<int>("--interval") { Description = "Seconds between checks.", DefaultValueFactory = _ => 10 };
var onceOpt = new Option<bool>("--once") { Description = "Process what is there now, then exit." };
foreach (var o in new Option[] { inboxOpt, intervalOpt, onceOpt, tokensOpt, privKeyOpt, privKeyPwFile, autoLinkOpt, noAutoLinkOpt }) watch.Options.Add(o);
watch.SetAction(async (p, ct) =>
{
    RequireDb(p);
    using var s = OpenStore(p, create: true);
    var intake = new Intake(s, PrivateKeyLoader(p), TokensFrom(p), lookup: Arrival.LookUp);
    await using var log = SeqLogs.Create("rekey", new Rekey.Core.Logging.KnownSecrets(), null, () => null);
    using var spans = Rekey.Core.Logging.Spans.Listen(log);
    try
    {
        // Unlock the private key up front so a bad key or password fails at start-up, not on the first bundle.
        PrivateKeyLoader(p)().Dispose();
        await intake.WatchAsync(p.GetValue(inboxOpt)!, TimeSpan.FromSeconds(Math.Max(1, p.GetValue(intervalOpt))), p.GetValue(onceOpt),
            p.GetValue(autoLinkOpt) && !p.GetValue(noAutoLinkOpt), log, ct);
        return 0;
    }
    finally
    {
        intake.Dispose();
    }
});

// ------------------------------------------------------------------ list / show / hosts
var list = DbCommand("list", "List credentials.");
var stOpt = new Option<string?>("--status", "-s") { Description = string.Join(", ", CredentialStatus.All) + "." };
var hostOpt = new Option<string?>("--host") { Description = "Only credentials found on this machine." };
var kindOpt = new Option<string?>("--kind") { Description = "Only this kind (e.g. ConnectionStringPassword, ApiKey, MachineKeyValidationKey)." };
var groupOpt = new Option<long?>("--group", "-g") { Description = "Only this link group." };
var searchOpt = new Option<string?>("--search", "-q") { Description = "Text to match in name, server or login." };
var confidenceOpt = new Option<string?>("--confidence") { Description = "Only those at least this certain: Low, Medium or High. Medium leaves out what may only look like a password." };
foreach (var o in new Option[] { stOpt, hostOpt, kindOpt, confidenceOpt, groupOpt, searchOpt }) list.Options.Add(o);
list.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var rows = s.ListCredentials(new CredentialFilter
    {
        Status = p.GetValue(stOpt), Host = p.GetValue(hostOpt), Kind = p.GetValue(kindOpt), GroupId = p.GetValue(groupOpt), Search = p.GetValue(searchOpt), Confidence = p.GetValue(confidenceOpt),
    });
    Output.Table(["ID", "GROUP", "STATUS", "KIND", "CREDENTIAL", "MASKED", "HOSTS", "SEEN"],
        rows.Select(c => (IReadOnlyList<string?>)[c.Id.ToString(), c.GroupId?.ToString(), c.Status, c.Kind, c.DisplayName,
            c.Masked, c.Hosts, c.Occurrences.ToString()]));
    Console.WriteLine($"{rows.Count} credential(s).");
    return 0;
});

var show = DbCommand("show", "Show one credential: where it was found, its links and its status history.");
var idArg = new Argument<long>("id");
show.Arguments.Add(idArg);
show.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var c = s.GetCredential(p.GetValue(idArg));
    Console.WriteLine($"#{c.Id} {c.DisplayName}");
    Console.WriteLine($"  Kind:       {c.Kind} ({c.Confidence} confidence)");
    Console.WriteLine($"  Status:     {c.Status}{(c.StatusNote is null ? "" : " - " + c.StatusNote)}");
    if (c.EndpointHost is not null)
        Console.WriteLine($"  Endpoint:   {c.Service ?? "?"} {c.EndpointHost}{(c.EndpointInstance is null ? "" : "\\" + c.EndpointInstance)}{(c.EndpointPort is null ? "" : "," + c.EndpointPort)} login {c.EndpointLogin ?? "(none)"}");
    Console.WriteLine($"  Secret:     {c.Masked}");
    Console.WriteLine($"  Seen:       {c.FirstSeen} .. {c.LastSeen} on {c.Hosts}");
    Console.WriteLine("  Found in:");
    foreach (var f in s.FindingsFor(c.Id))
        Console.WriteLine($"    {f.Host}: {f.FilePath} [{f.Location}]{(f.LinkedFrom is null ? "" : $" (linked from {f.LinkedFrom})")}{(f.FileChanged is null ? "" : $" (file changed {f.FileChanged})")}{(f.Note is null ? "" : $"\n      note: {f.Note}")}");
    if (c.GroupId is { } g)
    {
        Console.WriteLine($"  Link group {g}:");
        foreach (var m in s.ListCredentials(new CredentialFilter { GroupId = g }).Where(m => m.Id != c.Id))
            Console.WriteLine($"    #{m.Id} {m.DisplayName} [{m.Status}]");
        foreach (var l in s.LinksFor(g).Where(l => l.CredentialId == c.Id))
            Console.WriteLine($"    linked by {l.Method}: {l.Reason}");
    }
    Console.WriteLine("  History:");
    foreach (var h in s.HistoryFor(c.Id))
        Console.WriteLine($"    {h.ChangedAt}  {h.OldStatus ?? "-"} -> {h.NewStatus}{(h.Note is null ? "" : "  " + h.Note)}");
    return 0;
});

var hosts = DbCommand("hosts", "List the machines that bundles came from.");
hosts.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    Output.Table(["ID", "MACHINE", "COMPROMISED", "FQDN", "IPS", "DNS SUFFIXES", "BUNDLES", "CREDENTIALS", "LAST GATHERED"],
        s.ListHosts().Select(h => (IReadOnlyList<string?>)[h.Id.ToString(), h.MachineName, h.VerdictText, h.Fqdn, h.IpAddresses, h.DnsSuffixes, h.Bundles.ToString(), h.Credentials.ToString(), h.LastSeen]));
    return 0;
});

var judge = DbCommand("judge-host", "Note whether hosts are compromised. That decides which of their credentials need rotation.");
var judgeHosts = new Argument<string[]>("hosts") { Description = "Machine names, as in 'rekey hosts'.", Arity = ArgumentArity.OneOrMore };
var judgeOpt = new Option<string>("--compromised", "-c") { Description = "yes, no, or unknown for not judged yet.", Required = true };
judgeOpt.AcceptOnlyFromAmong("yes", "no", "unknown");
judge.Arguments.Add(judgeHosts); judge.Options.Add(judgeOpt);
judge.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    Console.WriteLine(s.JudgeHosts(p.GetValue(judgeHosts)!, p.GetValue(judgeOpt) switch { "yes" => HostVerdict.Compromised, "no" => HostVerdict.NotCompromised, _ => null }).Text);
    return 0;
});

var hostInfo = DbCommand("host-info", "Show what the gatherer recorded about a machine: names, OS, network (like ipconfig /all), the gatherer's arguments.");
var machineArg = new Argument<string>("machine");
var allBundlesOpt = new Option<bool>("--all") { Description = "Every bundle from this machine, not just the newest." };
hostInfo.Arguments.Add(machineArg); hostInfo.Options.Add(allBundlesOpt);
hostInfo.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var bundles = s.BundlesFor(p.GetValue(machineArg)!);
    if (bundles.Count == 0) { Console.Error.WriteLine("No bundles from that machine."); return 1; }
    foreach (var b in p.GetValue(allBundlesOpt) ? bundles : bundles.Take(1))
    {
        Console.WriteLine($"# bundle {b.BundleId} gathered {b.GatheredAt}{(b.SourceFile is null ? "" : " from " + b.SourceFile)}");
        Console.WriteLine(b.Metadata is null ? "(no metadata)" :
            System.Text.Json.Nodes.JsonNode.Parse(b.Metadata)!.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
    }
    return 0;
});

// ------------------------------------------------------------------ web farms
var farm = new Command("farm", "Web farms: hosts that run the same sites, so their settings should be the same. Reports secrets that differ.");
root.Subcommands.Add(farm);
void FarmCommand(Command c, Func<CredentialStore, ParseResult, int> run)
{
    c.SetAction(p => { RequireDb(p); using var s = OpenStore(p); return run(s, p); });
    farm.Subcommands.Add(c);
}
var farmHosts = new Argument<string[]>("hosts") { Description = "Machine names, as in 'rekey hosts'.", Arity = ArgumentArity.OneOrMore };
var farmName = new Option<string?>("--name") { Description = "The farm's name. Default: the farm some of the hosts are in, or a new one." };
FarmCommand(new Command("link", "Put hosts in one web farm. A host is in one at most.") { farmHosts, farmName }, (s, p) =>
{
    var name = s.LinkHosts(p.GetValue(farmHosts)!, p.GetValue(farmName));
    var view = s.FarmViews().First(f => f.Name == name);
    Console.WriteLine($"{name}: {string.Join(", ", view.Hosts)}. {view.Differences.Count} setting(s) with different values.");
    return 0;
});
var farmOld = new Argument<string>("name") { Description = "Its present name." };
var farmNew = new Argument<string>("new-name");
FarmCommand(new Command("rename", "Give a web farm another name.") { farmOld, farmNew }, (s, p) =>
{
    Console.WriteLine($"The web farm is now called {s.RenameFarm(p.GetValue(farmOld)!, p.GetValue(farmNew))}.");
    return 0;
});
FarmCommand(new Command("unlink", "Take hosts out of their web farm.") { farmHosts }, (s, p) =>
{
    Console.WriteLine($"{s.UnlinkHosts(p.GetValue(farmHosts)!)} host(s) taken out.");
    return 0;
});
FarmCommand(new Command("list", "List the web farms, and the settings whose secret isn't the same on all of their hosts."), (s, _) =>
{
    var farms = s.FarmViews();
    if (farms.Count == 0) Console.WriteLine("There are no web farms. Make one with 'rekey farm link <host> <host>'.");
    foreach (var f in farms)
    {
        Console.WriteLine($"{f.Name}: {string.Join(", ", f.Hosts)}");
        if (f.Differences.Count == 0) Console.WriteLine("    No differences found.");
        foreach (var d in f.Differences)
        {
            Console.WriteLine($"    DIFFERENT: {d.Name}");
            if (d.Advice is not null) Console.WriteLine($"        {d.Advice}");
            foreach (var v in d.Values) Console.WriteLine($"        {v.Host}: value {v.Value}, {(v.Setting is null ? "" : v.Setting + ": ")}{(v.HasCredential ? $"#{v.CredentialId} {v.Masked} ({v.Status})" : v.Masked)} in {v.FilePath}, {d.Location}");
        }
    }
    return 0;
});

// ------------------------------------------------------------------ mark
var mark = DbCommand("mark", "Set the status of credentials. A linked group moves together unless --no-group.");
var idsArg = new Argument<long[]>("ids") { Arity = ArgumentArity.OneOrMore };
var statusOpt = new Option<string>("--status", "-s") { Description = string.Join(", ", CredentialStatus.Settable), Required = true };
var noteOpt = new Option<string?>("--note") { Description = "Why, ticket number, who rotated it..." };
var noGroupOpt = new Option<bool>("--no-group") { Description = "Change only the given ids, not their linked groups." };
mark.Arguments.Add(idsArg); mark.Options.Add(statusOpt); mark.Options.Add(noteOpt); mark.Options.Add(noGroupOpt);
mark.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var changed = s.SetStatus(p.GetValue(idsArg)!, p.GetValue(statusOpt)!, p.GetValue(noteOpt), !p.GetValue(noGroupOpt));
    Console.WriteLine($"Set {changed.Count} credential(s) to {CredentialStatus.Normalize(p.GetValue(statusOpt)!)}: {string.Join(", ", changed)}");
    return 0;
});

// ------------------------------------------------------------------ linking
var link = DbCommand("link", "Link credentials you know are the same account.");
var linkIds = new Argument<long[]>("ids") { Arity = new ArgumentArity(2, 1000) };
link.Arguments.Add(linkIds); link.Options.Add(noteOpt);
link.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var g = s.Link(p.GetValue(linkIds)!, "manual", p.GetValue(noteOpt));
    Console.WriteLine($"Linked into group {g}.");
    return 0;
});

var unlink = DbCommand("unlink", "Remove a credential from its link group.");
unlink.Arguments.Add(idArg);
unlink.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    s.Unlink(p.GetValue(idArg));
    Console.WriteLine("Unlinked.");
    return 0;
});

void PrintProposals(CredentialStore s, IReadOnlyList<LinkProposal> proposals, bool dryRun, bool different = false)
{
    var names = s.ListCredentials().ToDictionary(c => c.Id, c => c.DisplayName);
    if (proposals.Count == 0) { Console.WriteLine("No matches found."); return; }
    foreach (var pr in proposals)
    {
        var state = pr.Method == "reuse" ? "REUSE" : pr.AlreadyLinked ? "already linked" : pr.SecretsDiffer && !different ? "not linked, their secrets differ" : dryRun ? "would link" : "linked";
        Console.WriteLine($"[{state}] {pr.Reason}");
        foreach (var id in pr.CredentialIds) Console.WriteLine($"    #{id} {names.GetValueOrDefault(id)}");
    }
}

var linkDns = DbCommand("link-dns", "Link credentials that reach the same login on the same server, matching IPs, DNS names, short names and ports.");
var liveOpt = new Option<bool>("--live") { Description = "Also resolve names from this workstation (saved as 'live'). Off by default: the gathered machines' own lookups are used." };
var suffixOpt = new Option<string[]>("--dns-suffix") { Description = "Extra DNS suffix for this run (e.g. corp.example.com). Repeatable. Use 'rekey dns-suffix add' to save one.", AllowMultipleArgumentsPerToken = true };
var dryOpt = new Option<bool>("--dry-run") { Description = "Show what would be linked without changing anything." };
linkDns.Options.Add(liveOpt); linkDns.Options.Add(suffixOpt); linkDns.Options.Add(dryOpt);
var differentOpt = new Option<bool>("--different-secrets") { Description = "Also link those whose secrets differ. Look at them with --dry-run first: a computer that lies about its settings could get a new secret this way." };
linkDns.Options.Add(differentOpt);
linkDns.SetAction(async (p, ct) =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    var opts = new DnsLinkOptions
    {
        DryRun = p.GetValue(dryOpt),
        LinkDifferentSecrets = p.GetValue(differentOpt),
        ExtraSuffixes = p.GetValue(suffixOpt) ?? [],
        LiveResolver = p.GetValue(liveOpt)
            ? async (name, token) =>
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(token);
                cts.CancelAfter(TimeSpan.FromSeconds(3));
                return (await Dns.GetHostAddressesAsync(name, cts.Token)).Select(a => a.ToString()).ToList();
            }
            : null,
    };
    PrintProposals(s, await s.LinkByDnsAsync(opts, ct), opts.DryRun, opts.LinkDifferentSecrets);
    return 0;
});

var linkSecret = DbCommand("link-secret", "Link credentials with the same secret and the same login, server or setting name; report other equal values as possible reuse.");
linkSecret.Options.Add(dryOpt);
linkSecret.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    PrintProposals(s, s.LinkBySecret(p.GetValue(dryOpt)), p.GetValue(dryOpt));
    return 0;
});

var linkSetting = DbCommand("link-setting", "Link credentials found in the same setting of the same file on different hosts, in a web farm or not. Those with different secrets are only shown.");
linkSetting.Options.Add(dryOpt); linkSetting.Options.Add(differentOpt);
linkSetting.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    PrintProposals(s, s.LinkBySetting(p.GetValue(dryOpt), p.GetValue(differentOpt)), p.GetValue(dryOpt), p.GetValue(differentOpt));
    return 0;
});

var groups = DbCommand("groups", "List link groups.");
groups.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    Output.Table(["GROUP", "MEMBERS", "STATUSES", "LABEL"],
        s.ListGroups().Select(g => (IReadOnlyList<string?>)[g.GroupId.ToString(), g.Members.ToString(), g.Statuses, g.Label]));
    return 0;
});

// ------------------------------------------------------------------ dns-suffix / alias / dns
var dnsSuffix = DbCommand("dns-suffix", "Manage saved DNS suffixes used to expand short names (somesql -> somesql.corp.example.com).");
var sfxArg = new Argument<string>("suffix");
var sfxAdd = new Command("add", "Save a suffix.") { sfxArg };
sfxAdd.SetAction(p => { RequireDb(p); using var s = OpenStore(p); s.AddDnsSuffix(p.GetValue(sfxArg)!); Console.WriteLine("Saved."); return 0; });
var sfxRemove = new Command("remove", "Remove a saved suffix.") { sfxArg };
sfxRemove.SetAction(p => { RequireDb(p); using var s = OpenStore(p); Console.WriteLine(s.RemoveDnsSuffix(p.GetValue(sfxArg)!) ? "Removed." : "Not found."); return 0; });
var sfxList = new Command("list", "List saved suffixes and each host's own.");
sfxList.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    foreach (var x in s.ListDnsSuffixes()) Console.WriteLine($"{x}  (saved)");
    foreach (var h in s.ListHosts()) Console.WriteLine($"{h.DnsSuffixes}  (from {h.MachineName})");
    return 0;
});
dnsSuffix.Subcommands.Add(sfxAdd); dnsSuffix.Subcommands.Add(sfxRemove); dnsSuffix.Subcommands.Add(sfxList);

var alias = DbCommand("alias", "Manage manual name-to-IP (or name-to-name) aliases for names DNS can't answer.");
var aliasName = new Argument<string>("name");
var aliasTarget = new Argument<string>("target") { Description = "IP address, or another host name." };
var aliasAdd = new Command("add", "Add an alias.") { aliasName, aliasTarget };
aliasAdd.SetAction(p => { RequireDb(p); using var s = OpenStore(p); s.AddAlias(p.GetValue(aliasName)!, p.GetValue(aliasTarget)!); Console.WriteLine("Saved. Run 'rekey link-dns' to apply."); return 0; });
var aliasRemove = new Command("remove", "Remove all manual aliases for a name.") { aliasName };
aliasRemove.SetAction(p => { RequireDb(p); using var s = OpenStore(p); Console.WriteLine(s.RemoveAlias(p.GetValue(aliasName)!) ? "Removed." : "Not found."); return 0; });
alias.Subcommands.Add(aliasAdd); alias.Subcommands.Add(aliasRemove);

var dns = DbCommand("dns", "Show every name-to-address record: gathered on each host, live and manual.");
dns.SetAction(p =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    Output.Table(["NAME", "ADDRESS", "SOURCE", "FROM HOST", "ERROR"],
        s.ListResolutions().Select(r => (IReadOnlyList<string?>)[r.Name, r.Address, r.Source, r.Host, r.Error]));
    return 0;
});

// ------------------------------------------------------------------ export
var export = DbCommand("export", "Export credentials as CSV or as a Markdown report. Secrets are always masked.");
var exportOut = new Option<string?>("--out", "-o") { Description = "Output file. Default: standard output." };
var formatOpt = new Option<string>("--format", "-f") { Description = "csv or markdown.", DefaultValueFactory = _ => "csv" };
formatOpt.AcceptOnlyFromAmong("csv", "markdown", "md");
export.Options.Add(exportOut); export.Options.Add(stOpt); export.Options.Add(formatOpt);
export.SetAction(async (p, ct) =>
{
    RequireDb(p);
    using var s = OpenStore(p);
    if (p.GetValue(formatOpt) is "markdown" or "md")
    {
        using var viewer = new FindingsViewer(s);
        var md = await MarkdownReport.FullAsync(viewer, new CredentialFilter { Status = p.GetValue(stOpt) });
        if (p.GetValue(exportOut) is { } file) { await File.WriteAllTextAsync(file, md, ct); Console.Error.WriteLine($"Wrote {file}"); }
        else Console.Out.Write(md);
        return 0;
    }
    var rows = s.ListCredentials(new CredentialFilter { Status = p.GetValue(stOpt) });
    using var w = p.GetValue(exportOut) is { } path ? new StreamWriter(path) : new StreamWriter(Console.OpenStandardOutput());
    Output.WriteCredentialsCsv(w, rows);
    return 0;
});

// ------------------------------------------------------------------ deployment: setup / serve / gatherer-config / token
var dirOpt = new Option<string>("--dir") { Description = "Deployment folder (secrets, keys, tls, config, inbox, data).", DefaultValueFactory = _ => "." };

var setup = new Command("setup", "Create a deployment (database, keys, secrets, intake certificate and config) and a gatherer for it. Needs no options; run again, it keeps what was chosen before.");
var setupProvider = new Option<StoreProvider?>("--provider", "-p") { Description = "Sqlite (default), Postgres (default with --mode docker, which then runs it too) or SqlServer." };
var sqlConnFile = new Option<string?>("--sqlserver-connection-file") { Description = "File holding the SQL Server connection string (Provider SqlServer)." };
var pgConnFile = new Option<string?>("--postgres-connection-file") { Description = "File holding a connection string to an existing PostgreSQL server (Provider Postgres), instead of the bundled container." };
var hostOpt2 = new Option<string[]>("--public-host") { Description = "Name or IP gatherers will use to reach the intake (repeatable). Goes in the TLS certificate. Default: this computer's name.", AllowMultipleArgumentsPerToken = true };
var portOpt = new Option<int?>("--port") { Description = "Intake HTTPS port. Default: 8443, or the next one that works on this computer; 8543 with --mode docker." };
var setupGuiPort = new Option<int?>("--gui-port") { Description = "Web viewer port. Default: 8444, or 8544 with --mode docker; the next one if the intake has it." };
var seqPortOpt = new Option<int?>("--seq-port") { Description = "With --mode docker: port of the bundled Seq log viewer. Default: 8545, or the next free one of the three." };
var apiPortOpt = new Option<int?>("--api-port") { Description = "Port of the API that the viewers use, on this computer only. Default: 8445, or 8546 with --mode docker; the next one if another part has it." };
var noSeqOpt = new Option<bool>("--no-seq") { Description = "Don't run Seq; logs go to the console only." };
var seqUrlOpt = new Option<string?>("--seq-url") { Description = "Send logs to a Seq you already have on your private network, instead of the bundled one." };
var seqKeyOpt = new Option<string?>("--seq-api-key-file") { Description = "File holding an API key for --seq-url. It only needs permission to ingest." };
var noTimeOpt = new Option<bool>("--no-timestamp") { Description = "Don't use the public time servers (DigiCert, GlobalSign, Sectigo) that confirm when bundles were made. They get hashes only. For your own time server: 'rekey timestamp --url'." };
var modeOpt = new Option<string?>("--mode") { Description = "local (default: paths on this machine, for 'rekey serve') or docker (paths for docker compose)." };
var setupDir = new Option<string?>("--dir") { Description = "Deployment folder. Default: the current folder if it is empty or already a deployment, otherwise 'rekey' in it." };
var noGathererOpt = new Option<bool>("--no-gatherer") { Description = "Don't make the default gatherer." };
var sourceOpt = new Option<string?>("--source") { Description = "Folder with the rekey source code, needed to build a gatherer. Default: where this rekey was built." };
var setupSuffix = new Option<string[]>("--dns-suffix") { Description = "DNS suffix gatherers should try for short server names (repeatable).", AllowMultipleArgumentsPerToken = true };
var forceOpt = new Option<bool>("--force") { Description = "Rewrite the certificate, compose file and generated secrets. Never replaces db_key, key_password or the key pair." };
foreach (var o in new Option[] { setupDir, setupProvider, sqlConnFile, pgConnFile, hostOpt2, portOpt, setupGuiPort, modeOpt, setupSuffix, forceOpt, noGathererOpt, sourceOpt, seqPortOpt, noSeqOpt, seqUrlOpt, seqKeyOpt, noTimeOpt, apiPortOpt }) setup.Options.Add(o);
setup.SetAction(p =>
{
    var dir = p.GetValue(setupDir) ?? SetupDefaults.Folder(Environment.CurrentDirectory);
    var before = SetupDefaults.Before(new Deployment(dir));
    var hosts = p.GetValue(hostOpt2) ?? [];
    var options = SetupDefaults.Options(dir, before, p.GetValue(setupProvider), p.GetValue(sqlConnFile), hosts, p.GetValue(portOpt), p.GetValue(modeOpt), p.GetValue(setupSuffix) ?? [],
        p.GetValue(forceOpt), p.GetValue(pgConnFile), guiPort: p.GetValue(setupGuiPort),
        seqPort: p.GetValue(seqPortOpt), noSeq: p.GetValue(noSeqOpt), seqUrl: p.GetValue(seqUrlOpt), seqKeyFile: p.GetValue(seqKeyOpt), noTimestamp: p.GetValue(noTimeOpt), apiPort: p.GetValue(apiPortOpt));
    return SetupDefaults.Run(options, before, hosts.Length > 0, p.GetValue(noGathererOpt), p.GetValue(sourceOpt));
});
root.Subcommands.Add(setup);

var serve = new Command("serve", "Run the intake: HTTPS upload endpoint for gatherers, plus ingesting everything that lands in the inbox.");
var serveConfig = new Option<string>("--config") { Description = "intake.json written by 'rekey setup'.", Required = true };
var guiOpt = new Option<string?>("--gui")
{
    Description = "Also start a findings viewer: web (Blazor in your browser; the default for a bare --gui), desktop (Avalonia app) or none. Overrides 'gui' in intake.json.",
    Arity = ArgumentArity.ZeroOrOne,
};
guiOpt.AcceptOnlyFromAmong("web", "desktop", "none");
var guiPortOpt = new Option<int?>("--gui-port") { Description = "Web viewer port (default 8444, or guiPort in intake.json)." };
var guiBindOpt = new Option<string?>("--gui-bind") { Description = "Web viewer address (default 127.0.0.1). Anything else gets HTTPS with the intake certificate." };
var noBrowserOpt = new Option<bool>("--no-browser") { Description = "Print the web viewer link without opening a browser." };
var desktopPathOpt = new Option<string?>("--desktop-path") { Description = "Path to rekey-desktop when it is not next to rekey. Also REKEY_DESKTOP." };
var serveApiPort = new Option<int?>("--api-port") { Description = "Port of the API for the viewers, on this computer only (default 8445, or apiPort in intake.json)." };
var noUploadsOpt = new Option<bool>("--no-uploads") { Description = "Only load what is in the inbox. For Docker, where 'rekey receive' takes the uploads in its own container. Goes with --no-api." };
var noApiOpt = new Option<bool>("--no-api") { Description = "Without the API: no viewer can be used. For Docker, where 'rekey api' runs in its own container." };
foreach (var o in new Option[] { serveApiPort, noApiOpt, noUploadsOpt, serveConfig, guiOpt, guiPortOpt, guiBindOpt, noBrowserOpt, desktopPathOpt }) serve.Options.Add(o);
serve.SetAction(async (p, ct) =>
{
    var configPath = Path.GetFullPath(p.GetValue(serveConfig)!);
    var cfg = IntakeConfig.Load(configPath);
    var deployment = new Deployment(Path.GetDirectoryName(Path.GetDirectoryName(configPath)) ?? ".");
    if (File.Exists(deployment.Info) && Setup.OpenFolders(deployment) is { Count: > 0 } open)
    {
        Console.Error.WriteLine($"WARNING: other accounts on this computer can open {open.Count} of this deployment's folders and key files, for example {open[0]}.");
        Console.Error.WriteLine($"  Fix it from an administrator terminal: rekey protect --dir \"{deployment.Dir}\"");
    }
    // A bare --gui means web; no --gui means whatever intake.json says.
    var guiResult = p.GetResult(guiOpt);
    var gui = guiResult is null ? cfg.Gui : p.GetValue(guiOpt) ?? "web";
    cfg = cfg with { GuiPort = p.GetValue(guiPortOpt) ?? cfg.GuiPort, GuiBind = p.GetValue(guiBindOpt) ?? cfg.GuiBind, ApiPort = p.GetValue(serveApiPort) ?? cfg.ApiPort };
    string OpenDesktop()
    {
        var exe = DesktopLauncher.Find(p.GetValue(desktopPathOpt));
        if (exe is null) return "rekey-desktop not found. Build src/Rekey.Desktop (or scripts/publish) or start with --desktop-path.";
        if (!File.Exists(deployment.Info)) return "The desktop viewer needs a config from this deployment, and " + deployment.Dir + " is not a rekey setup folder.";
        DesktopLauncher.Start(exe, Viewers.FileOf(deployment, Viewers.Desktop)); // made or brought up to date when the API started
        return $"Opened the desktop viewer ({exe}).";
    }
    Action? onReady = gui == "desktop" ? () => Console.WriteLine(OpenDesktop()) : null;
    return await IntakeServer.RunAsync(cfg, f => LockedFile.Read(f), ct, onReady, webGui: gui == "web", openBrowser: !p.GetValue(noBrowserOpt), deployment: File.Exists(deployment.Info) ? deployment : null, OpenDesktop, withApi: !p.GetValue(noApiOpt), withUploads: !p.GetValue(noUploadsOpt));
});
root.Subcommands.Add(serve);

var receive = new Command("receive", "Run only the part that takes uploads: it checks them and puts them in the inbox, and can't open them. 'rekey serve' includes it; Docker runs it in its own container.");
var receiveConfig = new Option<string>("--config") { Description = "intake.json written by 'rekey setup'.", Required = true };
receive.Options.Add(receiveConfig);
receive.SetAction((p, ct) => IntakeServer.RunReceiverAsync(IntakeConfig.Load(Path.GetFullPath(p.GetValue(receiveConfig)!)), f => LockedFile.Read(f), ct));
root.Subcommands.Add(receive);

var api = new Command("api", "Run only the API that the viewers use. 'rekey serve' includes it; Docker runs it in its own container.");
var apiConfig = new Option<string>("--config") { Description = "intake.json written by 'rekey setup'.", Required = true };
var apiBind = new Option<string>("--bind") { Description = "Address to listen on. Anything but 127.0.0.1 only in a container.", DefaultValueFactory = _ => "127.0.0.1" };
api.Options.Add(apiConfig); api.Options.Add(apiBind);
api.SetAction((p, ct) =>
{
    var file = Path.GetFullPath(p.GetValue(apiConfig)!);
    return IntakeServer.RunApiAsync(IntakeConfig.Load(file), System.Net.IPAddress.Parse(p.GetValue(apiBind)!), Setup.Existing(Path.GetDirectoryName(Path.GetDirectoryName(file)) ?? "."), f => LockedFile.Read(f), ct);
});
root.Subcommands.Add(api);

var webOnly = new Command("web", "Run only the web viewer, for an API that is already running. 'rekey serve --gui' does both.");
var webConfig = new Option<string>("--config") { Description = "A viewer config: viewers/<name>.json, or one from 'rekey viewer-config'.", Required = true };
var webBind = new Option<string>("--bind") { Description = "Address to listen on. Anything but 127.0.0.1 only in a container.", DefaultValueFactory = _ => "127.0.0.1" };
var webPort = new Option<int>("--port") { Description = "Port in the browser.", DefaultValueFactory = _ => IntakeConfig.DefaultGuiPort };
var webOn = new Option<string>("--gui") { Description = "none: stay off (INTAKE_GUI=none in Docker).", DefaultValueFactory = _ => "web", Hidden = true };
foreach (var o in new Option[] { webConfig, webBind, webPort, webOn, noBrowserOpt }) webOnly.Options.Add(o);
webOnly.SetAction((p, ct) => IntakeServer.RunWebAsync(ViewerConfig.Load(p.GetValue(webConfig)!), System.Net.IPAddress.Parse(p.GetValue(webBind)!), p.GetValue(webPort), p.GetValue(webOn) == "web", !p.GetValue(noBrowserOpt), ct));
root.Subcommands.Add(webOnly);

var apiHelp = new Command("api-help", "Used by docker-up.sh --interactive: the page about the API. With 'rekey serve', type 'api help' in its window.") { Hidden = true };
foreach (var o in new Option[] { webConfig, webBind, webPort }) apiHelp.Options.Add(o);
apiHelp.SetAction((p, ct) => ApiHelp.RunAsync(ViewerConfig.Load(p.GetValue(webConfig)!), System.Net.IPAddress.Parse(p.GetValue(webBind)!), p.GetValue(webPort), ct));
root.Subcommands.Add(apiHelp);

var viewerConfig = new Command("viewer-config", "Make a config for one more viewer: the API's address, its certificate and a new API token. With it a viewer opens every finding.") { dirOpt };
var vcName = new Option<string>("--name", "-n") { Description = "Label for this config and its token: a person or computer.", Required = true };
var vcOut = new Option<string?>("--out", "-o") { Description = "Output file, or - to show it. Default: viewers/<name>.json in the deployment." };
var vcReadOnly = new Option<bool>("--read-only") { Description = "This viewer can look, but change nothing: no status, links, projects, gatherers or remediation scripts." };
var vcDays = new Option<int>("--days") { Description = "Days until it stops working; 0 for never.", DefaultValueFactory = _ => Viewers.DefaultDays };
foreach (var o in new Option[] { vcName, vcOut, vcReadOnly, vcDays }) viewerConfig.Options.Add(o);
viewerConfig.SetAction(p => Viewers.Add(p.GetValue(dirOpt)!, p.GetValue(vcName)!, p.GetValue(vcOut), p.GetValue(vcReadOnly), p.GetValue(vcDays)));
root.Subcommands.Add(viewerConfig);

var getViewer = new Command("get-viewer", "In the intake container: show the web viewer's current link, the log viewer, how to look into the database, and how to run the desktop viewer in WSL (docker compose exec intake get-viewer).");
getViewer.SetAction(async (_, ct) =>
{
    var rc = 0;
    var compose = GathererBuilder.InContainer && !GathererBuilder.Alone;
    if (compose) Console.WriteLine(ComposeCommand.Whose(ComposeCommand.Demo));
    try { Console.WriteLine("Web viewer:\n  " + await ViewerLink.ReadAsync(ViewerLink.DefaultFile, TimeSpan.FromMinutes(GathererBuilder.InContainer ? 3 : 0.5), ct)
        + $"\n  This link works once, for a few minutes. For a new one, run this again:\n    {ViewerLink.Command}"); } // the first start with 'docker run' builds a gatherer first
    catch (InvalidOperationException ex) { Console.Error.WriteLine("error: " + ex.Message); rc = 1; }
    if (File.Exists("/config/intake.json"))
    {
        var cfg = IntakeConfig.Load("/config/intake.json");
        if (ViewerLink.LogViewer(cfg) is { } logs) Console.WriteLine(logs);
        string? address = null;
        try { address = (await System.Net.Dns.GetHostAddressesAsync(IntakeConfig.DockerDatabaseHost, ct)).FirstOrDefault()?.ToString(); }
        catch (System.Net.Sockets.SocketException) { }
        if (ViewerLink.Database(cfg, address) is { } database) Console.WriteLine(database);
    }
    if (compose) Console.WriteLine(ViewerLink.DesktopHelp(ComposeCommand.Demo) + "\n" + ComposeCommand.Other(ComposeCommand.Demo));
    return rc;
});
root.Subcommands.Add(getViewer);

var seqKey = new Command("seq-key", "Used by docker compose: gives the bundled Seq the API key that setup made, and makes its login read-only.") { Hidden = true };
var seqConfig = new Option<string>("--config") { Description = "intake.json.", DefaultValueFactory = _ => "/config/intake.json" };
var seqPassword = new Option<string>("--password-file") { Description = "File holding the password of Seq's login.", DefaultValueFactory = _ => "/run/secrets/seq/admin_password.txt" };
var seqManagement = new Option<string>("--management-key-file") { Description = "File holding the key that manages Seq.", DefaultValueFactory = _ => SeqKey.ManagementKeyFile };
var seqLogin = new Option<string>("--login") { Description = "What Seq's login may do: read-only, or admin until the next start.", DefaultValueFactory = _ => "read-only" };
seqLogin.AcceptOnlyFromAmong("read-only", "admin");
seqKey.Options.Add(seqConfig);
seqKey.Options.Add(seqPassword);
seqKey.Options.Add(seqManagement);
seqKey.Options.Add(seqLogin);
seqKey.SetAction((p, ct) => SeqKey.RunAsync(p.GetValue(seqConfig)!, p.GetValue(seqPassword)!, p.GetValue(seqManagement)!, p.GetValue(seqLogin) == "admin", ct));
root.Subcommands.Add(seqKey);

var lockKeys = new Command("lock", "Used by docker compose: locks every key of the deployment, each with an encryption key of its own, made from this computer's unlock key.") { Hidden = true };
var lockFirst = new Option<bool>("--new") { Description = "Also when nothing is locked yet." };
var lockOwnDb = new Option<bool>("--own-database") { Description = "Fail when the deployment uses another database than the one in Docker." };
lockKeys.Options.Add(dirOpt); lockKeys.Options.Add(lockFirst); lockKeys.Options.Add(lockOwnDb);
lockKeys.SetAction(p =>
{
    var d = Setup.Existing(p.GetValue(dirOpt)!);
    var (changed, locked) = LockedFile.Lock([.. d.KeyFiles], p.GetValue(lockFirst));
    if (p.GetValue(lockOwnDb) && !DatabaseLogin.IsOwn(IntakeConfig.Load(d.IntakeConfig).Provider, LockedFile.Read(d.Secret("db_connection"))))
        throw new InvalidOperationException("This deployment was set up with another database than the bundled PostgreSQL.");
    if (locked) Console.WriteLine(changed > 0 ? "The keys are now locked to this computer." : "The keys are locked, and this computer can open them.");
    return 0;
});
root.Subcommands.Add(lockKeys);

var openFor = new Command("open-keys", "Used by docker compose: writes the keys that PostgreSQL, Seq and Vector need into memory, since those programs can't open a locked file.") { Hidden = true };
openFor.SetAction(_ => { OpenKeys.Run(); return 0; });
root.Subcommands.Add(openFor);

var gcfg = new Command("gatherer-config", "Make a gatherer.json: public key, intake URL, pinned intake certificate and a new upload-only token.");
var gName = new Option<string>("--name", "-n") { Description = "Label for this config and its token (engagement, batch, site...).", DefaultValueFactory = _ => "default" };
var gUrl = new Option<string?>("--url") { Description = "Intake address gatherers use, e.g. https://intake.example.com:8443. Default: first --public-host from setup." };
var gOut = new Option<string?>("--out", "-o") { Description = "Output file. Default: gatherers/<name>.json in the deployment." };
var gOffline = new Option<bool>("--offline") { Description = "No intake upload: config holds only the public key (bundles are carried by hand)." };
foreach (var o in new Option[] { dirOpt, gName, gUrl, gOut, gOffline }) gcfg.Options.Add(o);
gcfg.SetAction(p => Setup.GathererConfigCommand(p.GetValue(dirOpt)!, p.GetValue(gName)!, p.GetValue(gUrl), p.GetValue(gOut), p.GetValue(gOffline)));
root.Subcommands.Add(gcfg);

var build = new Command("build-gatherer", "Build a rekey-scan with a config inside: copy that one file to a server and run it. Needs the .NET SDK and the source code.") { dirOpt };
var buildName = new Option<string>("--name", "-n") { Description = "Name given to 'rekey gatherer-config'.", DefaultValueFactory = _ => SetupDefaults.GathererName };
var buildRuntime = new Option<string?>("--runtime") { Description = "System it is for, such as win-x64 or linux-x64. Default: this one (win-x64 in a container)." };
var buildOut = new Option<string?>("--out", "-o") { Description = "Folder for the program. Default: gatherers/<name> in the deployment." };
var buildCurrent = new Option<bool>("--current") { Description = "First make the config, or bring it up to date with the intake's present address, certificate and time server (what 'Get gatherer' in the viewers does)." };
var buildHost = new Option<string?>("--host") { Description = "Name or IP address gatherers use to reach this computer, instead of localhost for example. Implies --current. It is remembered for later gatherers." };
foreach (var o in new Option[] { buildName, buildHost, buildRuntime, buildOut, sourceOpt, buildCurrent }) build.Options.Add(o);
build.SetAction(p =>
{
    var (d, name) = (new Deployment(p.GetValue(dirOpt)!), p.GetValue(buildName)!);
    if (p.GetValue(buildCurrent) || p.GetValue(buildHost) is not null)
    {
        if (p.GetValue(buildOut) is not null) throw new ArgumentException("--out can't be used with --current or --host.");
        var known = File.Exists(d.Info);
        var made = new GathererMaker(known ? d : null, known ? IntakeConfig.Load(d.IntakeConfig) : null, known ? File.ReadAllText(d.CertificateHash).Trim() : null).Make(name, p.GetValue(sourceOpt), p.GetValue(buildRuntime), p.GetValue(buildHost), known ? Setup.SavedFolders(d) : null);
        if (made.File is null) throw new InvalidOperationException(made.Message);
        Console.WriteLine(made.Message);
        return 0;
    }
    if (File.Exists(d.Info)) Setup.UpdateFolders(d, name);
    return GathererBuilder.Build(d, name, p.GetValue(sourceOpt), p.GetValue(buildRuntime), p.GetValue(buildOut)) is { } problem ? throw new InvalidOperationException($"No gatherer was built: {problem}") : 0;
});
root.Subcommands.Add(build);

var builder = new Command("builder", "Used by docker-compose.yml: compiles gatherers for the API.") { Hidden = true };
var builderConfig = new Option<string>("--config") { Description = "intake.json, for where the logs go.", DefaultValueFactory = _ => "/config/intake.json" };
builder.Options.Add(builderConfig);
builder.SetAction((p, ct) => BuilderService.RunAsync(IntakeConfig.Load(p.GetValue(builderConfig)!), Environment.GetEnvironmentVariable("REKEY_SOURCE") ?? "", f => LockedFile.Read(f), ct));
root.Subcommands.Add(builder);

var analyzerBuilder = new Command("analyzer-builder", "Used by docker-compose.yml: tests and builds analyzers of your own for the API.") { Hidden = true };
analyzerBuilder.SetAction((_, ct) => AnalyzerBuilder.RunAsync(ct));
root.Subcommands.Add(analyzerBuilder);
var cloudArg = new Argument<string>("cloud") { Description = "azure or aws." };
var vaultLookup = new Command("vault-lookup", "Used by docker-compose.yml: looks up names, versions and dates in vaults for the API.") { Hidden = true };
vaultLookup.Arguments.Add(cloudArg);
var listOf = new Option<string?>("--list") { Description = "Used by scripts/demo.sh: shows the names of the secrets in this vault or region, and stops." };
vaultLookup.Options.Add(listOf);
vaultLookup.SetAction((p, ct) => p.GetValue(listOf) is { } where ? VaultService.ListAsync(p.GetValue(cloudArg)!, where, ct) : VaultService.RunAsync(p.GetValue(cloudArg)!, ct));
root.Subcommands.Add(vaultLookup);
var feedHosts = new Option<bool>("--hosts") { Description = "Show only the servers." };
var nugetFeeds = new Command("nuget-feeds", "Used by scripts/nuget-feeds.sh: reads a NuGet.Config from the input and shows one with only its feeds.") { Hidden = true };
nugetFeeds.Options.Add(feedHosts);
nugetFeeds.SetAction(p =>
{
    using var input = Console.OpenStandardInput();
    var feeds = NugetFeeds.Read(input);
    if (p.GetValue(feedHosts)) { Console.WriteLine(feeds.Hosts); return; }
    Console.Write(feeds.Config);
    foreach (var n in feeds.Notes) Console.Error.WriteLine("  " + n);
});
root.Subcommands.Add(nugetFeeds);

var setupGatherer = new Command("setup-gatherer", "Used by docker-compose.yml: the last step of setup, which has the builder make the default gatherer.") { dirOpt };
setupGatherer.Hidden = true;
setupGatherer.SetAction(p => BuilderService.BuildFirst(Setup.Existing(p.GetValue(dirOpt)!)));
root.Subcommands.Add(setupGatherer);

var analyzers = new Command("analyzers", "Choose the analyzers built into rekey-scan: add some from a project, a NuGet package or a DLL, or leave out ones it comes with. For the next gatherer that is built.");
var anFrom = new Argument<string[]>("from") { Description = "A project in src/Analyzers/3rdParty, by name; a folder with a project; a NuGet package, with --version; DLL files, with the DLLs they need; or one of rekey-scan's own packs to put back.", Arity = ArgumentArity.ZeroOrMore };
var anAll = new Option<bool>("--all") { Description = "Add every project in src/Analyzers/3rdParty. With Docker the 'analyzers' container builds them: scripts/docker-up.sh --analyzers starts it." };
var anVersion = new Option<string?>("--version") { Description = "The exact version of the NuGet package." };
var anAdd = new Command("add", "Add a pack. Its code will run inside rekey-scan, on every server you scan, and sees the files it reads: add only what you trust.") { dirOpt, anFrom, anVersion, anAll };
anAdd.SetAction(p =>
{
    var (packs, from, version) = (new AnalyzerPacks(Setup.Existing(p.GetValue(dirOpt)!)), p.GetValue(anFrom)!, p.GetValue(anVersion));
    if (p.GetValue(anAll) == (from.Length > 0) || (p.GetValue(anAll) && version is not null)) throw new ArgumentException("Give what to add, or only --all.");
    void Show(IReadOnlyList<AnalyzerPack> added) { foreach (var a in added) Console.WriteLine($"Added {a.Name}: {(a.Analyzers.Count > 0 ? string.Join(", ", a.Analyzers) : "no analyzers, used by the others")}"); }
    if (p.GetValue(anAll)) Show(packs.AddAll());
    else if (version is not null)
    {
        if (from.Length != 1) throw new ArgumentException("Give one package name with --version.");
        Show(packs.AddPackage(from[0], version));
    }
    else if (from is [var own] && packs.PutBack(own)) Console.WriteLine($"{own} is built in again.");
    else
    {
        if (from.All(File.Exists)) Show(packs.AddDlls(from));
        else foreach (var f in from) Show(Directory.Exists(f) ? packs.AddProjectIn(f) : packs.AddProject(f));
    }
    foreach (var x in packs.Overview().Where(x => x.State != ExtraAnalyzersState.Available && x.Missing.Count > 0)) Console.WriteLine($"{x.Name} also needs {string.Join(", ", x.Missing)}. Add it too.");
    Console.WriteLine("Build the gatherers again to use it: rekey build-gatherer");
    return 0;
});
var anList = new Command("list", "List the packs that go into rekey-scan.") { dirOpt };
anList.SetAction(p =>
{
    var packs = new AnalyzerPacks(Setup.Existing(p.GetValue(dirOpt)!));
    var added = packs.List();
    foreach (var own in AnalyzerPacks.Own) Console.WriteLine($"{own}  {(added.Any(a => a.LeftOut && a.Name == own) ? "left out" : "comes with rekey-scan")}");
    foreach (var a in added.Where(a => !a.LeftOut)) Console.WriteLine($"{a.Name}  {(a.Version is { } v ? $"NuGet package {v}" : a.Project is not null ? "built from source" : "DLL")}, SHA-256 {a.Sha256}  {string.Join(", ", a.Analyzers)}");
    foreach (var x in packs.Overview().Where(x => x.CanAdd || x.Missing.Count > 0)) Console.WriteLine($"  {x.Text}");
    return 0;
});
var anName = new Argument<string>("name");
var anRemove = new Command("remove", "Remove an added pack, or leave out one rekey-scan comes with. Gatherers built before keep it.") { dirOpt, anName };
anRemove.SetAction(p => { new AnalyzerPacks(Setup.Existing(p.GetValue(dirOpt)!)).Remove(p.GetValue(anName)!); Console.WriteLine("Removed. Build the gatherers again."); return 0; });
foreach (var c in new[] { anAdd, anList, anRemove }) analyzers.Subcommands.Add(c);
root.Subcommands.Add(analyzers);

var signConfig = new Command("sign-config", "Sign a gatherer config so it can be built into rekey-scan. 'rekey build-gatherer' does this for you.") { dirOpt };
var signName = new Option<string>("--name", "-n") { Description = "Name given to 'rekey gatherer-config'.", Required = true };
signConfig.Options.Add(signName);
signConfig.SetAction(p => Setup.SignConfig(p.GetValue(dirOpt)!, p.GetValue(signName)!));
root.Subcommands.Add(signConfig);

var protect = new Command("protect", "Windows: let only you, Administrators and SYSTEM open a deployment's keys, secrets and data. 'rekey setup' already does this for new ones.") { dirOpt };
var allowOpt = new Option<string[]>("--allow") { Description = "Another account that needs access, such as the one that runs the intake (DOMAIN\\name). Repeatable." };
protect.Options.Add(allowOpt);
protect.SetAction(p => Setup.Protect(p.GetValue(dirOpt)!, p.GetValue(allowOpt) ?? []));
root.Subcommands.Add(protect);

var accept = new Command("accept", "Load a bundle the intake held: not signed with a token it issued, or from a computer that doesn't match the one seen before under that name.") { dirOpt };
var acceptArg = new Argument<string>("bundle") { Description = "Bundle id from the intake's message, or the bundle file." };
accept.Arguments.Add(acceptArg);
accept.SetAction(p => Setup.Accept(p.GetValue(dirOpt)!, p.GetValue(acceptArg)!));
root.Subcommands.Add(accept);

hosts.Description = "List the machines that bundles came from (needs --db), or manage the ones that may send bundles.";
var hostNames = new Argument<string[]>("host") { Description = "Short name (web01, in any domain) or full name (web01.corp.example.com). Several at once are fine.", Arity = ArgumentArity.ZeroOrMore };
var hostFile = new Option<string[]>("--file", "-f") { Description = "Text file with host names, one per line; # starts a comment. '-' reads them from standard input. Repeatable." };
var hostsAdd = new Command("add", "Allow bundles from these hosts. Bundles from other computers are held, so with an empty list all of them are.") { hostNames, hostFile, dirOpt };
hostsAdd.SetAction(p => Setup.AllowHosts(p.GetValue(dirOpt)!, p.GetValue(hostNames) ?? [], p.GetValue(hostFile) ?? []));
var gone = new Argument<string[]>("host") { Arity = ArgumentArity.OneOrMore };
var hostsRemove = new Command("remove", "Take hosts off the list. Their findings stay, and their next bundles are held.") { gone, dirOpt };
hostsRemove.SetAction(p => Setup.DisallowHosts(p.GetValue(dirOpt)!, p.GetValue(gone)!));
var hostsAllowed = new Command("allowed", "Show which allowed hosts have reported and which are still missing.") { dirOpt };
hostsAllowed.SetAction(p => Setup.ShowAllowedHosts(p.GetValue(dirOpt)!));
hosts.Subcommands.Add(hostsAdd); hosts.Subcommands.Add(hostsRemove); hosts.Subcommands.Add(hostsAllowed);

var folders = new Command("folders", "Folders of your own that gatherers scan besides the usual places. They go into every gatherer built afterwards.");
var folderNames = new Argument<string[]>("folder") { Description = @"Full path, such as 'C:\Windows\SomeCompanyConfig' or /srv/config, in quotes if it has spaces or backslashes. Several at once are fine.", Arity = ArgumentArity.ZeroOrMore };
var folderFile = new Option<string[]>("--file", "-f") { Description = "Text file with folders, one per line; a line that starts with # is a comment. '-' reads them from standard input. Repeatable." };
var foldersAdd = new Command("add", "Add folders. Kept as POSIX paths, so one list serves Windows, WSL and Linux. A computer that doesn't have a folder skips it.") { folderNames, folderFile, dirOpt };
foldersAdd.SetAction(p => Setup.AddFolders(p.GetValue(dirOpt)!, p.GetValue(folderNames) ?? [], p.GetValue(folderFile) ?? []));
var folderGone = new Argument<string[]>("folder") { Arity = ArgumentArity.OneOrMore };
var foldersRemove = new Command("remove", "Take folders off the list. Gatherers built before keep theirs.") { folderGone, dirOpt };
foldersRemove.SetAction(p => Setup.RemoveFolders(p.GetValue(dirOpt)!, p.GetValue(folderGone)!));
var foldersList = new Command("list", "Show the list.") { dirOpt };
foldersList.SetAction(p => Setup.ShowFolders(p.GetValue(dirOpt)!));
folders.Subcommands.Add(foldersAdd); folders.Subcommands.Add(foldersRemove); folders.Subcommands.Add(foldersList);
root.Subcommands.Add(folders);

var setupScript = new Command("setup-script", "Write a script that sets up a new, empty deployment like this one: project name, allowed hosts, folders, DNS names, time server and gatherers. PowerShell for one on Windows, sh for one on Linux or in Docker. No keys or findings.") { dirOpt };
var scriptOut = new Option<string?>("--out", "-o") { Description = "File to write. Default: the screen." };
setupScript.Options.Add(scriptOut);
setupScript.SetAction(p => Setup.WriteScript(p.GetValue(dirOpt)!, p.GetValue(scriptOut)));
root.Subcommands.Add(setupScript);

var timestamp = new Command("timestamp", "Show or set the time server (RFC 3161) that confirms the date of bundles carried by hand. Yours must be on a private network; --public uses free ones on the internet.") { dirOpt };
var tsUrl = new Option<string?>("--url") { Description = "Address of the time server, e.g. http://time.corp.example.com/tsa. Asks it for a timestamp and trusts the certificate it signs with." };
var tsCert = new Option<string?>("--certificate-sha256") { Description = "The certificate you expect. Nothing is changed if the server uses another." };
var tsOff = new Option<bool>("--off") { Description = "Stop using a time server." };
var tsPublic = new Option<bool>("--public") { Description = $"Use free time servers on the internet: {string.Join(", ", PublicTimeServers.Servers.Select(x => x.Name))}, the first that answers. Scanned computers send two hashes per scan, nothing else." };
foreach (var o in new Option[] { tsUrl, tsPublic, tsCert, tsOff }) timestamp.Options.Add(o);
timestamp.SetAction((p, ct) => Setup.Timestamp(p.GetValue(dirOpt)!, p.GetValue(tsUrl), p.GetValue(tsCert), p.GetValue(tsOff), ct, p.GetValue(tsPublic)));
root.Subcommands.Add(timestamp);

var demo = new Command("demo", "Try it out on three made-up servers, two of them a web farm: build a gatherer, scan them all, make remediation scripts, run them and scan again. It asks before it goes on. It needs Docker: scripts/demo.sh starts it.") { dirOpt };
var demoUrl = new Option<string?>("--url") { Description = "Where the intake is. Default: this computer, on the port in its config." };
var demoNoApprove = new Option<bool>("--no-approve") { Description = "Don't allow the demo's servers to send: wait until you do that in a viewer." };
var demoYes = new Option<bool>("--yes", "-y") { Description = "Don't ask, do the whole round." };
var demoAnalyzers = new Option<bool>("--analyzers") { Description = "Build the projects in src/Analyzers/3rdParty and put them in the demo's gatherer." };
foreach (var o in new Option[] { demoUrl, demoNoApprove, demoYes, demoAnalyzers }) demo.Options.Add(o);
demo.SetAction((p, ct) => Demo.RunAsync(p.GetValue(dirOpt)!, p.GetValue(demoUrl), !p.GetValue(demoNoApprove), p.GetValue(demoYes), p.GetValue(demoAnalyzers), ct));
root.Subcommands.Add(demo);

var token = new Command("token", "List or revoke gatherer upload tokens.");
var tList = new Command("list", "List upload tokens.") { dirOpt };
tList.SetAction(p => Setup.TokenList(p.GetValue(dirOpt)!));
var tName = new Argument<string>("name");
var tRevoke = new Command("revoke", "Revoke an upload token by name.") { dirOpt, tName };
tRevoke.SetAction(p => Setup.TokenRevoke(p.GetValue(dirOpt)!, p.GetValue(tName)!));
token.Subcommands.Add(tList); token.Subcommands.Add(tRevoke);
root.Subcommands.Add(token);

var apiToken = new Command("api-token", "List or revoke the tokens of viewer configs.");
var atList = new Command("list", "List API tokens.") { dirOpt };
atList.SetAction(p => Setup.TokenList(p.GetValue(dirOpt)!, api: true));
var atName = new Argument<string>("name");
var atRevoke = new Command("revoke", "Revoke an API token by name: that viewer config stops working at once.") { dirOpt, atName };
atRevoke.SetAction(p => Setup.TokenRevoke(p.GetValue(dirOpt)!, p.GetValue(atName)!, api: true));
apiToken.Subcommands.Add(atList); apiToken.Subcommands.Add(atRevoke);
root.Subcommands.Add(apiToken);

var parsed = root.Parse(args);
var exitCode = 1;
try
{
    return exitCode = await parsed.InvokeAsync(new InvocationConfiguration { EnableDefaultExceptionHandler = false });
}
catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException or CryptographicException or KeyNotFoundException
                               or ArgumentException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine($"error: {ex.Message}");
    return 1;
}
finally { if (parsed.Errors.Count == 0) CliAudit.Write(parsed, parsed.CommandResult.Command.Options.Contains(dirOpt) ? parsed.GetValue(dirOpt) : null, parsed.GetValue(dbOpt), exitCode); }
