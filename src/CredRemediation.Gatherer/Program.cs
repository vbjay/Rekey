using System.CommandLine;
using CredRemediation.Core;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Transport;
using CredRemediation.Gatherer;

var rootsOpt = new Option<string[]>("--root", "-r")
{
    Description = "Folder or file to scan. Repeatable. Default on Windows: inetpub, IIS config, .NET Framework config, every IIS site path, and Apache, nginx, Tomcat, WampServer, XAMPP or Laragon if installed. Default on Linux: the configuration and sites of nginx, Apache, Caddy and Tomcat, and the folders of services; the current folder when there are none.",
    AllowMultipleArgumentsPerToken = true,
};
var outOpt = new Option<string?>("--out", "-o") { Description = "Output bundle path. Default: bundles/credgather-<machine>-<utc time>-<bundle id>.credbundle under the current folder. Missing folders are created." };
var configOpt = new Option<string?>("--config", "-c") { Description = "gatherer.json from 'credrem gatherer-config': holds the public key and, if set up, the intake to upload to." };
var keyOpt = new Option<string?>("--public-key", "-k") { Description = "Analyst public key (PEM) from 'credrem keygen', when not using --config. The bundle is encrypted to it and cannot be read on this machine." };
var noUploadOpt = new Option<bool>("--no-upload") { Description = "With --config: write the bundle locally but do not send it to the intake." };
var timeOpt = new Option<bool>("--timestamp") { Description = "Have a time server confirm when this bundle was made, also when the config doesn't ask for it: the config's time server, otherwise the public ones on the internet (DigiCert, GlobalSign, Sectigo). They get hashes only." };
var noTimeOpt = new Option<bool>("--no-timestamp") { Description = "Contact no time server in this run, whatever the config says. The intake then holds the bundle if you carry it by hand and it expects timestamps." };
var keepOpt = new Option<bool>("--no-delete-after-upload") { Description = "Keep the local bundle after the intake has loaded it. Normally it is deleted then; it always stays when it wasn't sent, or the intake holds it or hasn't said." };
var keyIdOpt = new Option<string?>("--key-id") { Description = "Expected key id printed by 'credrem keygen'. The run stops if the public key file does not match (protects against a swapped key file on this machine)." };
var noDnsOpt = new Option<bool>("--no-dns") { Description = "Do not resolve server names found in the configs." };
var suffixOpt = new Option<string[]>("--dns-suffix")
{
    Description = "Extra DNS suffix to try for short server names (e.g. corp.example.com). Repeatable. The machine's own suffixes are always tried.",
    AllowMultipleArgumentsPerToken = true,
};
var noLinksOpt = new Option<bool>("--no-follow-links") { Description = "Do not follow web.config configSource / appSettings file links." };
var analyzerOpt = new Option<string[]>("--analyzer", "-a") { Description = "Only run these analyzers (see --list-analyzers). Repeatable.", AllowMultipleArgumentsPerToken = true };
var listOpt = new Option<bool>("--list-analyzers") { Description = "List the available analyzers and exit." };
var aboutOpt = new Option<bool>("--about") { Description = "Explain what this program is for and what it does and doesn't do, and exit. Nothing is scanned." };
var maxMbOpt = new Option<int>("--max-file-mb") { Description = "Skip files larger than this many MB. Files over 10 MB are read in pieces, so memory use stays low.", DefaultValueFactory = _ => 2048 };
var verboseOpt = new Option<bool>("--verbose", "-v") { Description = "Show every step with how long it took. Never shows secret values." };
var quietOpt = new Option<bool>("--quiet", "-q") { Description = "Only print the summary." };
var cliSecretsOpt = new Option<UserSecretsCliMode>("--dotnet-user-secrets")
{
    Description = "Read the current user's dotnet user-secrets with 'dotnet user-secrets list --id <id> --json': Auto (when 'dotnet --list-sdks' finds an SDK), On or Off. Every profile's secrets.json file is read either way.",
    DefaultValueFactory = _ => UserSecretsCliMode.Auto,
};
var vaultOpt = new Option<string[]>("--key-vault")
{
    Description = "Azure Key Vault name to read with the Azure CLI (uses your 'az login'). Repeatable. Without --root, only the vaults are read. Reading is recorded in the vault's own logs.",
    AllowMultipleArgumentsPerToken = true,
};
var allVaultsOpt = new Option<bool>("--all-key-vaults") { Description = "Read every Key Vault the Azure CLI can list in the subscription." };
var subscriptionOpt = new Option<string?>("--azure-subscription") { Description = "Azure subscription name or id for the Key Vaults. Default: the Azure CLI's current one." };
var hostNameOpt = new Option<string?>("--host-name") { Description = "Machine name to record (default: this machine's). Set it when running in a container so findings name the real host." };

var cmd = new RootCommand("Credential Remediation Gatherer: finds the credentials in this machine's config files that need changing, and puts them in one encrypted bundle for 'credrem ingest'. --about explains more.")
{
    rootsOpt, outOpt, configOpt, keyOpt, keyIdOpt, noUploadOpt, keepOpt, timeOpt, noTimeOpt, noDnsOpt, suffixOpt, noLinksOpt, analyzerOpt, listOpt, aboutOpt, maxMbOpt, quietOpt, verboseOpt, hostNameOpt, cliSecretsOpt, vaultOpt, allVaultsOpt, subscriptionOpt,
};

cmd.SetAction(async (parse, ct) =>
{
    if (parse.GetValue(aboutOpt))
    {
        using var readme = new StreamReader(typeof(DefaultRoots).Assembly.GetManifestResourceStream("README.md")!);
        Console.WriteLine(await readme.ReadToEndAsync(ct));
        return 0;
    }
    var registry = AnalyzerRegistry.BuiltInto(typeof(DefaultRoots).Assembly);
    if (parse.GetValue(listOpt))
    {
        foreach (var a in registry.Analyzers) Console.WriteLine($"{a.Name,-20} {a.GetType().FullName} ({a.GetType().Assembly.GetName().Name} {a.GetType().Assembly.GetName().Version?.ToString(3)})");
        return 0;
    }

#if BUILTIN_CONFIG
    // This copy only ever uses the config built into it.
    GathererConfig? config;
    string? keyPath = null;
    try
    {
        static string Resource(string name)
        {
            using var s = typeof(DefaultRoots).Assembly.GetManifestResourceStream(name) ?? throw new System.Security.Cryptography.CryptographicException("The built-in config is missing.");
            return new StreamReader(s).ReadToEnd();
        }
        (config, var signer) = SignedConfig.Read(Resource(SignedConfig.ConfigResource), Resource(SignedConfig.KeyResource));
        Console.Error.WriteLine($"Config:    built in, '{config.Name}', sends to {config.IntakeUrl ?? "nowhere (carry the bundle by hand)"}");
        Console.Error.WriteLine($"Config key id: {signer}  (compare with the one 'credrem setup' shows)");
    }
    catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or InvalidDataException)
    {
        Console.Error.WriteLine($"Stopping, nothing was gathered: {ex.Message} Get a new copy of credgather.");
        return 8;
    }
    if (parse.GetValue(configOpt) is not null || parse.GetValue(keyOpt) is not null || parse.GetValue(keyIdOpt) is not null)
        Console.Error.WriteLine("WARNING: --config, --public-key and --key-id are ignored: this copy uses its built-in config.");
#else
    var configPath = parse.GetValue(configOpt) ?? Environment.GetEnvironmentVariable("CREDGATHER_CONFIG");
    var config = configPath is null ? null : GathererConfig.Load(configPath);
    var keyPath = parse.GetValue(keyOpt);
#endif
    if (config is null && keyPath is null)
    {
        Console.Error.WriteLine("Give --config <gatherer.json> or --public-key <credrem.pub.pem>. Both come from 'credrem' on the analyst side.");
        return 2;
    }
    if (parse.GetValue(timeOpt) && parse.GetValue(noTimeOpt))
    {
        Console.Error.WriteLine("Use only one of --timestamp and --no-timestamp.");
        return 2;
    }
    // Setup's choice is in the config; an option changes it for this run.
    var timeServer = parse.GetValue(noTimeOpt) ? null : config?.TimestampUrl ?? (parse.GetValue(timeOpt) ? PublicTimeServers.Setting : null);
    var ifCarried = config?.TimestampUrl is null ? "" : "; the intake holds the bundle if you carry it by hand";
    // Load and check the key before scanning, so a bad key never leaves secrets gathered in memory for nothing.
    using var rsa = BundleKeys.LoadPublic(config?.PublicKeyPem ?? await File.ReadAllTextAsync(keyPath!, ct));
    var keyId = BundleKeys.KeyId(rsa);
#if BUILTIN_CONFIG
    var expectedKeyId = config!.KeyId;
#else
    var expectedKeyId = parse.GetValue(keyIdOpt) ?? config?.KeyId;
#endif
    if (expectedKeyId is not null && !string.Equals(expectedKeyId.Trim(), keyId, StringComparison.OrdinalIgnoreCase))
    {
        Console.Error.WriteLine($"Public key id {keyId} does not match the expected {expectedKeyId}. Stopping: the key file may have been replaced.");
        return 3;
    }
    if (rsa.KeySize < 3072)
    {
        Console.Error.WriteLine("The public key is smaller than RSA 3072 bits. Use a key from 'credrem keygen'.");
        return 3;
    }

    // Before reading a single file: nothing is gathered for an intake on the internet, and no bundle is written to another computer.
    try { if (config?.IntakeUrl is { } intake && !parse.GetValue(noUploadOpt)) await PrivateNetwork.CheckHostAsync(new Uri(intake).IdnHost, ct); }
    catch (InternetAddressException ex)
    {
        Console.Error.WriteLine($"Stopping, nothing was gathered: {ex.Message}");
        return 7;
    }
    if (parse.GetValue(outOpt) is { } outTo && PrivateNetwork.IsNetworkPath(Path.GetFullPath(outTo)))
    {
        Console.Error.WriteLine("Stopping, nothing was gathered: --out must be a folder on this machine, not a network path.");
        return 7;
    }

    var only = parse.GetValue(analyzerOpt) ?? [];
    if (only.Length > 0) registry = registry.Only(only);

    var quiet = parse.GetValue(quietOpt);
    using var log = CredRemediation.Core.Logging.Logs.ForGatherer(quiet, parse.GetValue(verboseOpt));
    using var spans = parse.GetValue(verboseOpt) ? CredRemediation.Core.Logging.Spans.Listen(log) : null;

    var roots = (parse.GetValue(rootsOpt) ?? []).ToList();
    var vaults = (parse.GetValue(vaultOpt) ?? []).ToList();
    var readVaults = vaults.Count > 0 || parse.GetValue(allVaultsOpt);
    if (roots.Count == 0 && !readVaults) roots = DefaultRoots.Get(log);
    var limited = roots.Count > 0 && !CredRemediation.Core.Metadata.SystemMetadata.IsElevated(); // the bundle says it too, and the viewers warn about it
    if (limited)
        log.Warning("Not running as {Account}: results can be incomplete. Files of other accounts and the programs behind web ports may be out of reach.", OperatingSystem.IsWindows() ? "administrator" : "root");
    var az = readVaults ? AzureCli.Find() : null;
    if (readVaults && az is null)
    {
        Console.Error.WriteLine("Reading Key Vaults needs the Azure CLI, and 'az' is not on PATH. Install it (https://aka.ms/azure-cli), run 'az login' and try again.");
        return 5;
    }
    if (vaults.FirstOrDefault(v => !KeyVaultCollector.IsVaultName(v)) is { } bad)
    {
        Console.Error.WriteLine($"'{bad}' is not a Key Vault name. Give the name only, e.g. 'myvault' for https://myvault.vault.azure.net.");
        return 2;
    }

    var options = new ScanOptions
    {
        Roots = roots,
        MaxFileBytes = parse.GetValue(maxMbOpt) * 1024L * 1024L,
        FollowLinkedFiles = !parse.GetValue(noLinksOpt),
        ResolveDns = !parse.GetValue(noDnsOpt),
        ExtraDnsSuffixes = (parse.GetValue(suffixOpt) ?? []).Concat(config?.DnsSuffixes ?? []).ToList(),
        UserSecretsCli = parse.GetValue(cliSecretsOpt),
        CommandLine = args,
        ConfigCreatedBy = config?.CreatedBy,
        MachineNameOverride = parse.GetValue(hostNameOpt) ?? Environment.GetEnvironmentVariable("CREDGATHER_HOST_NAME"),
        KeyVaults = vaults,
        AllKeyVaults = parse.GetValue(allVaultsOpt),
        AzureSubscription = parse.GetValue(subscriptionOpt),
        AzureCli = az is null ? null : AzureCli.Runner(az),
        Log = log,
    };

    // One timestamp before anything is read and one when the bundle is finished.
    var bundleId = Guid.NewGuid();
    var started = DateTimeOffset.UtcNow;
    string? startTimestamp = null;
    DateTimeOffset? startConfirmed = null;
    if (timeServer is not null)
    {
        try
        {
            (startTimestamp, var stamp) = await BundleTimestamp.StartAsync(bundleId, timeServer, ct);
            startConfirmed = stamp.Time;
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or System.Security.Cryptography.CryptographicException)
        {
            Console.Error.WriteLine($"WARNING: no timestamp for the start from {(timeServer == PublicTimeServers.Setting ? "the public time servers" : timeServer)}: {ex.Message}");
        }
    }

    var bundle = await new ConfigScanner(registry).ScanAsync(options, ct) with { BundleId = bundleId, StartedAtUtc = started, StartTimestamp = startTimestamp };

    byte[] bytes;
    try { bytes = BundleSerializer.Write(bundle, rsa, config?.UploadToken); }
    catch (InvalidDataException ex) { Console.Error.WriteLine($"ERROR: no bundle was written. {ex.Message}"); return 10; }
    var dated = parse.GetValue(noTimeOpt) ? $"not confirmed, because of --no-timestamp{ifCarried}" : null;
    if (timeServer is not null)
    {
        try
        {
            (bytes, var stamp) = await BundleTimestamp.AddAsync(bytes, timeServer, ct);
            dated = startConfirmed is { } s ? $"read from {s:u} to {stamp.Time:u}, confirmed by the time server"
                : $"finished {stamp.Time:u}, confirmed by the time server; the start is not{ifCarried}";
            if ((stamp.Time - DateTimeOffset.UtcNow).Duration() > TimeSpan.FromMinutes(5))
                Console.Error.WriteLine($"WARNING: this computer's clock is wrong; the intake uses the time server's time. It says {DateTimeOffset.UtcNow:u}; the time server says {stamp.Time:u}.");
        }
        catch (Exception ex) when (ex is IOException or HttpRequestException or System.Security.Cryptography.CryptographicException)
        {
            dated = $"not confirmed{ifCarried}";
            Console.Error.WriteLine($"WARNING: no timestamp from {(timeServer == PublicTimeServers.Setting ? "the public time servers" : timeServer)}: {ex.Message}");
        }
    }
    var outPath = parse.GetValue(outOpt)
                  ?? Path.Combine("bundles", $"credgather-{bundle.Host.MachineName}-{bundle.GatheredAtUtc:yyyyMMddTHHmmssZ}-{bundle.BundleId}.credbundle");
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
    // Write under a temporary name and rename, so an intake watching this folder never sees a half-written bundle.
    var hash = BundleSerializer.FileHash(bytes);
    var tmp = outPath + ".partial";
    await File.WriteAllBytesAsync(tmp, bytes, ct);
    await File.WriteAllTextAsync(outPath + ".sha256", $"{hash}  {Path.GetFileName(outPath)}\n", ct);
    File.Move(tmp, outPath, overwrite: true);

    Console.WriteLine($"Host:      {bundle.Host.MachineName}");
    Console.WriteLine($"Run by:    {CredRemediation.Core.Metadata.RunBy.Current}");
    if (config?.CreatedBy is { } maker) Console.WriteLine($"Made by:   {PlainText.OneLine(maker.ToString())}");
    Console.WriteLine($"Files:     {bundle.Files.Count} analyzed, {bundle.Errors.Count} error(s)");
    Console.WriteLine($"Findings:  {bundle.Findings.Count}");
    if (limited) Console.WriteLine($"Rights:    not {(OperatingSystem.IsWindows() ? "administrator" : "root")}, so findings can be missing; the viewers show this as a warning");
    if (readVaults) Console.WriteLine($"Key Vault: {bundle.Findings.Count(f => f.Analyzer == KeyVaultCollector.AnalyzerName)} finding(s)");
    var vaultErrors = bundle.Errors.Where(e => e.Path.StartsWith("keyvault:", StringComparison.Ordinal) || e.Path == "Azure Key Vault").ToList();
    var done = vaultErrors.Count > 0 ? 6 : 0; // the bundle is still written and sent, but a scheduled run should notice
    foreach (var e in vaultErrors.Take(20))
        Console.Error.WriteLine($"  {e.Path}: {e.Message}");
    Console.WriteLine($"DNS:       {bundle.DnsResolutions.Count(d => d.Addresses.Count > 0)}/{bundle.DnsResolutions.Count} names resolved");
    Console.WriteLine($"Bundle:    {Path.GetFullPath(outPath)}");
    Console.WriteLine($"Key id:    {keyId} (encrypted; only the matching private key can read it)");
    Console.WriteLine(config?.UploadToken is null ? "Signed:    no, this config has no token; the intake holds the bundle until someone accepts it" : $"Signed:    with the token of config '{config.Name}'");
    if (dated is not null) Console.WriteLine($"Date:      {dated}");
    Console.WriteLine($"SHA-256:   {hash}  (also in {Path.GetFileName(outPath)}.sha256; send it separately to verify on intake)");

    if (config?.IntakeUrl is null || parse.GetValue(noUploadOpt)) return done;
    var (reached, alsoTried) = await IntakeFinder.FindAsync(config, log, ct);
    Console.WriteLine($"Uploading to {reached.IntakeUrl} ...{(reached == config ? "" : $" (from here, that is {config.IntakeUrl})")}");
    config = reached;
    var result = await BundleUploader.UploadAsync(config, bytes, Path.GetFileName(outPath), log, ct: ct);
    if (!result.Ok)
    {
        Console.Error.WriteLine($"Upload FAILED ({(result.StatusCode == 0 ? "no response" : result.StatusCode.ToString())}): {result.Message}");
        if (result.StatusCode == 0 && alsoTried.Count > 0)
            Console.Error.WriteLine($"  Also tried {string.Join(" and ", alsoTried.Select(u => u.GetLeftPart(UriPartial.Authority)))}. Is the intake running, and does the firewall of its computer let this port in?");
        Console.Error.WriteLine($"The encrypted bundle is still at {Path.GetFullPath(outPath)}; copy it to the intake inbox by hand.");
        return 4;
    }
    Console.WriteLine("Uploaded:  the intake received it and is checking it ...");
    var (state, reason) = await BundleUploader.WaitForResultAsync(config, bundle.BundleId, TimeSpan.FromSeconds(30), ct);
    if (state == BundleState.Held)
    {
        Console.Error.WriteLine($"HELD:      the intake received it but did not load it. {PlainText.OneLine((reason ?? "").Replace("NOT LOADED: ", ""))}");
        return 9; // the local copy stays
    }
    Console.WriteLine(state == BundleState.Loaded ? "Loaded:    the findings are in the intake's database."
        : $"           It hasn't said yet whether it loaded it. {(state == BundleState.Pending ? reason : null) ?? "If it doesn't, the viewer shows why."}");
    if (parse.GetValue(keepOpt) || state != BundleState.Loaded)
    {
        Console.WriteLine($"Kept:      {Path.GetFullPath(outPath)}");
        return done;
    }
    try
    {
        File.Delete(outPath);
        File.Delete(outPath + ".sha256");
        Console.WriteLine("Deleted:   the local copy, since the intake has it (--no-delete-after-upload keeps it)");
    }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
    {
        Console.Error.WriteLine($"WARNING: the bundle was loaded, but its local copy couldn't be deleted: {ex.Message}");
    }
    return done;
});

return await cmd.Parse(args).InvokeAsync();
