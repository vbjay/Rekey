using System.CommandLine;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Transport;
using CredRemediation.Gatherer;

var rootsOpt = new Option<string[]>("--root", "-r")
{
    Description = "Folder or file to scan. Repeatable. Default on Windows: inetpub, IIS config, .NET Framework config and every IIS site path.",
    AllowMultipleArgumentsPerToken = true,
};
var outOpt = new Option<string?>("--out", "-o") { Description = "Output bundle path. Default: bundles/credgather-<machine>-<utc time>.credbundle under the current folder. Missing folders are created." };
var configOpt = new Option<string?>("--config", "-c") { Description = "gatherer.json from 'credrem gatherer-config': holds the public key and, if set up, the intake to upload to." };
var keyOpt = new Option<string?>("--public-key", "-k") { Description = "Analyst public key (PEM) from 'credrem keygen', when not using --config. The bundle is encrypted to it and cannot be read on this machine." };
var noUploadOpt = new Option<bool>("--no-upload") { Description = "With --config: write the bundle locally but do not send it to the intake." };
var deleteAfterOpt = new Option<bool>("--delete-after-upload") { Description = "Delete the local bundle once the intake has accepted it." };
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
var maxMbOpt = new Option<int>("--max-file-mb") { Description = "Skip files larger than this many MB.", DefaultValueFactory = _ => 10 };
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

var cmd = new RootCommand("credgather: collects credentials from config files on this machine into one bundle for 'credrem ingest'.")
{
    rootsOpt, outOpt, configOpt, keyOpt, keyIdOpt, noUploadOpt, deleteAfterOpt, noDnsOpt, suffixOpt, noLinksOpt, analyzerOpt, listOpt, maxMbOpt, quietOpt, hostNameOpt, cliSecretsOpt, vaultOpt, allVaultsOpt, subscriptionOpt,
};

cmd.SetAction(async (parse, ct) =>
{
    var registry = AnalyzerRegistry.BuiltInto(typeof(DefaultRoots).Assembly);
    if (parse.GetValue(listOpt))
    {
        foreach (var a in registry.Analyzers) Console.WriteLine($"{a.Name,-20} {a.GetType().FullName} ({a.GetType().Assembly.GetName().Name} {a.GetType().Assembly.GetName().Version?.ToString(3)})");
        return 0;
    }

    var configPath = parse.GetValue(configOpt) ?? Environment.GetEnvironmentVariable("CREDGATHER_CONFIG");
    var config = configPath is null ? null : GathererConfig.Load(configPath);
    var keyPath = parse.GetValue(keyOpt);
    if (config is null && keyPath is null)
    {
        Console.Error.WriteLine("Give --config <gatherer.json> or --public-key <credrem.pub.pem>. Both come from 'credrem' on the analyst side.");
        return 2;
    }
    // Load and check the key before scanning, so a bad key never leaves secrets gathered in memory for nothing.
    using var rsa = BundleKeys.LoadPublic(config?.PublicKeyPem ?? await File.ReadAllTextAsync(keyPath!, ct));
    var keyId = BundleKeys.KeyId(rsa);
    var expectedKeyId = parse.GetValue(keyIdOpt) ?? config?.KeyId;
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

    var only = parse.GetValue(analyzerOpt) ?? [];
    if (only.Length > 0) registry = registry.Only(only);

    var quiet = parse.GetValue(quietOpt);
    using var log = CredRemediation.Core.Logging.Logs.ForGatherer(quiet);

    var roots = (parse.GetValue(rootsOpt) ?? []).ToList();
    var vaults = (parse.GetValue(vaultOpt) ?? []).ToList();
    var readVaults = vaults.Count > 0 || parse.GetValue(allVaultsOpt);
    if (roots.Count == 0 && !readVaults) roots = DefaultRoots.Get(log);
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
        MachineNameOverride = parse.GetValue(hostNameOpt) ?? Environment.GetEnvironmentVariable("CREDGATHER_HOST_NAME"),
        KeyVaults = vaults,
        AllKeyVaults = parse.GetValue(allVaultsOpt),
        AzureSubscription = parse.GetValue(subscriptionOpt),
        AzureCli = az is null ? null : AzureCli.Runner(az),
        Log = log,
    };

    var bundle = await new ConfigScanner(registry).ScanAsync(options, ct);

    var bytes = BundleSerializer.Write(bundle, rsa);
    var outPath = parse.GetValue(outOpt)
                  ?? Path.Combine("bundles", $"credgather-{bundle.Host.MachineName}-{bundle.GatheredAtUtc:yyyyMMddTHHmmssZ}.credbundle");
    Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
    // Write under a temporary name and rename, so an intake watching this folder never sees a half-written bundle.
    var hash = BundleSerializer.FileHash(bytes);
    var tmp = outPath + ".partial";
    await File.WriteAllBytesAsync(tmp, bytes, ct);
    await File.WriteAllTextAsync(outPath + ".sha256", $"{hash}  {Path.GetFileName(outPath)}\n", ct);
    File.Move(tmp, outPath, overwrite: true);

    Console.WriteLine($"Host:      {bundle.Host.MachineName}");
    Console.WriteLine($"Files:     {bundle.Files.Count} analyzed, {bundle.Errors.Count} error(s)");
    Console.WriteLine($"Findings:  {bundle.Findings.Count}");
    if (readVaults) Console.WriteLine($"Key Vault: {bundle.Findings.Count(f => f.Analyzer == KeyVaultCollector.AnalyzerName)} finding(s)");
    var vaultErrors = bundle.Errors.Where(e => e.Path.StartsWith("keyvault:", StringComparison.Ordinal) || e.Path == "Azure Key Vault").ToList();
    var done = vaultErrors.Count > 0 ? 6 : 0; // the bundle is still written and sent, but a scheduled run should notice
    foreach (var e in vaultErrors.Take(20))
        Console.Error.WriteLine($"  {e.Path}: {e.Message}");
    Console.WriteLine($"DNS:       {bundle.DnsResolutions.Count(d => d.Addresses.Count > 0)}/{bundle.DnsResolutions.Count} names resolved");
    Console.WriteLine($"Bundle:    {Path.GetFullPath(outPath)}");
    Console.WriteLine($"Key id:    {keyId} (encrypted; only the matching private key can read it)");
    Console.WriteLine($"SHA-256:   {hash}  (also in {Path.GetFileName(outPath)}.sha256; send it separately to verify on intake)");

    if (config?.IntakeUrl is null || parse.GetValue(noUploadOpt)) return done;
    Console.WriteLine($"Uploading to {config.IntakeUrl} ...");
    var result = await BundleUploader.UploadAsync(config, bytes, Path.GetFileName(outPath), log, ct: ct);
    if (!result.Ok)
    {
        Console.Error.WriteLine($"Upload FAILED ({(result.StatusCode == 0 ? "no response" : result.StatusCode.ToString())}): {result.Message}");
        Console.Error.WriteLine($"The encrypted bundle is still at {Path.GetFullPath(outPath)}; copy it to the intake inbox by hand.");
        return 4;
    }
    Console.WriteLine($"Uploaded:  intake accepted it ({result.Message})");
    if (parse.GetValue(deleteAfterOpt))
    {
        File.Delete(outPath);
        File.Delete(outPath + ".sha256");
        Console.WriteLine("Local copy deleted.");
    }
    return done;
});

return await cmd.Parse(args).InvokeAsync();
