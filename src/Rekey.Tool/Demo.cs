using System.Security.Cryptography;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// 'rekey demo': the whole round on three made-up servers with made-up credentials, two of them a web farm. Builds a gatherer for this deployment, scans
/// all three at once, makes the remediation scripts with new values, runs them, and scans again. Asks before it goes on. The files, the gatherer and what
/// let it upload are gone afterwards; the findings stay.
/// </summary>
internal static class Demo
{
    /// <summary>The name of the gatherer. One program for all servers, as for real ones.</summary>
    internal const string Gatherer = "rekey-demo";

    /// <summary>The first two are the web farm.</summary>
    internal static readonly IReadOnlyList<string> Hosts = ["demo-1", "demo-2", "demo-3"], FarmHosts = ["demo-1", "demo-2"];
    internal const string Farm = "demo-farm", Alone = "demo-3", Compromised = "demo-1";

    public static async Task<int> RunAsync(string dir, string? url, bool approve, bool yes, bool analyzers, CancellationToken ct)
    {
        var d = Setup.Existing(dir);
        var hosts = Hosts.Select(h => new DemoHost(h, Path.Combine(d.Data, "demo", h))).ToList();
        if (!GathererBuilder.InContainer || !hosts.All(h => Directory.Exists(h.Folder))) throw new InvalidOperationException("The demo's servers are Docker containers. Start it with scripts/demo.sh, on Linux or in WSL.");
        var intake = IntakeConfig.Load(d.IntakeConfig);
        var address = new Uri(url ?? $"https://localhost:{intake.Port}");
        using (var store = Setup.OpenStore(d))
            if (Blocked(store.ListHosts().Select(h => h.MachineName)) is { } why) throw new InvalidOperationException(why);
            else store.RenameProject("Demo"); // for the title of the viewers, beside those of a real system

        // Those that were added before the demo stay. The others are in the demo's gatherer only.
        var (packs, own) = (new AnalyzerPacks(d), new List<string>());
        var work = Directory.CreateTempSubdirectory("rekey-demo-").FullName;
        foreach (var h in hosts) h.Empty(); // from a demo that was cut off
        using var over = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var alive = SignsOfLifeAsync(hosts, over.Token);
        var cloud = DemoCloud.FromEnvironment();
        try
        {
            Console.WriteLine($"1. Three servers: {string.Join(" and ", FarmHosts)} run the same sites, as a web farm. {Alone} is separate, with sites and logins of its own. Every secret on them is made up.");
            DemoFiles.WriteAll(hosts.ToDictionary(h => h.Name, h => h.Folder), cloud);
            if (analyzers && !cloud.IsMadeUp)
            {
                Console.WriteLine($"\nThe names of secrets in vaults are in your own: {string.Join(" and ", new[] { cloud.Vault, cloud.Region }.OfType<string>())}. The demo only writes the names in its files.");
                if (cloud.Existing.Length > 0) Console.WriteLine($"These exist already, say your settings:\n{cloud.Existing}");
                if (cloud.Commands(change: false) is { Length: > 0 } make)
                {
                    Console.WriteLine($"""
                        These have to be there before the scan. Once is enough. Make them where you are signed in with an account that may write; Rekey can't:

                        {make}

                        """);
                    if (!await AskAsync("Go on, now that they are there? Without them a lookup says that they aren't in the vault.", yes, ct)) return 0;
                }
            }
            Output.Table(["ANALYZER", "FILE", "ON", "WHAT IT SHOWS"], DemoFiles.OnFarm.Concat(DemoFiles.ForPlugins).Concat(DemoFiles.ForVaults(cloud)).OrderBy(f => f.Analyzer, StringComparer.Ordinal).Select(f => (f, On: string.Join(", ", FarmHosts)))
                .Concat(DemoFiles.OnAlone.Select(f => (f, On: Alone))).Select(x => (IReadOnlyList<string?>)[x.f.Analyzer, x.f.File, x.On, x.f.Shows]));

            Console.WriteLine("\n2. A gatherer for them.");
            if (analyzers)
            {
                var before = packs.List();
                Console.WriteLine("Building the analyzers of your own first...");
                var built = packs.AddAll();
                own.AddRange(built.Select(p => p.Name).Where(n => before.All(b => b.Name != n)));
                Console.WriteLine($"With analyzers of your own: {string.Join(", ", built.SelectMany(p => p.Analyzers))}.");
            }
            const string runtime = "linux-x64"; // the image has the packages for that one
            CleanUp(d); // from a demo that was cut off
            if ((SetupDefaults.MakeConfig(d, Gatherer, _ => address.GetLeftPart(UriPartial.Authority), File.ReadAllText(d.CertificateHash).Trim(), null, [])
                 ?? GathererBuilder.Build(d, Gatherer, null, runtime, work)) is { } problem) throw new InvalidOperationException($"No gatherer was built: {problem.TrimEnd('.')}.");
            foreach (var h in hosts) File.Copy(GathererBuilder.ProgramIn(work, runtime)!, Path.Combine(Directory.CreateDirectory(Path.Combine(h.Folder, "work")).FullName, "rekey-scan"));

            Console.WriteLine($"\n3. It runs on all three at the same time, and sends what it finds to {address.GetLeftPart(UriPartial.Authority)}.");
            await WaitForAsync(hosts[0], address, ct);
            List<string> added = [];
            if (approve)
                using (var store = Setup.OpenStore(d)) added = [.. Hosts.Where(h => store.AddAllowedHosts([h]) > 0)];
            Console.WriteLine(approve ? $"{string.Join(", ", Hosts)} are allowed to send.\n"
                : $"Allow {string.Join(", ", Hosts)} in a viewer: their warning cards have the button. The gatherers wait for that, 30 minutes at most.\n");
            try
            {
                await ScanAsync(hosts, ct);
                if (!await RotateAsync(d, hosts, yes, ct)) return 0;
            }
            finally
            {
                if (added.Count > 0)
                    using (var store = Setup.OpenStore(d)) foreach (var h in added) store.RemoveAllowedHost(h);
            }
        }
        finally
        {
            await over.CancelAsync();
            await alive;
            CleanUp(d);
            foreach (var n in own) packs.Undo(n);
            foreach (var left in GathererBuilder.Remove(work).Concat(hosts.SelectMany(h => h.Empty()))) Console.Error.WriteLine($"WARNING: could not delete {left}.");
            foreach (var h in hosts) h.Stop();
        }
        if (own.Count > 0) Console.WriteLine($"\n{string.Join(", ", own)} {(own.Count > 1 ? "were" : "was")} only in the demo's gatherer. To have {(own.Count > 1 ? "them" : "it")} in yours, add {(own.Count > 1 ? "them" : "it")} in a viewer: 'Get gatherer' > 'Extra analyzers'.");
        if (analyzers && !cloud.IsMadeUp)
        {
            Console.WriteLine("\nThe vaults are yours to try. Open the Azure or AWS panel in a viewer, sign in as it says, and press 'Look up all'. Then make new values, as after a leak:\n");
            if (cloud.Existing.Length > 0) Console.WriteLine($"  Give these a new version yourself, if nothing depends on the value they have now:\n{cloud.Existing}");
            if (cloud.Commands(change: true) is { Length: > 0 } change) Console.WriteLine(change);
            Console.WriteLine("\nPress 'Check all again' to see them rotated.");
        }
        foreach (var (file, name, settings) in DemoFiles.ToLink(cloud))
            Console.WriteLine($"\nThese settings in {file} go by the names of secrets in {Core.Vaults.VaultServices.CloudText(name)}: {string.Join(", ", settings)}. To link them, press 'Get list' on that panel, and 'Link' beside the ones with the login {name}_app.");
        Console.WriteLine($"""

            Done. The viewers show it all under the hosts {string.Join(", ", Hosts)}, and the web farm '{Farm}'.
            For your own computers, start a system without made-up findings: scripts/docker-up.sh.
            """);
        return 0;
    }

    /// <summary>The second half: the web farm, new values, the remediation scripts, and a scan that sees the change. False when the person stops before it.</summary>
    private static async Task<bool> RotateAsync(Deployment d, IReadOnlyList<DemoHost> hosts, bool yes, CancellationToken ct)
    {
        using (var store = Setup.OpenStore(d))
        {
            store.LinkHosts(FarmHosts, Farm);
            Console.WriteLine($"\n4. {string.Join(" and ", FarmHosts)} are linked as the web farm '{Farm}'. Settings that should be the same on both, but aren't:\n");
            ShowDifferences(store);
            Console.WriteLine("\nWhere the SSH keys that were found get in:\n");
            foreach (var c in Rows(store))
                if (store.SshKeyUseOf(c.Id) is { } key) Console.WriteLine($"   #{c.Id} on {string.Join(", ", store.FindingsFor(c.Id).Select(f => f.Host).Distinct())}: {key.Text}");
            Judge(store);
        }
        Console.WriteLine($"""

            The findings are in the viewers now. Take your time to look around: 'Group by what a machine key is for' shows the farm's keys linked
            across its two hosts, and those of {Alone} on their own.
            """);
        if (!await AskAsync("Make up a new value for each credential that needs rotation, and a remediation script for each host that has them?", yes, ct)) return false;

        Dictionary<long, string> before;
        List<(DemoHost Host, string File)> scripts = [];
        using (var store = Setup.OpenStore(d))
        {
            before = Rows(store).Where(c => !InVault(c) && !Left(store, c)).ToDictionary(c => c.Id, c => c.Status);
            if (Rows(store).Count(c => InVault(c) && c.Status == CredentialStatus.NeedsRotation) is > 0 and var vaults)
                Console.WriteLine($"\n{vaults} of them are names of secrets in vaults. Those would be changed in the vault, so the demo leaves them.{(DemoCloud.FromEnvironment().IsMadeUp ? " These vaults don't exist." : " How to try that is at the end.")}");
            if (Rows(store).Count(c => IsAccess(store, c)) is > 0 and var access)
                Console.WriteLine($"\n{access} of them get the servers into Azure and AWS. Those are replaced there, so the demo leaves them: the Azure and AWS panels show them as compromised, and how to replace them.");
            if (Rows(store).Count(c => ToLink(store, c)) is > 0 and var links)
                Console.WriteLine($"\n{links} of them are settings in {string.Join(" and ", DemoFiles.ToLink(DemoCloud.FromEnvironment()).Select(f => f.File))}, which go by the names of secrets in your vaults. The demo leaves those too, for you to link.");
            var plan = store.PlanRemediation(ToRotate(store), wholeGroup: false);
            Console.WriteLine($"\n6. A script for each host that needs one. {plan.Manual.Count} places are left for a person: no script can change a private key or an archive. The scripts say what to do there.");
            foreach (var script in store.MakeRemediation(Entries(plan)))
            {
                var host = hosts.Single(h => h.Name.Equals(script.Host, StringComparison.OrdinalIgnoreCase));
                await script.SaveAsync(Directory.CreateDirectory(Path.Combine(host.Folder, "remediation")).FullName);
                scripts.Add((host, host.Inside($"remediation/{script.FileName}")));
                Console.WriteLine($"   {script.FileName}: {script.Places} settings");
            }
        }
        Console.WriteLine("First a dry run on each. It changes nothing, and shows what would differ:");
        if (await RunScriptsAsync(scripts, "", ct) is { } bad) throw new InvalidOperationException($"The dry run on {bad}, so nothing was changed; what it says above is why.");
        if (!await AskAsync("Run the scripts for real? The demo then also does what is left by hand, as you would.", yes, ct)) return false;

        Console.WriteLine("\n7. The change.");
        if (await RunScriptsAsync(scripts, " --apply", ct) is { } failed) throw new InvalidOperationException($"The script on {failed}; what it says above is why.");
        Console.WriteLine($"\nBy hand on {string.Join(" and ", FarmHosts)}: {string.Join(", ", DemoFiles.ChangeByHand(hosts.ToDictionary(h => h.Name, h => h.Folder), NewValue))}\n{Compromised} has a new SSH key, and {FarmHosts[1]} lets that one in instead of the old.");

        Console.WriteLine("\n8. The gatherers scan again, and the intake compares.\n");
        await ScanAsync(hosts, ct);
        Console.WriteLine();
        using (var store = Setup.OpenStore(d))
        {
            var after = Rows(store).Where(c => before.ContainsKey(c.Id)).ToList();
            Output.Table(["ID", "CREDENTIAL", "HOSTS", "BEFORE", "NOW"], after.Select(c => (IReadOnlyList<string?>)[c.Id.ToString(System.Globalization.CultureInfo.InvariantCulture), c.DisplayName,
                c.HostCount.ToString(System.Globalization.CultureInfo.InvariantCulture), before[c.Id], c.Status]));
            Console.WriteLine($"{after.Count(c => c.Status == CredentialStatus.Rotated)} of the {before.Values.Count(s => s == CredentialStatus.NeedsRotation)} that needed it are rotated. {after.Count(c => c.Status == CredentialStatus.NotExposed)} were never on {Compromised}, and stay as they are.\n\nWhat still differs in the web farm:\n");
            ShowDifferences(store);
        }
        return true;
    }

    /// <summary>The story of the demo: someone got into one of the servers, and not into the others.</summary>
    internal static void Judge(CredentialStore store)
    {
        store.JudgeHosts([Compromised], HostVerdict.Compromised);
        store.JudgeHosts([.. Hosts.Where(h => h != Compromised)], HostVerdict.NotCompromised);
        var rows = Rows(store);
        Console.WriteLine($"\n5. Say someone got into {Compromised}, and not into the others. It is marked as compromised now, and that decides what needs rotation:\n");
        Output.Table(["HOST", "COMPROMISED", "TO ROTATE", "NOT EXPOSED"], store.ListHosts().Where(h => Hosts.Contains(h.MachineName)).Select(h => (h, On: store.ListCredentials(new() { Host = h.MachineName }))).Select(x => (IReadOnlyList<string?>)[
            x.h.MachineName, x.h.VerdictText, $"{x.On.Count(c => c.Status == CredentialStatus.NeedsRotation)}", $"{x.On.Count(c => c.Status == CredentialStatus.NotExposed)}"]));
        Console.WriteLine($"\n{rows.Count(c => c.Status == CredentialStatus.NeedsRotation)} of {rows.Count} credentials need rotation. {FarmHosts[1]} uses many of the same, so it gets new ones too.");
        foreach (var a in store.VaultAccess().Where(a => a.Compromised.Count > 0)) Console.WriteLine($"{a.CompromisedText} {CloudAccessWarning.Next}");
        foreach (var w in store.WithinReach()) Console.WriteLine($"⚠ {w.Host} is within reach: {string.Join("; ", w.Ways)}.");
    }

    internal static List<long> ToRotate(CredentialStore store) => [.. Rows(store).Where(c => c.Status == CredentialStatus.NeedsRotation && !InVault(c) && !Left(store, c)).Select(c => c.Id)];

    private static bool InVault(CredentialRow c) => c.Kind == nameof(Core.Models.CredentialKind.VaultReference);

    /// <summary>What the demo doesn't rotate, for a person to try.</summary>
    private static bool Left(CredentialStore store, CredentialRow c) => ToLink(store, c) || IsAccess(store, c);
    private static bool ToLink(CredentialStore store, CredentialRow c) => OnlyIn(store, c, Core.Vaults.VaultServices.Clouds.Select(DemoFiles.FileToLink));
    private static bool IsAccess(CredentialStore store, CredentialRow c) => OnlyIn(store, c, DemoFiles.AccessFiles);
    private static bool OnlyIn(CredentialStore store, CredentialRow c, IEnumerable<string> files) =>
        store.FindingsFor(c.Id) is { Count: > 0 } found && found.All(f => files.Any(file => f.FilePath.EndsWith("/" + file, StringComparison.Ordinal)));

    private static List<CredentialRow> Rows(CredentialStore store) => [.. Hosts.SelectMany(h => store.ListCredentials(new() { Host = h })).DistinctBy(c => c.Id).OrderBy(c => c.Id)];

    /// <summary>A new value for everything a script can change. The keys of a machineKey come in pairs: one for each site, on all hosts of its farm.</summary>
    internal static List<RemediationEntry> Entries(RemediationPlan plan)
    {
        var keys = plan.Items.Where(i => i.Places > 0 && i.MachineKey is not null).GroupBy(i => i.MachineKey!.Set)
            .SelectMany(set => MachineKeyChoice.Recommended.NewKeys([.. set])).ToDictionary(k => k.Key, k => k.Value);
        return [.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, i.Places == 0 ? null : keys.GetValueOrDefault(i.Key) ?? NewValue())
            { MachineKey = i.MachineKey is null ? null : MachineKeyChoice.Recommended })];
    }

    private static void ShowDifferences(CredentialStore store)
    {
        var all = store.FarmViews().Where(f => f.Name == Farm).SelectMany(f => f.Differences).ToList();
        foreach (var x in all) Console.WriteLine($"   {x.Text}{(x.Advice is null ? "" : $"\n   {x.Advice}")}");
        if (all.Count == 0) Console.WriteLine("   Nothing.");
    }

    /// <summary>On all hosts at the same time, so their lines come mixed, with the host in front.</summary>
    private static async Task ScanAsync(IReadOnlyList<DemoHost> hosts, CancellationToken ct)
    {
        var codes = await Task.WhenAll(hosts.Select(async h => (h.Name, Code: await h.RunAsync(ScanCommand(h), line => Console.WriteLine($"{h.Name} | {line}"), ct))));
        if (codes.Where(c => c.Code != 0).ToList() is { Count: > 0 } failed)
            throw new InvalidOperationException($"The gatherer stopped {string.Join(" and ", failed.Select(f => $"on {f.Name} with exit code {f.Code}"))}; what it says above is why.");
    }

    /// <summary>One host after another, to keep what each shows together. Returns which one failed, or null.</summary>
    private static async Task<string?> RunScriptsAsync(IEnumerable<(DemoHost Host, string File)> scripts, string options, CancellationToken ct)
    {
        foreach (var (host, file) in scripts)
        {
            Console.WriteLine($"\n--- {host.Name} ---");
            if (await host.RunAsync($"exec sh {file}{options}", Console.WriteLine, ct) is not 0 and var code) return $"{host.Name} ended with exit code {code}";
        }
        return null;
    }

    private static async Task SignsOfLifeAsync(IReadOnlyList<DemoHost> hosts, CancellationToken ct)
    {
        try { for (; ; await Task.Delay(5000, ct)) foreach (var h in hosts) h.SignOfLife(); }
        catch (OperationCanceledException) { }
    }

    /// <summary>Made up like the old ones, so it isn't shown because it never is, not because it matters.</summary>
    private static string NewValue() => RandomNumberGenerator.GetHexString(20);

    /// <summary>Enter means yes. Without a terminal there is nobody to ask, so the demo ends there.</summary>
    private static async Task<bool> AskAsync(string question, bool yes, CancellationToken ct)
    {
        Console.Write($"\n{question} [Y/n] ");
        if (yes) { Console.WriteLine("yes (--yes)"); return true; }
        var answer = Console.IsInputRedirected ? null : await Task.Run(Console.ReadLine, ct).WaitAsync(ct);
        if (answer is not null && answer.Trim().ToLowerInvariant() is "" or "y" or "yes") return true;
        Console.WriteLine($"{(Console.IsInputRedirected ? "\nNobody to ask; --yes goes on without asking. " : "")}The demo stops here. The findings stay in the viewers.");
        return false;
    }

    /// <summary>Made-up findings among real ones would be mistaken for them.</summary>
    internal static string? Blocked(IEnumerable<string> hosts) => hosts.Count(h => !Hosts.Contains(h, StringComparer.OrdinalIgnoreCase)) is > 0 and var real
        ? $"this project has findings of {real} other computer(s), and the demo would add made-up ones. scripts/demo.sh runs it in a system of its own."
        : null;

    /// <summary>Only the sample folder is read, and nothing but the intake is contacted: no DNS or time server. User secrets are looked up in the made-up home folder.</summary>
    internal static string ScanCommand(DemoHost host) =>
        $"export HOME={host.Inside("home")} APPDATA={host.Inside("home")} DOTNET_BUNDLE_EXTRACT_BASE_DIR={host.Inside("work/unpacked")}\n" +
        $"cd {host.Inside("work")} && exec ./rekey-scan --root {host.Inside("samples")} --host-name {host.Name} --no-dns --no-timestamp --dotnet-user-secrets off --wait 30";

    /// <summary>The demo's config and token. Nobody can send as the demo afterwards.</summary>
    internal static void CleanUp(Deployment d)
    {
        File.Delete(Path.Combine(d.Gatherers, Gatherer + ".json"));
        var tokens = UploadToken.Load(d.Tokens);
        if (tokens.RemoveAll(t => t.Name.Equals(Gatherer, StringComparison.OrdinalIgnoreCase)) > 0) UploadToken.Save(d.Tokens, tokens);
    }

    /// <summary>Asked from one of the servers, as only those share a network with the receiver.</summary>
    private static async Task WaitForAsync(DemoHost from, Uri intake, CancellationToken ct)
    {
        if (await from.RunAsync(WaitCommand(intake), _ => { }, ct) is not 0)
            throw new InvalidOperationException($"The intake at {intake.GetLeftPart(UriPartial.Authority)} doesn't answer. Look at 'docker compose logs receiver', and start it with scripts/docker-up.sh.");
    }

    /// <summary>For a minute at most. python3 is there for the remediation scripts.</summary>
    private static string WaitCommand(Uri intake) =>
        $"for i in $(seq 60); do python3 -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 2)' '{intake.IdnHost}' {intake.Port} && exit 0; sleep 1; done; exit 1";
}
