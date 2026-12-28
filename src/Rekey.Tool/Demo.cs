using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// 'rekey demo': the whole round on sample files with made-up credentials. Builds a gatherer for this deployment, scans, makes the remediation
/// script with new values, runs it, and scans again. Asks before it goes on. The files, the gatherer and what let it upload are gone afterwards; the findings stay.
/// </summary>
internal static class Demo
{
    /// <summary>The computer the findings are listed under, and the name of the gatherer.</summary>
    internal const string Host = "rekey-demo";

    public static async Task<int> RunAsync(string dir, string? url, string? folder, bool mix, bool approve, bool yes, CancellationToken ct)
    {
        if (!OperatingSystem.IsLinux()) throw new InvalidOperationException("The demo runs on Linux. In WSL: scripts/demo.sh.");
        var d = Setup.Existing(dir);
        var intake = IntakeConfig.Load(d.IntakeConfig);
        var address = new Uri(url ?? $"https://localhost:{intake.Port}");
        using (var store = Setup.OpenStore(d))
            if (!mix && Blocked(store.ListHosts().Select(h => h.MachineName)) is { } why) throw new InvalidOperationException(why);

        var own = folder is null; // a folder that somebody named is theirs to look at, and to delete
        var work = Directory.CreateTempSubdirectory("rekey-demo-").FullName;
        // Always the same place: a password without a server is told apart by its file, so elsewhere a second demo would list it again.
        folder = own ? Path.Combine(d.Data, "demo") : Path.GetFullPath(folder!);
        if (own) GathererBuilder.Remove(folder); // from a demo that was cut off
        try
        {
            Console.WriteLine($"1. Sample files in {folder}. Every secret in them is made up.");
            var (samples, home) = DemoFiles.Write(folder);
            Output.Table(["ANALYZER", "FILE", "WHAT IT SHOWS"], DemoFiles.All.OrderBy(f => f.Analyzer, StringComparer.Ordinal).Select(f => (IReadOnlyList<string?>)[f.Analyzer, f.File, f.Shows]));

            Console.WriteLine("\n2. A gatherer for them.");
            var runtime = GathererBuilder.InContainer ? "linux-x64" : GathererBuilder.DefaultRuntime; // the image has the packages for that one
            CleanUp(d); // from a demo that was cut off
            if ((SetupDefaults.MakeConfig(d, Host, _ => address.GetLeftPart(UriPartial.Authority), File.ReadAllText(d.CertificateHash).Trim(), null, [])
                 ?? GathererBuilder.Build(d, Host, null, runtime, work)) is { } problem) throw new InvalidOperationException($"No gatherer was built: {problem.TrimEnd('.')}.");

            Console.WriteLine($"\n3. It scans them, and sends what it finds to {address.GetLeftPart(UriPartial.Authority)}.");
            await WaitForAsync(address, ct);
            bool added;
            using (var store = Setup.OpenStore(d)) added = approve && store.AddAllowedHosts([Host]) > 0;
            if (!approve) Console.WriteLine($"Allow the computer '{Host}' in a viewer: its warning card has the button. The gatherer waits for that, 30 minutes at most.");
            try
            {
                var scan = Gatherer(GathererBuilder.ProgramIn(work, runtime)!, samples, home, work);
                if (await RunAsync(scan, ct) is not 0 and var code) throw new InvalidOperationException($"The gatherer stopped with exit code {code}; what it says above is why.");
                if (!await RotateAsync(d, folder, samples, scan, yes, ct)) return 0;
            }
            finally
            {
                if (added)
                    using (var store = Setup.OpenStore(d)) store.RemoveAllowedHost(Host);
            }
        }
        finally
        {
            CleanUp(d);
            foreach (var left in GathererBuilder.Remove(work).Concat(own ? GathererBuilder.Remove(folder) : [])) Console.Error.WriteLine($"WARNING: could not delete {left}.");
        }
        Console.WriteLine($"""

            Done. The viewers show it all under the computer '{Host}'.{(own ? "" : $" The sample files are still in {folder}.")}
            To begin with your own computers, start an empty project first: 'rekey project new', or the project panel in the viewers.
            """);
        return 0;
    }

    /// <summary>The second half: new values, the remediation script, and a scan that sees the change. False when the person stops before it.</summary>
    private static async Task<bool> RotateAsync(Deployment d, string folder, string samples, ProcessStartInfo scan, bool yes, CancellationToken ct)
    {
        Console.WriteLine($"""

            The findings are in the viewers now, under the computer '{Host}'. Take your time to look around.
            The orders_app login is in two files, and is listed as one credential that was seen in both.
            """);
        if (!await AskAsync("Make up a new value for each credential, and a remediation script that puts them in the files?", yes, ct)) return false;

        Dictionary<long, string> before;
        RemediationScript script;
        using (var store = Setup.OpenStore(d))
        {
            var rows = store.ListCredentials(new() { Host = Host });
            before = rows.ToDictionary(c => c.Id, c => c.Status);
            var plan = store.PlanRemediation(before.Keys, wholeGroup: false);
            script = store.MakeRemediation([.. plan.Items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, i.Places == 0 ? null : NewValue(rows.First(c => c.Id == i.Key).Kind)))]).Single(s => s.Host == Host);
            Console.WriteLine($"\n4. A script for {script.Places} settings. {plan.Manual.Count} places are left for a person: no script can change a private key or an archive. It says what to do there.");
        }
        var scripts = Directory.CreateDirectory(Path.Combine(folder, "remediation")).FullName;
        var file = await script.SaveAsync(scripts);
        Console.WriteLine($"{file}\nFirst a dry run. It changes nothing, and shows what would differ:\n");
        if (await RunAsync(Script(file), ct) is not 0 and var bad) throw new InvalidOperationException($"The dry run ended with exit code {bad}, so nothing was changed; what it says above is why.");
        if (!await AskAsync("Run the script for real? The demo then also does what is left by hand, as you would.", yes, ct)) return false;

        Console.WriteLine("\n5. The change.\n");
        if (await RunAsync(Script(file, "--apply"), ct) is not 0 and var failed) throw new InvalidOperationException($"The script ended with exit code {failed}; what it says above is why.");
        Console.WriteLine($"\nBy hand: {string.Join(", ", DemoFiles.ChangeByHand(samples, () => NewValue("")))}");

        Console.WriteLine("\n6. The gatherer scans again, and the intake compares.");
        if (await RunAsync(scan, ct) is not 0 and var code) throw new InvalidOperationException($"The gatherer stopped with exit code {code}; what it says above is why.");
        Console.WriteLine();
        using (var store = Setup.OpenStore(d))
        {
            var after = store.ListCredentials(new() { Host = Host }).Where(c => before.ContainsKey(c.Id)).ToList();
            Output.Table(["ID", "CREDENTIAL", "BEFORE", "NOW"], after.Select(c => (IReadOnlyList<string?>)[c.Id.ToString(System.Globalization.CultureInfo.InvariantCulture), c.DisplayName, before[c.Id], c.Status]));
            Console.WriteLine($"{after.Count(c => c.Status == CredentialStatus.Rotated)} of {after.Count} are rotated.");
        }
        return true;
    }

    /// <summary>Made up like the old ones, so it isn't shown because it never is, not because it matters.</summary>
    private static string NewValue(string kind) => RandomNumberGenerator.GetHexString(kind == nameof(Core.Models.CredentialKind.MachineKeyValidationKey) ? 64 : kind == nameof(Core.Models.CredentialKind.MachineKeyDecryptionKey) ? 48 : 20);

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

    private static async Task<int> RunAsync(ProcessStartInfo program, CancellationToken ct)
    {
        using var p = Process.Start(program)!;
        try { await p.WaitForExitAsync(ct); }
        finally { if (!p.HasExited) p.Kill(entireProcessTree: true); }
        return p.ExitCode;
    }

    /// <summary>In Docker the container is called rekey-demo, so the script finds itself on the right computer. Elsewhere the name is only the demo's.</summary>
    internal static ProcessStartInfo Script(string file, params string[] options)
    {
        var p = new ProcessStartInfo("/bin/sh") { WorkingDirectory = Path.GetDirectoryName(file)!, UseShellExecute = false };
        foreach (var a in options.Prepend(file)) p.ArgumentList.Add(a);
        if (!Environment.MachineName.Equals(Host, StringComparison.OrdinalIgnoreCase)) p.ArgumentList.Add("--any-host");
        return p;
    }

    /// <summary>Made-up findings among real ones would be mistaken for them.</summary>
    internal static string? Blocked(IEnumerable<string> hosts) => hosts.Count(h => !h.Equals(Host, StringComparison.OrdinalIgnoreCase)) is > 0 and var real
        ? $"this project has findings of {real} other computer(s), and the demo would add made-up ones. Start an empty project first ('rekey project new' keeps the current one in a file), or add --mix to do it anyway."
        : null;

    /// <summary>Only the sample folder is read, and nothing but the intake is contacted: no DNS, time server or Azure.</summary>
    internal static ProcessStartInfo Gatherer(string program, string samples, string home, string work)
    {
        var p = new ProcessStartInfo(program) { WorkingDirectory = work, UseShellExecute = false };
        foreach (var a in new[] { "--root", samples, "--host-name", Host, "--no-dns", "--no-timestamp", "--dotnet-user-secrets", "off", "--wait", "30" }) p.ArgumentList.Add(a);
        (p.Environment["HOME"], p.Environment["APPDATA"]) = (home, home);
        p.Environment["DOTNET_BUNDLE_EXTRACT_BASE_DIR"] = Path.Combine(work, "unpacked");
        return p;
    }

    /// <summary>The demo's config and token. Nobody can send as the demo afterwards.</summary>
    internal static void CleanUp(Deployment d)
    {
        File.Delete(Path.Combine(d.Gatherers, Host + ".json"));
        var tokens = UploadToken.Load(d.Tokens);
        if (tokens.RemoveAll(t => t.Name.Equals(Host, StringComparison.OrdinalIgnoreCase)) > 0) UploadToken.Save(d.Tokens, tokens);
    }

    private static async Task WaitForAsync(Uri intake, CancellationToken ct)
    {
        for (var until = DateTime.UtcNow.AddMinutes(1); ; await Task.Delay(1000, ct))
        {
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(intake.IdnHost, intake.Port, ct);
                return;
            }
            catch (SocketException ex) when (DateTime.UtcNow > until) { throw new InvalidOperationException($"The intake at {intake.GetLeftPart(UriPartial.Authority)} doesn't answer ({ex.Message}). Start it first: 'rekey serve', or with Docker 'docker compose up -d'."); }
            catch (SocketException) { }
        }
    }
}
