using CredRemediation.Core;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Transport;

namespace CredRemediation.Gatherer;

/// <summary>Sends finished bundles and says what became of them. The numbers are the program's exit codes.</summary>
internal static class BundleSender
{
    public const int Failed = 4, Held = 9;

    public static async Task<(GathererConfig Config, IReadOnlyList<Uri> AlsoTried)> FindAsync(GathererConfig config, Serilog.ILogger log, CancellationToken ct)
    {
        var (reached, alsoTried) = await IntakeFinder.FindAsync(config, log, ct);
        Console.WriteLine($"Uploading to {reached.IntakeUrl} ...{(reached == config ? "" : $" (from here, that is {config.IntakeUrl})")}");
        return (reached, [.. alsoTried]);
    }

    /// <summary>
    /// Before anything is read: sends this computer's name and fingerprint, and waits until someone allows it. Null: go on. That is also the answer when the intake can't
    /// be reached, because the bundle can then be carried by hand; the intake checks its computer all the same.
    /// </summary>
    public static async Task<int?> CheckInAsync(GathererConfig config, Core.Models.HostInfo host, System.Security.Cryptography.RSA key, TimeSpan wait, Serilog.ILogger log, CancellationToken ct)
    {
        var hello = new Core.Models.GatherBundle { CheckIn = true, Host = new() { MachineName = host.MachineName, Fqdn = host.Fqdn, Identity = host.Identity, IdentityVersion = host.IdentityVersion } };
        using var bytes = new MemoryStream();
        BundleSerializer.Write(bytes, hello, key, config.UploadToken);
        var fingerprint = Core.Gathering.MachineIdentity.Short(host.Identity ?? []);
        Console.WriteLine($"Check-in:  {host.MachineName}, fingerprint {fingerprint}. Nothing has been read yet.");
        var sent = await BundleUploader.UploadAsync(config, bytes.ToArray(), $"{hello.BundleId}.credbundle", log, attempts: 1, ct: ct);
        if (!sent.Ok && sent.StatusCode is >= 400 and < 500)
        {
            Console.Error.WriteLine($"Stopping, nothing was gathered: the intake refused this computer's check-in ({sent.StatusCode}): {PlainText.OneLine(sent.Message)}");
            return Failed;
        }
        if (!sent.Ok)
        {
            Console.Error.WriteLine($"WARNING: the intake can't be asked whether this computer may send: {PlainText.OneLine(sent.Message)} Gathering anyway; the bundle stays here if it can't be sent.");
            return null;
        }
        var said = false;
        // Someone can only allow it once the intake has got to it, so that is when the wait begins.
        for (var until = DateTime.UtcNow + TimeSpan.FromMinutes(10); ; await Task.Delay(TimeSpan.FromSeconds(3), ct))
        {
            var (state, reason) = await BundleUploader.WaitForResultAsync(config, hello.BundleId, TimeSpan.FromSeconds(30), ct);
            if (state == BundleState.Loaded)
            {
                Console.WriteLine("Allowed:   the intake knows this computer. Gathering now.");
                return null;
            }
            if (state is null)
            {
                Console.Error.WriteLine("Stopping, nothing was gathered: someone deleted this computer's check-in at the intake, or the intake can't be reached any more.");
                return Held;
            }
            if (state == BundleState.Held && !said)
            {
                said = true;
                until = DateTime.UtcNow + wait;
                Console.Error.WriteLine($"Waiting:   {PlainText.OneLine((reason ?? "").Replace("NOT LOADED: ", ""))}");
                if (wait > TimeSpan.Zero) Console.Error.WriteLine($"           Allow it on its warning card in the viewer, where the fingerprint must be {fingerprint} too. This waits up to {wait.TotalMinutes:0} minute(s) (--wait).");
            }
            if (DateTime.UtcNow < until) continue;
            Console.Error.WriteLine(said ? "Stopping, nothing was gathered: this computer isn't allowed yet. Run this again once it is."
                : "Stopping, nothing was gathered: the intake is too busy to answer. Run this again later.");
            return Held;
        }
    }

    public static async Task<int> SendAsync(GathererConfig config, IReadOnlyList<Uri> alsoTried, string path, Guid bundleId, bool keep, Serilog.ILogger log, CancellationToken ct)
    {
        var result = await BundleUploader.UploadAsync(config, path, log, ct);
        if (!result.Ok)
        {
            Console.Error.WriteLine($"Upload FAILED ({(result.StatusCode == 0 ? "no response" : result.StatusCode.ToString())}): {PlainText.OneLine(result.Message)}");
            if (result.StatusCode == 0 && alsoTried.Count > 0)
                Console.Error.WriteLine($"  Also tried {string.Join(" and ", alsoTried.Select(u => u.GetLeftPart(UriPartial.Authority)))}. Is the intake running, and does the firewall of its computer let this port in?");
            Console.Error.WriteLine($"The encrypted bundle is still at {Path.GetFullPath(path)}. Send it later with --resend, or copy it to the intake inbox by hand.");
            return Failed;
        }
        Console.WriteLine("Uploaded:  the intake received it and is checking it ...");
        var (state, reason) = await BundleUploader.WaitForResultAsync(config, bundleId, TimeSpan.FromSeconds(30), ct);
        if (state == BundleState.Held)
        {
            Console.Error.WriteLine($"HELD:      the intake received it but did not load it. {PlainText.OneLine((reason ?? "").Replace("NOT LOADED: ", ""))}");
            Console.Error.WriteLine($"Kept:      {Path.GetFullPath(path)}. The intake has a copy, which it can load once that is solved. If the copy was deleted there, run this with --resend.");
            return Held;
        }
        Console.WriteLine(state == BundleState.Loaded ? "Loaded:    the findings are in the intake's database."
            : $"           It hasn't said yet whether it loaded it. {(state == BundleState.Pending ? reason : null) ?? "If it doesn't, the viewer shows why."}");
        if (state == BundleState.Loaded && !keep) Delete(path);
        else Console.WriteLine($"Kept:      {Path.GetFullPath(path)}");
        return 0;
    }

    /// <summary>Sends a bundle, or all in a folder, oldest first. One that was loaded in the meantime isn't sent again.</summary>
    public static async Task<int> ResendAsync(GathererConfig config, string where, bool keep, Serilog.ILogger log, CancellationToken ct)
    {
        var files = File.Exists(where) ? [new FileInfo(where)]
            : Directory.Exists(where) ? new DirectoryInfo(where).GetFiles("*.credbundle").OrderBy(f => f.LastWriteTimeUtc).ToList() : [];
        if (files.Count == 0)
        {
            Console.Error.WriteLine($"There is no bundle to send in {Path.GetFullPath(where)}.");
            return 2;
        }
        var (reached, alsoTried) = await FindAsync(config, log, ct);
        var worst = 0;
        foreach (var f in files)
        {
            Console.WriteLine($"Bundle:    {f.FullName}");
            int code;
            try
            {
                var id = BundleSerializer.ReadHeader(f.FullName).BundleId;
                if ((await BundleUploader.WaitForResultAsync(reached, id, TimeSpan.Zero, ct)).State == BundleState.Loaded)
                {
                    Console.WriteLine("Loaded:    earlier, so it isn't sent again.");
                    if (!keep) Delete(f.FullName);
                    continue;
                }
                code = await SendAsync(reached, alsoTried, f.FullName, id, keep, log, ct);
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Not sent:  {ex.Message}");
                code = Failed;
            }
            if (worst != Failed && code != 0) worst = code;
        }
        return worst;
    }

    private static void Delete(string path)
    {
        try
        {
            File.Delete(path);
            File.Delete(path + ".sha256");
            Console.WriteLine("Deleted:   the local copy, since the intake has it (--no-delete-after-upload keeps it)");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"WARNING: the bundle was loaded, but its local copy couldn't be deleted: {ex.Message}");
        }
    }
}
