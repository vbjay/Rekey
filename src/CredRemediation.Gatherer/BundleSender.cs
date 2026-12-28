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
