using System.Security.Cryptography;
using CredRemediation.Core.Bundles;
using CredRemediation.Store;

namespace CredRemediation.Tool;

/// <summary>Decrypts and loads bundle files; shared by 'ingest' and the long-running 'watch' intake.</summary>
internal sealed class Intake(CredentialStore store, Func<RSA> privateKey, bool storeSecretValues)
{
    private RSA? _rsa;

    /// <summary>
    /// Loads one bundle. Checks its SHA-256 against <paramref name="expectedSha256"/> and against a "&lt;file&gt;.sha256"
    /// sidecar written by credgather, when either is present. Returns a one-line summary.
    /// </summary>
    public string IngestFile(string file, string? expectedSha256 = null)
    {
        var bytes = File.ReadAllBytes(file);
        var hash = BundleSerializer.FileHash(bytes);
        var sidecar = file + ".sha256";
        if (File.Exists(sidecar))
        {
            var recorded = File.ReadAllText(sidecar).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            expectedSha256 ??= recorded;
            if (!string.Equals(recorded, hash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException($"{Path.GetFileName(file)}: SHA-256 is {hash} but its .sha256 file says {recorded}. The file changed in transit; not ingested.");
        }
        if (expectedSha256 is not null && !string.Equals(expectedSha256.Trim(), hash, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException($"{Path.GetFileName(file)}: SHA-256 is {hash}, expected {expectedSha256}. The file changed in transit; not ingested.");

        BundleSerializer.ReadEnvelope(bytes);
        _rsa ??= privateKey();
        var bundle = BundleSerializer.Read(bytes, _rsa);
        var r = store.Ingest(bundle, Path.GetFullPath(file), storeSecretValues, hash);
        return r.AlreadyIngested
            ? $"{Path.GetFileName(file)}: already ingested (bundle {r.BundleId})"
            : $"{Path.GetFileName(file)} (sha256 {hash[..16]}…, {(expectedSha256 is null ? "not verified" : "verified")}): host {r.Host}, " +
              $"{r.Findings} finding(s), {r.NewCredentials} new credential(s)" +
              (r.Rotated > 0 ? $", {r.Rotated} rotated (value changed)" : "") + (r.PartlyRotated > 0 ? $", {r.PartlyRotated} partly rotated (old value still elsewhere)" : "") +
              (r.Reappeared > 0 ? $", {r.Reappeared} SEEN AGAIN AFTER ROTATION" : "") + (r.Errors > 0 ? $", {r.Errors} gather error(s)" : "");
    }

    /// <summary>
    /// Looks for credentials that seem to be the same account. Links them only when <paramref name="apply"/> is set; otherwise they wait
    /// for a person to approve them. Returns a line to show, or null when there is nothing new.
    /// </summary>
    public async Task<string?> MatchAsync(bool apply, CancellationToken ct)
    {
        var dns = (await store.LinkByDnsAsync(new DnsLinkOptions { DryRun = !apply }, ct)).Where(x => !x.AlreadyLinked).ToList();
        var secret = store.LinkBySecret(dryRun: !apply).Where(x => !x.AlreadyLinked && x.Method == "same-secret").ToList();
        if (dns.Count + secret.Count == 0) return null;
        return apply
            ? $"Linked {dns.Count + secret.Count} new group(s) of matching credentials. See 'credrem groups'."
            : $"Possible links to review: {dns.Count} by DNS, {secret.Count} by same secret. Nothing was linked. Approve them in the viewer's DNS and linking panel.";
    }

    public void Dispose() => _rsa?.Dispose();

    /// <summary>
    /// Watches a folder: each *.credbundle that has stopped changing is ingested, then moved to processed/ (or failed/ with
    /// a .error.txt beside it). Senders should copy under another name and rename to .credbundle when complete.
    /// </summary>
    public async Task WatchAsync(string inbox, TimeSpan interval, bool once, bool autoLink, Serilog.ILogger log, CancellationToken ct)
    {
        var processed = Directory.CreateDirectory(Path.Combine(inbox, "processed")).FullName;
        var failed = Directory.CreateDirectory(Path.Combine(inbox, "failed")).FullName;
        log.Information("Watching {Inbox} every {Seconds:0}s for *.credbundle", Path.GetFullPath(inbox), interval.TotalSeconds);
        while (!ct.IsCancellationRequested)
        {
            var ingested = 0;
            foreach (var file in Directory.GetFiles(inbox, "*.credbundle").OrderBy(f => f, StringComparer.Ordinal))
            {
                // Skip files still being written.
                if (!once && DateTime.UtcNow - File.GetLastWriteTimeUtc(file) < TimeSpan.FromSeconds(5)) continue;
                try
                {
                    log.Information("{Summary}", IngestFile(file));
                    Move(file, processed);
                    ingested++;
                }
                catch (Exception ex) when (ex is InvalidDataException or CryptographicException or IOException or FormatException or System.Text.Json.JsonException)
                {
                    log.Warning("{File}: FAILED - {Reason}", Path.GetFileName(file), ex.Message);
                    Move(file, failed);
                    await File.WriteAllTextAsync(Path.Combine(failed, Path.GetFileName(file) + ".error.txt"), ex.Message + Environment.NewLine, ct);
                }
            }
            if (ingested > 0 && await MatchAsync(autoLink, ct) is { } matches) log.Information("{Matches}", matches);
            if (ingested > 0)
            {
                var sum = store.Summary();
                log.Information("Database: {Credentials} credential(s), {NeedsRotation} to rotate, {Rotated} rotated, {Hosts} host(s), {Groups} linked group(s).",
                    sum.Credentials, sum.NeedsRotation, sum.Rotated, sum.Hosts, sum.Groups);
            }
            if (once) return;
            try { await Task.Delay(interval, ct); } catch (OperationCanceledException) { return; }
        }
    }

    private static void Move(string file, string folder)
    {
        foreach (var f in new[] { file, file + ".sha256" }.Where(File.Exists))
        {
            var dest = Path.Combine(folder, Path.GetFileName(f));
            if (File.Exists(dest)) dest = Path.Combine(folder, $"{Path.GetFileNameWithoutExtension(f)}-{DateTime.UtcNow:yyyyMMddHHmmss}{Path.GetExtension(f)}");
            File.Move(f, dest);
        }
    }
}
