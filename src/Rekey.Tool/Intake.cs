using System.Security.Cryptography;
using Rekey.Core.Bundles;
using Rekey.Core.Logging;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>What became of a bundle that was loaded: the line to show, and the facts for the log.</summary>
internal sealed record IngestOutcome(string Summary, IngestResult Result, string? TokenName, LoadedParts Parts);

/// <summary>What went by while a bundle was loaded, for the log: counts, and the first findings and problems without their values.</summary>
internal sealed class LoadedParts
{
    public const int Most = 2000;
    public int FilesRead { get; private set; }
    public int FindingsRead { get; private set; }
    public List<Finding> Findings { get; } = [];
    public List<GatherError> Errors { get; } = [];
    public List<AnalyzerLogEntry> Log { get; } = [];
    public List<GathererLogEntry> Said { get; } = [];
    public SortedDictionary<string, (int Findings, HashSet<int> Files)> Analyzers { get; } = new(StringComparer.Ordinal);

    public IEnumerable<BundlePart> Of(IEnumerable<BundlePart> parts)
    {
        foreach (var p in parts)
        {
            if (p.File is not null) FilesRead++;
            if (p.Error is { } e && Errors.Count < Most) Errors.Add(e);
            if (p.Log is { } l && Log.Count < Most) Log.Add(l);
            if (p.Said is { } s && Said.Count < Most) Said.Add(s);
            if (p.Finding is { } f)
            {
                FindingsRead++;
                var (n, files) = Analyzers.TryGetValue(f.Analyzer, out var a) ? a : (0, []);
                files.Add(f.FilePath.GetHashCode()); // only to count them
                Analyzers[f.Analyzer] = (n + 1, files);
                if (Findings.Count < Most) Findings.Add(f with { Hash = null });
            }
            yield return p;
        }
    }
}

/// <summary>Decrypts and loads bundle files; shared by 'ingest' and the long-running 'watch' intake.</summary>
/// <param name="timestampCertificates">Time servers trusted to confirm dates. When there are any, bundles that weren't uploaded need a timestamp.</param>
/// <param name="tokens">The intake's upload tokens, to check signatures with. Null when there is no deployment to take them from: signatures are then not checked.</param>
/// <param name="lookup">Asks DNS for a computer's addresses (<see cref="Arrival.LookUp"/>). Null: arrivals aren't compared with the network.</param>
internal sealed class Intake(CredentialStore store, Func<RSA> privateKey, Func<IReadOnlyList<UploadToken>>? tokens = null,
    IReadOnlyCollection<string>? timestampCertificates = null, Func<string, IReadOnlyList<System.Net.IPAddress>>? lookup = null)
{
    private const int MaxAttempts = 5;
    /// <summary>Beside a bundle's place in processing/: the intake stopped while it was loading it, once.</summary>
    private const string Again = ".again";
    private RSA? _rsa;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, System.Diagnostics.ActivityContext> _uploaded = new();
    private Serilog.ILogger? _log;

    /// <summary>The server checked this file's token when it arrived. Kept in memory only, so a file dropped in the inbox can't claim it.</summary>
    public void Uploaded(string fileHash, string? name = null, System.Net.IPAddress? from = null)
    {
        if (from is not null) _from[fileHash] = from;
        _uploaded[fileHash] = System.Diagnostics.Activity.Current?.Context ?? default;
        if (name is not null) (_complete[name], _traces[name]) = (true, System.Diagnostics.Activity.Current?.Context ?? default);
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, System.Net.IPAddress> _from = new();

    private readonly Dictionary<string, (DateTime At, Func<IReadOnlyList<System.Net.IPAddress>> Answer)> _answers = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Asks once for a queue of bundles from the same computer, also when DNS doesn't answer.</summary>
    private IReadOnlyList<System.Net.IPAddress> LookUp(string name)
    {
        if (!_answers.TryGetValue(name, out var a) || DateTime.UtcNow - a.At > TimeSpan.FromMinutes(5))
        {
            if (_answers.Count > 1000) _answers.Clear();
            try { var found = lookup!(name); a.Answer = () => found; }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OperationCanceledException) { a.Answer = () => throw ex; }
            _answers[name] = a with { At = DateTime.UtcNow };
        }
        return a.Answer();
    }

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, System.Diagnostics.ActivityContext> _traces = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Files the server wrote itself: nobody is still copying them.</summary>
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _complete = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>How far ahead a gatherer's clock may be. A bundle from the future would outrank every real gather after it.</summary>
    public static readonly TimeSpan ClockAllowance = TimeSpan.FromMinutes(10);

    /// <summary>
    /// Loads one bundle. Checks its SHA-256 against <paramref name="expectedSha256"/> and against a "&lt;file&gt;.sha256"
    /// sidecar written by rekey-scan, when either is present. Returns a one-line summary.
    /// <paramref name="accept"/>: a person checked where the bundle came from, so load it although it would be held, and remember its computer.
    /// </summary>
    public string IngestFile(string file, string? expectedSha256 = null, bool accept = false) =>
        Spans.Run("load bundle", _ =>
        {
            using var s = File.OpenRead(file);
            return Load(file, s, Check(file, s, expectedSha256, accept)).Summary;
        });

    /// <param name="Head">The bundle without its lists, with the confirmed dates.</param>
    /// <param name="Reasons">Why it would have been held, had nobody accepted it.</param>
    private sealed record Checked(BundleSerializer.Envelope Envelope, GatherBundle Head, bool HashKnown, string Signer, string? TokenName, DateTimeOffset? Started, DateTimeOffset? Finished, IReadOnlyList<string> Reasons, bool Accepted, Arrival? Arrival);

    /// <summary>
    /// Everything that decides whether a bundle may be loaded: its hash, signature, dates and computer. Goes through the whole file but keeps none of it,
    /// and decrypts only the first entry. The database isn't changed.
    /// </summary>
    private Checked Check(string file, Stream content, string? expectedSha256 = null, bool accept = false)
    {
        var env = BundleSerializer.ReadEnvelope(content);
        var hash = env.FileHash;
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

        var (signer, tokenName, held) = Spans.Run("check signature", _ => CheckSignature(env, hash)); // before anything is decrypted
        _rsa ??= privateKey();
        using var reader = BundleSerializer.Open(content, _rsa, env);
        var bundle = reader.Head;
        System.Diagnostics.Activity.Current?.With("BundleId", bundle.BundleId).With("Host", IntakeServer.Printable(bundle.Host.MachineName));
        _log?.Debug("Bundle {BundleId}: {Bytes} bytes, made by rekey-scan {GathererVersion}", bundle.BundleId, content.Length, bundle.GathererVersion);
        // Without a time server set, none is needed, but timestamps from the public ones still count ('rekey-scan --timestamp').
        var needed = timestampCertificates is { Count: > 0 };
        var trusted = needed ? timestampCertificates! : [PublicTimeServers.Setting];
        var (end, undated) = needed || env.Timestamp is not null ? BundleTimestamp.Check(env, trusted) : (null, null);
        BundleTimestamp.Stamp? start = null;
        if (end is not null)
        {
            bundle = bundle with { GatheredAtUtc = end.Time };
            (start, undated) = BundleTimestamp.CheckStart(bundle, end.Time, trusted);
        }
        var (startStamped, stamped) = (start?.Time, end?.Time);
        var began = startStamped ?? bundle.StartedAtUtc;
        var details = bundle.Metadata?.DeepClone().AsObject() ?? [];
        var dates = new System.Text.Json.Nodes.JsonObject // written here, so it says what this intake checked and not what the bundle claims
        {
            ["readingStarted"] = began?.ToUniversalTime().ToString("u"), ["startConfirmed"] = startStamped is not null,
            ["finished"] = bundle.GatheredAtUtc.ToUniversalTime().ToString("u"), ["finishConfirmed"] = stamped is not null,
            // Whoever signed the timestamps, from the certificate itself. Normally one server for both.
            ["timeServers"] = new System.Text.Json.Nodes.JsonArray([.. new[] { start, end }.OfType<BundleTimestamp.Stamp>().DistinctBy(x => x.CertificateSha256).Select(x => new System.Text.Json.Nodes.JsonObject
            {
                ["name"] = x.CertificateName, ["certificateSha256"] = x.CertificateSha256, ["certificateExpires"] = x.CertificateExpires.ToString("u"),
            })]),
        };
        if (startStamped is null || stamped is null)
            dates["notConfirmedBecause"] = undated ?? "no trusted time server was set when this bundle was loaded; these times come from the scanned computer's own clock";
        details["dates"] = dates;
        bundle = bundle with { Metadata = details };
        if (bundle.CheckIn != true && bundle.GatheredAtUtc > DateTimeOffset.UtcNow + ClockAllowance)
            throw new InvalidDataException($"{Path.GetFileName(file)}: dated {bundle.GatheredAtUtc:u}, which is in the future; not ingested. Check the clock on the machine it came from and gather again.");
        var name = bundle.Host.MachineName;
        var identity = bundle.Host.Identity ?? [];
        var version = bundle.Host.IdentityVersion;
        if (identity.Count > 0 && !Core.Gathering.MachineIdentity.IsKnownVersion(version))
            throw new InvalidDataException($"NOT LOADED: this bundle for {IntakeServer.Printable(name)} uses machine fingerprint version {version}, which this rekey doesn't know. Update rekey, then ingest it again.");
        var reasons = new List<string>();
        if (held is not null) reasons.Add(held);
        // An upload without a timestamp had its date checked against this computer's clock when it arrived.
        if (bundle.CheckIn != true && needed && undated is not null && !_uploaded.ContainsKey(hash)) reasons.Add($"its date isn't confirmed: {undated}");
        // 'rekey ingest' on a database of its own has no deployment, and so no list: whoever runs it picked the file.
        if ((tokens is not null || store.AllowedNames().Count > 0) && !store.IsAllowed(name, bundle.Host.Fqdn)) reasons.Add(HeldUploads.NotAllowed);
        if (identity.Count == 0) reasons.Add("it doesn't say which computer it came from (made by an older rekey-scan)");
        else if (store.MachineDifferences(name, identity, version) is { Count: > 0 } differs)
            reasons.Add($"it comes from a different computer than the {IntakeServer.Printable(name)} seen before (other {string.Join(", ", differs)})");
        _log?.Debug("Bundle {BundleId}: {Signer}; made {GatheredAt:u}, start confirmed {StartConfirmed}, finish confirmed {FinishConfirmed}; fingerprint version {FingerprintVersion} with {FingerprintParts} part(s); reasons to hold it: {HoldReasons}",
            bundle.BundleId, signer, bundle.GatheredAtUtc, startStamped is not null, stamped is not null, version, identity.Count, reasons);
        if (reasons.Count > 0 && !accept && bundle.CheckIn == true)
            throw new InvalidDataException($"NOT LOADED: {IntakeServer.Printable(name)} with fingerprint {Core.Gathering.MachineIdentity.Short(identity)} wants to send its findings, but may not yet, because {string.Join(", and ", reasons)}. " +
                $"If you know where it came from, accept it: rekey accept {bundle.BundleId} --dir <setup folder>");
        if (reasons.Count > 0 && !accept)
            throw new InvalidDataException($"NOT LOADED: this bundle for {IntakeServer.Printable(name)} is held because {string.Join(", and ", reasons)}. " +
                $"If you know where it came from, accept it: rekey accept {bundle.BundleId} --dir <setup folder>");
        // Only now: a name in a bundle that isn't trusted is never looked up.
        var arrival = lookup is null || bundle.CheckIn == true ? null : Spans.Run("compare addresses", _ => Arrival.Check(bundle.Host, _from.TryGetValue(hash, out var from) ? from : null, LookUp));
        details.Remove(AddressWarning.Section); // only the intake writes that
        if (arrival is not null) details[AddressWarning.Section] = arrival.ToJson();
        return new(env, bundle, expectedSha256 is not null, signer, tokenName, startStamped, stamped, reasons, accept, arrival);
    }

    /// <summary>Reads a checked bundle entry by entry into the database. When the file isn't the one that was checked, or any entry is bad, nothing of it stays.</summary>
    private IngestOutcome Load(string file, Stream content, Checked ok)
    {
        var (bundle, hash, startStamped, stamped, reasons) = (ok.Head, ok.Envelope.FileHash, ok.Started, ok.Finished, ok.Reasons);
        var name = bundle.Host.MachineName;
        using var reader = BundleSerializer.Open(content, _rsa, ok.Envelope);
        var parts = new LoadedParts();
        if (bundle.CheckIn == true)
        {
            if (reader.Parts().Any()) throw new InvalidDataException("NOT LOADED: this says it is only a check-in, but it holds more.");
            // From here on the name belongs to this computer.
            store.RememberMachine(name, bundle.Host.Identity ?? [], bundle.Host.IdentityVersion, replace: ok.Accepted);
            if (ok.Accepted && !store.IsAllowed(name, bundle.Host.Fqdn)) store.AddAllowedHosts([name]);
            _uploaded.TryRemove(hash, out _);
            _from.TryRemove(hash, out _);
            return new($"{IntakeServer.Printable(name)} checked in and may send its findings", new(bundle.BundleId, name, false, 0, 0, 0, 0), ok.TokenName, parts);
        }
        var r = store.Ingest(bundle, parts.Of(reader.Parts()), Path.GetFullPath(file), hash);
        _log?.Debug("Bundle {BundleId}: {Files} file(s), {Findings} finding(s) and {GatherErrors} gather error(s) read", bundle.BundleId, parts.FilesRead, parts.FindingsRead, r.Errors);
        store.RememberMachine(name, bundle.Host.Identity ?? [], bundle.Host.IdentityVersion, replace: ok.Accepted);
        if (ok.Accepted && !store.IsAllowed(name, bundle.Host.Fqdn)) store.AddAllowedHosts([name]); // so its next one isn't held for that again
        if (ok.Arrival is { } a)
        {
            if (!r.AlreadyIngested) store.SaveArrivalLookup(name, a.Name, a.Dns, a.DnsError);
            if (a.Problem is not null) _log?.Audit("Address").ForContext("BundleId", bundle.BundleId).Warning("{Host}: {Problem}", IntakeServer.Printable(name), a.Problem);
        }
        _uploaded.TryRemove(hash, out _);
        _from.TryRemove(hash, out _);
        return new(r.AlreadyIngested
            ? $"{Path.GetFileName(file)}: already ingested (bundle {r.BundleId})"
            : $"{Path.GetFileName(file)} (sha256 {hash[..16]}…, {(ok.HashKnown ? "verified" : "not verified")}, {ok.Signer}{(stamped is null ? "" : startStamped is null ? $", timestamped {stamped:u}, start not confirmed" : $", read from {startStamped:u} to {stamped:u}")}): host {r.Host}, " +
              $"{r.Findings} finding(s), {r.NewCredentials} new credential(s)" +
              (r.Rotated > 0 ? $", {r.Rotated} rotated (value changed)" : "") + (r.PartlyRotated > 0 ? $", {r.PartlyRotated} partly rotated (old value still elsewhere)" : "") +
              (r.Reappeared > 0 ? $", {r.Reappeared} SEEN AGAIN AFTER ROTATION" : "") + (r.Errors > 0 ? $", {r.Errors} gather error(s)" : "") + (reasons.Count > 0 ? $"; accepted although {string.Join(", and ", reasons)}" : ""), r, ok.TokenName, parts);
    }

    /// <summary>Who signed the bundle, and why it should be held, if it should. A wrong signature (changed or forged file) or a revoked token is never loaded.</summary>
    private (string Signer, string? TokenName, string? Held) CheckSignature(BundleSerializer.Envelope env, string fileHash)
    {
        if (tokens is null) return ("signature not checked", null, null);
        if (env.Signature is null || env.TokenId is null) return ("not signed", null, "it isn't signed with an upload token");
        var token = tokens().FirstOrDefault(t => BundleSignature.TokenId(t.Sha256) == env.TokenId);
        if (token is null) return ("signed by an unknown token", null, "it was signed with a token this intake didn't issue");
        if (!BundleSignature.Verify(env, token.Sha256))
            throw new InvalidDataException($"NOT LOADED: the signature is wrong for token '{token.Name}'. The file was changed or forged; gather again.");
        // Same rule as an upload, and nobody can wave it through. An upload that arrived before the token was revoked was allowed, so it still loads.
        if (token.RevokedAtUtc is not null && !_uploaded.ContainsKey(fileHash))
            throw new InvalidDataException($"NOT LOADED: token '{token.Name}', which signed this bundle, was revoked. Gather again with a new config.");
        return ($"signed with token '{token.Name}'", token.Name, null);
    }

    /// <summary>
    /// Looks for credentials that seem to be the same account. Links them only when <paramref name="apply"/> is set; otherwise they wait
    /// for a person to approve them. Returns a line to show, or null when there is nothing new.
    /// </summary>
    public async Task<string?> MatchAsync(bool apply, CancellationToken ct)
    {
        var dns = (await store.LinkByDnsAsync(new DnsLinkOptions { DryRun = !apply }, ct)).Where(x => !x.AlreadyLinked).ToList();
        var secret = store.LinkBySecret(dryRun: !apply).Where(x => !x.AlreadyLinked && x.Method == "same-secret").ToList();
        // After the others, so what they linked isn't counted again.
        var setting = store.LinkBySetting(dryRun: !apply).Where(x => !x.AlreadyLinked).ToList();
        if (dns.Count + secret.Count + setting.Count == 0) return null;
        var waiting = dns.Concat(setting).Count(x => x.SecretsDiffer);
        return apply
            ? $"Linked {dns.Count + secret.Count + setting.Count - waiting} new group(s) of matching credentials. See 'rekey groups'."
                + (waiting > 0 ? $" {waiting} match(es) by DNS or setting were not linked, because their secrets differ. Look at them in the viewer's DNS and linking panel." : "")
            : $"Possible links to review: {dns.Count} by DNS, {secret.Count} by same secret, {setting.Count} by same setting. Nothing was linked. Approve them in the viewer's DNS and linking panel.";
    }

    public void Dispose() => _rsa?.Dispose();

    /// <summary>
    /// Watches a folder: each *.credbundle that has stopped changing is checked, one at a time, first come first served. When it may be loaded it moves to
    /// processing/, from there into the database, and then to processed/. Otherwise it moves to failed/, with a .error.txt beside it. Uploads being written have another ending (see <see cref="BundleQueue"/>).
    /// Senders should copy under another name and rename to .credbundle when complete.
    /// </summary>
    public async Task WatchAsync(string inbox, TimeSpan interval, bool once, bool autoLink, Serilog.ILogger log, CancellationToken ct)
    {
        _log = log;
        var processed = Directory.CreateDirectory(Path.Combine(inbox, "processed")).FullName;
        var failed = Directory.CreateDirectory(Path.Combine(inbox, "failed")).FullName;
        var processing = Directory.CreateDirectory(Path.Combine(inbox, BundleQueue.Processing)).FullName;
        foreach (var left in new DirectoryInfo(inbox).GetFiles("*" + BundleQueue.Pending).Where(f => f.LastWriteTimeUtc < DateTime.UtcNow.AddHours(-1))) left.Delete(); // cut off long ago
        var seen = new Dictionary<string, (long Length, DateTime Written, DateTime Looked, DateTime Came)>(StringComparer.OrdinalIgnoreCase);
        var progress = QueueStatus.Progress.Read(inbox) with { Current = null, Loaded = 0, Held = 0 };
        progress.Save(inbox);
        var checkIns = 0; // of these there is nothing to match
        var attempts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var left in BundleQueue.InOrder(processing)) Interrupted(left.FullName);
        log.Information("Watching {Inbox} for *.credbundle, and looking every {Seconds:0}s in any case", Path.GetFullPath(inbox), interval.TotalSeconds);
        try
        {
            await foreach (var _ in BundleQueue.ChangesAsync(inbox, interval, ct))
            {
                if (!await RoundAsync()) await Task.Delay(interval, ct); // moving it back is an event too, and it needs some time
                if (once) return;
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }

        // False: a bundle has to be tried again later.
        async Task<bool> RoundAsync()
        {
            var again = false;
            // Whatever goes wrong with one bundle or one round, the intake keeps running for the others.
            try
            {
                var ingested = 0;
                while (!ct.IsCancellationRequested && Next() is { } next)
                {
                    (progress = progress with { Current = Path.GetFileName(next) }).Save(inbox);
                    var before = checkIns;
                    var loaded = Process(next);
                    progress = progress with { Current = null };
                    if (loaded is { } ok) progress = progress with { Loaded = progress.Loaded + (ok ? 1 : 0), Held = progress.Held + (ok ? 0 : 1), LatestUtc = DateTime.UtcNow };
                    progress.Save(inbox);
                    if (again = loaded is null) break; // it keeps its place, and the others wait for it
                    if (loaded == true && checkIns == before) ingested++;
                }
                // The next ones are counted from zero.
                if (progress.Loaded + progress.Held > 0 && BundleQueue.InOrder(inbox).Count == 0) (progress = progress with { Loaded = 0, Held = 0 }).Save(inbox);
                using var matching = ingested > 0 ? Spans.Start("look for matching credentials") : null;
                if (ingested > 0 && await MatchAsync(autoLink, ct) is { } matches) log.Information("{Matches}", matches);
                if (ingested > 0)
                {
                    var sum = store.Summary();
                    log.Information("Database: {Credentials} credential(s), {NeedsRotation} to rotate, {Rotated} rotated, {Hosts} host(s), {Groups} linked group(s).",
                        sum.Credentials, sum.NeedsRotation, sum.Rotated, sum.Hosts, sum.Groups);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.Error("The inbox check stopped early and will run again: {ErrorType}: {Error}", ex.GetType().Name, ex.Message);
            }
            return !again || once;
        }

        // The one that came first, of those that are complete.
        string? Next()
        {
            var now = DateTime.UtcNow;
            var files = BundleQueue.InOrder(inbox);
            foreach (var f in files) // a copied file can have an old date, so it counts from when it was first seen
                if (!seen.TryGetValue(f.FullName, out var before)) seen[f.FullName] = (f.Length, f.LastWriteTimeUtc, now, now);
                else if (before.Length != f.Length || before.Written != f.LastWriteTimeUtc) seen[f.FullName] = (f.Length, f.LastWriteTimeUtc, now, before.Came);
            foreach (var gone in seen.Keys.Except(files.Select(f => f.FullName)).ToList()) seen.Remove(gone);
            // Files still being copied are skipped: it must look the same twice, and some programs set the old date before they are done.
            return files.Where(f => once || _complete.ContainsKey(f.Name) || now - seen[f.FullName].Looked >= TimeSpan.FromSeconds(1) && now - f.LastWriteTimeUtc >= TimeSpan.FromSeconds(5))
                .OrderBy(f => seen[f.FullName].Came).FirstOrDefault()?.FullName; // the files' own order among those first seen together
        }

        // True: loaded. False: set aside. Null: not now.
        bool? Process(string file)
        {
            var name = Path.GetFileName(file);
            var at = file; // moves along
            var about = Guid.TryParse(Path.GetFileNameWithoutExtension(file), out var id) ? log.ForContext("BundleId", id) : log; // uploads are named after their bundle
            System.Diagnostics.Activity? span = null;
            try
            {
                // Part of the upload's trace when it came that way.
                span = Spans.Start("load bundle", parent: _traces.TryGetValue(name, out var upload) ? upload : default).With("File", name);
                Checked ok;
                using (var content = File.OpenRead(at)) ok = Spans.Run("check bundle", _ => Check(at, content));
                at = Move(at, processing);
                IngestOutcome loaded;
                using (var content = File.OpenRead(at)) loaded = Load(file, content, ok);
                span.With("Outcome", loaded.Result.AlreadyIngested ? "AlreadyLoaded" : "Loaded");
                var r = loaded.Result;
                if (ok.Head.CheckIn == true) checkIns++;
                else Details(log, r, loaded.Parts);
                log.Audit("Load").ForContext("BundleId", r.BundleId).ForContext("Host", r.Host).ForContext("TokenName", loaded.TokenName)
                    .ForContext("Findings", r.Findings).ForContext("NewCredentials", r.NewCredentials).ForContext("Rotated", r.Rotated)
                    .ForContext("Reappeared", r.Reappeared).ForContext("GatherErrors", r.Errors).ForContext("Outcome", r.AlreadyIngested ? "AlreadyLoaded" : "Loaded")
                    .Information("{Summary}", loaded.Summary);
                at = Move(at, processed);
                Forget();
                return true;
            }
            catch (Exception ex)
            {
                span.Fail(ex);
                // A busy file or database is not the bundle's fault: try again before giving up on it.
                var tries = attempts[file] = attempts.GetValueOrDefault(file) + 1;
                if (ex is IOException or UnauthorizedAccessException or System.Data.Common.DbException && tries < MaxAttempts && !once)
                {
                    about.ForContext("Outcome", "Retry").Warning("{File}: not loaded yet, will try again ({Attempt} of {MaxAttempts}) - {Error}", name, tries, MaxAttempts, ex.Message);
                    try { if (at != file) Move(at, inbox); } // the file's own time keeps its place
                    catch (Exception move) when (move is IOException or UnauthorizedAccessException) { about.Error("{File}: could not be moved back to the inbox - {Error}", name, move.Message); }
                    return null;
                }
                var reason = ex is InvalidDataException or CryptographicException or IOException or FormatException or UnauthorizedAccessException or System.Data.Common.DbException
                    ? ex.Message : $"The bundle's contents are malformed ({ex.GetType().Name}: {ex.Message})";
                about.Audit("Load").ForContext("Outcome", reason.StartsWith("NOT LOADED", StringComparison.Ordinal) ? "NotLoaded" : "Failed").Warning("{File}: FAILED - {Reason}", name, reason);
                try
                {
                    SetAside(at, reason);
                    Forget();
                }
                catch (Exception move) when (move is IOException or UnauthorizedAccessException)
                {
                    about.Error("{File}: could not be moved to failed/ - {Error}", name, move.Message);
                    return null;
                }
                return false;
            }
            finally
            {
                span?.Dispose();
            }

            void Forget()
            {
                attempts.Remove(file);
                _complete.TryRemove(name, out _);
                _traces.TryRemove(name, out _);
                File.Delete(Path.Combine(processing, name + Again));
            }
        }

        void SetAside(string file, string reason)
        {
            var to = Move(file, failed);
            File.WriteAllText(to + ".error.txt", reason + Environment.NewLine);
            HeldUploads.DropOldCheckIns(to);
        }

        // Still in processing/ at the start: the intake stopped while it loaded this one. That can be a restart at a bad moment, so it gets a second chance.
        // Not a third, or a bundle that takes the intake down would do so after every restart.
        void Interrupted(string file)
        {
            var name = Path.GetFileName(file);
            var again = Path.Combine(processing, name + Again);
            try
            {
                if (!File.Exists(again))
                {
                    File.WriteAllText(again, "");
                    _complete[Path.GetFileName(Move(file, inbox))] = true;
                    log.Warning("{File}: the intake stopped while it was loading this, so it is loaded again", name);
                    return;
                }
                const string reason = "NOT LOADED: the intake stopped twice while it was loading this bundle, so it was set aside. It may need more memory than the intake has.";
                log.Audit("Load").ForContext("Outcome", "NotLoaded").Warning("{File}: FAILED - {Reason}", name, reason);
                SetAside(file, $"{reason} If you know where it came from, accept it: rekey accept {BundleSerializer.ReadHeader(file).BundleId} --dir <setup folder>");
                File.Delete(again);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException) { log.Error("{File}: could not be moved out of processing/ - {Error}", name, ex.Message); }
        }
    }

    /// <summary>What the bundle held and did, one entry for each finding, status and problem: which analyzer, which setting, where. Never a value.</summary>
    private void Details(Serilog.ILogger log, IngestResult r, LoadedParts parts)
    {
        if (r.AlreadyIngested) return;
        var about = log.ForContext("BundleId", r.BundleId).ForContext("Host", r.Host);
        var gathered = about.ForContext(LogContext.From, Parts.Gatherer);
        foreach (var e in parts.Said) GathererLog.Write(gathered, e, r.Host);
        foreach (var (analyzer, (findings, files)) in parts.Analyzers)
            gathered.ForContext(LogContext.Analyzer, analyzer).Information("{Analyzer} found {Findings} credential(s) in {Files} file(s) on {Host}", analyzer, findings, files.Count, r.Host);
        foreach (var f in parts.Findings)
            gathered.ForContext(LogContext.Analyzer, f.Analyzer).ForContext("Kind", f.Kind.ToString()).Debug("{Analyzer} found {Name} at {Location} in {Path} on {Host}", f.Analyzer, f.Name, f.Location, f.FilePath, r.Host);
        foreach (var e in parts.Log) AnalyzerLog.Write(gathered, e);
        // The message can quote the file, so it stays in the viewers.
        foreach (var e in parts.Errors)
            gathered.Warning("{Analyzer} had a problem with {Path} on {Host}; the host's details say which", e.Analyzer ?? "the gatherer", e.Path, r.Host);
        var names = store.CredentialNames(r.Changes.Select(c => c.CredentialId).Distinct().Take(LoadedParts.Most));
        foreach (var c in r.Changes.Take(LoadedParts.Most))
            if (c.From is null) about.Audit("NewCredential").Information("new credential #{CredentialId} {Name} on {Host}", c.CredentialId, names.GetValueOrDefault(c.CredentialId), r.Host);
            else about.Audit("StatusByGathering").Information("status of #{CredentialId} {Name} went from {OldStatus} to {Status}, because of what was gathered on {Host}", c.CredentialId, names.GetValueOrDefault(c.CredentialId), c.From, c.To, r.Host);
        if (parts.FindingsRead > LoadedParts.Most || r.Errors > LoadedParts.Most || r.Changes.Count > LoadedParts.Most) about.Warning("Only the first {Most} of each kind are logged one by one", LoadedParts.Most);
    }

    /// <summary>Moves a bundle with its checksum, under another name when that one is taken. Returns the new path.</summary>
    internal static string Move(string file, string folder)
    {
        var to = BundleQueue.FreeName(folder, Path.GetFileName(file));
        File.Delete(to + ".sha256"); // left by one that is gone
        if (File.Exists(file + ".sha256")) File.Move(file + ".sha256", to + ".sha256");
        File.Move(file, to);
        return to;
    }
}
