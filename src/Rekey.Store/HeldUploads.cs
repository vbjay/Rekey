using Rekey.Core;
using Rekey.Core.Bundles;
using Rekey.Core.Transport;

namespace Rekey.Store;

/// <summary>A bundle that arrived but was not loaded.</summary>
/// <param name="Host">The computer the bundle says it is from; null when it can't be read. That may be the very thing in doubt.</param>
/// <param name="AcceptCommand">Loads it anyway, when a person may decide that.</param>
/// <param name="CheckIn">Only a computer's name and fingerprint; its gatherer waits for an answer before it reads anything.</param>
/// <param name="NotListed">Its computer isn't on the list of allowed hosts, so adding it there may be all it needs.</param>
public sealed record HeldUpload(string File, DateTime ArrivedUtc, string? Host, string Reason, string? AcceptCommand, bool NotListed = false, bool CheckIn = false)
{
    public string HowToAllow => CheckIn ? "Nothing has been read there yet. Compare the fingerprint with the one rekey-scan shows on that computer, then add it. If rekey-scan is still waiting there, it goes on by itself; otherwise run it again."
        : "If bundles may come from it, add it. This bundle is then loaded, unless something else is wrong with it.";
}

/// <summary>What the intake put in inbox/failed, so the viewers can say why an upload isn't among the findings.</summary>
public static class HeldUploads
{
    public const int Most = 50;

    /// <summary>Newest first, at most <see cref="Most"/>; Total counts all of them.</summary>
    public static (int Total, IReadOnlyList<HeldUpload> Newest) Read(string inbox)
    {
        var folder = Path.Combine(inbox, "failed");
        try
        {
            if (!Directory.Exists(folder)) return (0, []);
            var files = new DirectoryInfo(folder).GetFiles("*.credbundle").OrderByDescending(f => f.LastWriteTimeUtc).ToList();
            var asked = new HashSet<string>(StringComparer.OrdinalIgnoreCase); // one card for a computer, however often it asked
            files = files.Where(f => About(f) is not (true, { } host) || asked.Add(host)).ToList();
            return (files.Count, files.Take(Most).Select(Describe).ToList());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (1, [new HeldUpload(folder, DateTime.UtcNow, null, $"Can't check for uploads that weren't loaded: {ex.Message}", null)]);
        }
    }

    internal static bool IsBundle(string name) => name.EndsWith(".credbundle", StringComparison.OrdinalIgnoreCase) && name == Path.GetFileName(name) && name.IndexOfAny(['/', '\\', ':']) < 0;

    /// <summary>Deletes a bundle that wasn't loaded, with its checksum and reason. Only the one that was shown: not another that took its name since.</summary>
    internal static void Delete(string inbox, HeldUpload shown)
    {
        if (!IsBundle(shown.File)) throw new ArgumentException("That is not a bundle in inbox/failed.");
        var file = Path.Combine(inbox, "failed", shown.File);
        try
        {
            if (File.Exists(file) && File.GetLastWriteTimeUtc(file) != shown.ArrivedUtc) throw new InvalidOperationException($"{shown.File} has changed since it was shown, so it was not deleted. Look at it again.");
            foreach (var gone in OtherCheckIns(file).Append(file))
                foreach (var f in new[] { gone, gone + ".error.txt" }.Concat(BundleQueue.Beside.Select(b => gone + b))) File.Delete(f); // no error when it is already gone
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new InvalidOperationException($"{shown.File} can't be deleted: {ex.Message}", ex); }
    }

    /// <summary>When this is a check-in: the same computer's others in the folder.</summary>
    private static List<string> OtherCheckIns(string file) =>
        !File.Exists(file) || About(new(file)) is not (true, { } host) ? []
            : new DirectoryInfo(Path.GetDirectoryName(file)!).GetFiles("*.credbundle").Where(f => f.Name != Path.GetFileName(file) && About(f) is (true, { } h) && h.Equals(host, StringComparison.OrdinalIgnoreCase)).Select(f => f.FullName).ToList();

    /// <summary>A computer that isn't allowed asks again on every run. Those nobody can still be waiting for go.</summary>
    public static void DropOldCheckIns(string latest)
    {
        try
        {
            foreach (var old in OtherCheckIns(latest).Where(f => File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-8)))
                foreach (var f in new[] { old, old + ".error.txt" }.Concat(BundleQueue.Beside.Select(b => old + b))) File.Delete(f);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // next time
    }

    /// <summary>Why a bundle from a computer nobody allowed is held.</summary>
    public const string NotAllowed = "its computer isn't on the list of allowed hosts";

    /// <summary>
    /// After the list of allowed hosts changed: puts the bundles held because of it back in the inbox, so they needn't be sent again. The intake checks them from the start.
    /// Returns how many.
    /// </summary>
    public static int Retry(string inbox, IReadOnlyCollection<string> allowed)
    {
        var folder = Path.Combine(inbox, "failed");
        if (!Directory.Exists(folder)) return 0;
        var count = 0;
        foreach (var f in new DirectoryInfo(folder).GetFiles("*.credbundle"))
        {
            if (!Reason(f.FullName + ".error.txt").Contains(NotAllowed, StringComparison.Ordinal) || About(f).Host is not { } host) continue;
            if (!allowed.Any(n => AllowedHosts.CanBe(n, host))) continue;
            try
            {
                var to = BundleQueue.FreeName(inbox, f.Name);
                foreach (var b in BundleQueue.Beside) if (File.Exists(f.FullName + b)) File.Move(f.FullName + b, to + b, overwrite: true);
                File.Move(f.FullName, to);
                File.Delete(f.FullName + ".error.txt");
                count++;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new InvalidOperationException($"The list was saved, but {f.Name} can't be put back in the inbox: {ex.Message}", ex); }
        }
        return count;
    }

    private const string NotLoaded = "NOT LOADED: ", Accept = "If you know where it came from, accept it: ";

    private static HeldUpload Describe(FileInfo f)
    {
        var reason = Reason(f.FullName + ".error.txt");
        if (reason.StartsWith(NotLoaded, StringComparison.Ordinal)) reason = reason[NotLoaded.Length..];
        if (reason.Length > 0) reason = char.ToUpperInvariant(reason[0]) + reason[1..];
        var at = reason.IndexOf(Accept, StringComparison.Ordinal);
        var (checkIn, host) = About(f);
        return new HeldUpload(f.Name, f.LastWriteTimeUtc, host, at < 0 ? reason : reason[..at].TrimEnd(), at < 0 ? null : reason[(at + Accept.Length)..].Trim(), reason.Contains(NotAllowed, StringComparison.Ordinal), checkIn);
    }

    // The viewers ask every few seconds, and a bundle can be large.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string, DateTime), (bool CheckIn, string? Host)> Hosts = new();

    private static (bool CheckIn, string? Host) About(FileInfo f)
    {
        if (Hosts.Count > 1000) Hosts.Clear();
        try { return Hosts.GetOrAdd((f.FullName, f.LastWriteTimeUtc), _ => BundleSerializer.ReadHeader(f.FullName) is var h ? (h.CheckIn == true, Clean(h.Host)) : default); }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException) { return default; }
    }

    private static string? Clean(string? host) => string.IsNullOrWhiteSpace(host) ? null : PlainText.OneLine(host.Trim() is { Length: > 100 } h ? h[..100] : host.Trim());

    // A gatherer asks every two seconds while it waits, and the signature is about the whole file.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(string, long, DateTime), BundleSerializer.Envelope> Envelopes = new();

    private static BundleSerializer.Envelope Envelope(FileInfo f)
    {
        if (Envelopes.Count > 1000) Envelopes.Clear();
        return Envelopes.GetOrAdd((f.Name, f.Length, f.LastWriteTimeUtc), _ => BundleSerializer.ReadEnvelope(f.FullName) with { Timestamp = null }); // the same file in every folder it moves to
    }

    /// <summary>What became of an uploaded bundle; null when it isn't in this inbox or wasn't signed with <paramref name="token"/>, so nobody can ask about another sender's.</summary>
    public static (string State, string? Reason, int Ahead)? StateOf(string inbox, Guid bundleId, UploadToken token)
    {
        var name = $"{bundleId}.credbundle";
        foreach (var (folder, state) in new[] { ("", BundleState.Pending), (BundleQueue.Processing, BundleState.Pending), ("processed", BundleState.Loaded), ("failed", BundleState.Held) })
        {
            var file = Path.Combine(inbox, folder, name);
            try
            {
                if (!File.Exists(file)) continue;
                if (!BundleSignature.Verify(Envelope(new FileInfo(file)), token.Sha256)) return null;
                if (state != BundleState.Held) return (state, null, state == BundleState.Pending ? folder == "" ? BundleQueue.InOrder(inbox).TakeWhile(f => f.Name != name).Count() : 0 : 0);
                return File.Exists(file + ".error.txt") ? (state, Reason(file + ".error.txt"), 0) : (BundleState.Pending, null, 0); // the reason is written just after the move
            }
            catch (InvalidDataException) { return null; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return (BundleState.Pending, null, 0); } // being moved right now
        }
        return null;
    }

    private static string Reason(string file)
    {
        try
        {
            using var r = new StreamReader(file);
            var buffer = new char[1000];
            var text = new string(buffer, 0, r.ReadBlock(buffer));
            return PlainText.OneLine(text).Trim();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return "The reason wasn't saved. See the intake's log."; }
    }
}
