using System.Security.Cryptography;
using System.Text;

namespace Rekey.Store;

/// <summary>
/// A secret file that a copy of the deployment can't be opened with: encrypted with a key that is kept outside it. Each file has an encryption key of its own, made from
/// the unlock key. In Docker, scripts/docker-up.sh makes the unlock key and systemd-creds seals it to the computer. Only the setup container gets that one. Every other
/// container gets, from memory as <see cref="KeyFile"/>, a list with the encryption keys of the files it needs (scripts/seal.sh), so it can't open the rest.
/// A file that isn't locked is read as it is.
/// </summary>
public static class LockedFile
{
    public const string Prefix = "rekey-locked:v2:";
    private const string AnyPrefix = "rekey-locked:";

    /// <summary>The unlock key, or a list of 'file key' lines. Empty or missing when nothing is locked.</summary>
    public static string KeyFile => Environment.GetEnvironmentVariable("REKEY_UNLOCK_FILE") is { Length: > 0 } f ? f : "/run/unlock.key";

    public static bool IsLocked(string path) => File.ReadAllText(path).StartsWith(AnyPrefix, StringComparison.Ordinal);

    /// <summary>What the file holds, without white space around it.</summary>
    public static string Read(string path, string? keyFile = null)
    {
        var text = File.ReadAllText(path).Trim();
        return text.StartsWith(AnyPrefix, StringComparison.Ordinal) ? Open(path, text, Key(path, keyFile)) : text;
    }

    /// <summary>Replaces what the file holds. One that is locked stays locked, so this needs its key.</summary>
    public static void Write(string path, string text, string? keyFile = null)
    {
        if (File.Exists(path) && IsLocked(path)) Put(path, Sealed(path, text, Key(path, keyFile)));
        else Put(path, text);
    }

    /// <summary>
    /// Locks the files that aren't yet. Nothing is changed unless the key opens those that already are. When none is, that takes <paramref name="first"/>:
    /// a key that isn't kept for later would make them unreadable.
    /// </summary>
    /// <returns>How many it locked, and whether they all are now.</returns>
    public static (int Changed, bool Locked) Lock(IReadOnlyCollection<string> paths, bool first, string? keyFile = null)
    {
        var locked = paths.Where(IsLocked).ToList();
        if (locked.Count == 0 && !first) return (0, false);
        foreach (var p in locked) Read(p, keyFile);
        var open = paths.Except(locked).ToList();
        foreach (var p in open)
        {
            var secret = File.ReadAllText(p).Trim();
            Put(p, Sealed(p, secret, Key(p, keyFile)));
        }
        return (open.Count, true);
    }

    /// <summary>The file's name in the deployment, which is the same in every container: 'secrets/db_key.txt', also for /run/secrets/db_key.txt.</summary>
    public static string NameOf(string path)
    {
        path = path.Replace('\\', '/');
        var at = Folders.Max(f => path.LastIndexOf($"/{f}/", StringComparison.Ordinal));
        return at >= 0 ? path[(at + 1)..] : Path.GetFileName(path);
    }

    private static readonly string[] Folders = ["secrets", "keys", "config", "viewers"];

    /// <summary>The encryption key of one file. scripts/seal.sh makes the same with sha256sum. The unlock key is 256 random bits, so it needs no slow derivation, and it can't be found from this.</summary>
    public static byte[] KeyOf(string unlockKey, string name) => SHA256.HashData(Encoding.UTF8.GetBytes($"rekey file key v1\n{name}\n{unlockKey}"));

    private static byte[] Key(string path, string? keyFile)
    {
        keyFile ??= KeyFile;
        var (text, name) = (File.Exists(keyFile) ? File.ReadAllText(keyFile).Trim() : "", NameOf(path));
        if (text.Length < 32) throw new InvalidOperationException("The keys of this deployment are locked, and this computer's unlock key isn't here. Start it with scripts/docker-up.sh.");
        if (!text.Contains(' ')) return KeyOf(text, name);
        foreach (var line in text.Split('\n', StringSplitOptions.TrimEntries))
            if (line.Split(' ') is [var file, var key] && file == name) return Convert.FromHexString(key);
        throw new InvalidOperationException($"{name} is locked, and this container didn't get the key for it: it isn't meant to read that file. scripts/seal.sh has the list of who reads what.");
    }

    private static string Sealed(string path, string secret, byte[] key)
    {
        var text = Prefix + KeyVault.Seal(key, Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(NameOf(path)));
        return Open(path, text, key) == secret ? text : throw new InvalidOperationException($"{path} was not locked: it could not be read back.");
    }

    // The file's name is part of the seal: one can't be put in another's place.
    private static string Open(string path, string text, byte[] key)
    {
        if (!text.StartsWith(Prefix, StringComparison.Ordinal)) throw new InvalidOperationException($"{Path.GetFileName(path)} was locked by an earlier version of Rekey. Start over: 'docker compose down -v' deletes the deployment, then scripts/docker-up.sh.");
        try { return Encoding.UTF8.GetString(KeyVault.Open(key, text[Prefix.Length..], Encoding.UTF8.GetBytes(NameOf(path)))); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { throw new InvalidOperationException($"The unlock key doesn't open {Path.GetFileName(path)}: it belongs to another deployment, or the file was changed.", ex); }
    }

    /// <summary>Never half written, and readable by its owner only.</summary>
    private static void Put(string path, string text)
    {
        var next = path + ".new";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var f = new FileStream(next, options))
        {
            f.Write(Encoding.UTF8.GetBytes(text));
            f.Flush(flushToDisk: true);
        }
        File.Move(next, path, overwrite: true);
    }
}
