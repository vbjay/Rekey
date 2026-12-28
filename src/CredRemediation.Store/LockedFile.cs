using System.Security.Cryptography;
using System.Text;

namespace CredRemediation.Store;

/// <summary>
/// A secret file that a copy of the deployment can't be opened with: encrypted with an unlock key that is kept outside it. In Docker, scripts/docker-up.sh makes that key,
/// systemd-creds seals it to the computer, and the containers get it from memory as <see cref="KeyFile"/>. A file that isn't locked is read as it is.
/// </summary>
public static class LockedFile
{
    public const string Prefix = "credrem-locked:v1:";

    /// <summary>Empty or missing when nothing is locked.</summary>
    public static string KeyFile => Environment.GetEnvironmentVariable("CREDREM_UNLOCK_FILE") is { Length: > 0 } f ? f : "/run/unlock.key";

    public static bool IsLocked(string path) => File.ReadAllText(path).StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>What the file holds, without white space around it.</summary>
    public static string Read(string path, string? keyFile = null)
    {
        var text = File.ReadAllText(path).Trim();
        return text.StartsWith(Prefix, StringComparison.Ordinal) ? Open(path, text, Key(keyFile)) : text;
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
        var key = Key(keyFile);
        foreach (var p in locked) Read(p, keyFile);
        var open = paths.Except(locked).ToList();
        foreach (var p in open)
        {
            var secret = File.ReadAllText(p).Trim();
            var text = Prefix + KeyVault.Seal(Derive(key), Encoding.UTF8.GetBytes(secret), Name(p));
            if (Open(p, text, key) != secret) throw new InvalidOperationException($"{p} was not locked: it could not be read back.");
            var next = p + ".new";
            var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var f = new FileStream(next, options))
            {
                f.Write(Encoding.UTF8.GetBytes(text));
                f.Flush(flushToDisk: true);
            }
            File.Move(next, p, overwrite: true);
        }
        return (open.Count, true);
    }

    private static string Key(string? keyFile)
    {
        keyFile ??= KeyFile;
        var key = File.Exists(keyFile) ? File.ReadAllText(keyFile).Trim() : "";
        return key.Length >= 32 ? key : throw new InvalidOperationException("The keys of this deployment are locked, and this computer's unlock key isn't here. Start it with scripts/docker-up.sh.");
    }

    private static string Open(string path, string text, string key)
    {
        try { return Encoding.UTF8.GetString(KeyVault.Open(Derive(key), text[Prefix.Length..], Name(path))); }
        catch (Exception ex) when (ex is CryptographicException or FormatException) { throw new InvalidOperationException($"The unlock key doesn't open {Path.GetFileName(path)}: it belongs to another deployment, or the file was changed.", ex); }
    }

    // The key is 256 random bits, so it needs no slow derivation. The file's name is part of the seal: one can't be put in another's place.
    private static byte[] Derive(string key) => HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(key), 32, info: "credrem locked file v1"u8.ToArray());
    private static byte[] Name(string path) => Encoding.UTF8.GetBytes(Path.GetFileName(path));
}
