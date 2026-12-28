using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Rekey.Core.Models;

namespace Rekey.Core.Gathering;

/// <summary>A public key that may log in. Only its fingerprint, which is no secret: ssh shows the same one.</summary>
/// <param name="Comment">What stands behind the key, often who made it.</param>
/// <param name="Limited">It has options in front, such as a fixed command. Not which: a command can hold a password.</param>
public sealed record SshTrustedKey(string Fingerprint, string? Comment, bool Limited);

/// <summary>One file that says which SSH keys may log in, and as whom.</summary>
/// <param name="Account">Null when the file is for several, as Windows has for administrators, or when its place doesn't tell.</param>
public sealed record SshTrust(string File, string? Account, IReadOnlyList<SshTrustedKey> Keys)
{
    /// <summary>The part of a bundle's metadata that lists these. It is there, but empty, when the computer was asked and lets no key in.</summary>
    public const string Section = "sshTrust";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    internal static JsonNode ToJson(IReadOnlyList<SshTrust> files) => JsonSerializer.SerializeToNode(files, Json)!;

    /// <summary>Null when the scan didn't ask, or when the section isn't what it should be.</summary>
    public static IReadOnlyList<SshTrust>? Read(string metadata)
    {
        try
        {
            return JsonNode.Parse(metadata) is JsonObject o && o[Section] is JsonArray a
                ? a.Deserialize<List<SshTrust?>>(Json)!.OfType<SshTrust>().Where(t => t is { File: not null, Keys: not null } && t.Keys.All(k => k?.Fingerprint is not null)).ToList() : null;
        }
        catch (JsonException) { return null; }
    }
}

/// <summary>Reads which SSH keys may log in on this computer: every account's authorized_keys, and where else sshd_config says they are.</summary>
internal sealed partial class SshTrustReader(List<GatherError> errors)
{
    private const int MostBytes = 10 * 1024 * 1024;
    private static readonly StringComparer SamePath = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
    private readonly Dictionary<string, SshTrust> _files = new(SamePath);
    private readonly HashSet<string> _read = new(SamePath);
    private readonly HashSet<string> _failed = new(SamePath);
    private bool _asked;

    /// <summary>Null when nobody asked and no such file came by.</summary>
    public IReadOnlyList<SshTrust>? Found => _asked ? [.. _files.Values.OrderBy(f => f.File, StringComparer.Ordinal)] : null;

    public static bool Knows(string path) => Path.GetFileName(path).ToLowerInvariant() is "authorized_keys" or "authorized_keys2" or "administrators_authorized_keys";

    /// <summary>A file found in the folders that are scanned. Whose it is shows in its place: the folder that holds .ssh.</summary>
    public void Add(string file)
    {
        _asked = true; // also when it lets nobody in any more
        Read(file, Path.GetDirectoryName(file) is { } d && Path.GetFileName(d).Equals(".ssh", StringComparison.OrdinalIgnoreCase) ? Path.GetFileName(Path.GetDirectoryName(d)) : null);
    }

    /// <summary>All accounts of this computer, whatever folders are scanned.</summary>
    public void AddAccounts()
    {
        _asked = true;
        var windows = OperatingSystem.IsWindows();
        var ssh = windows ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh") : "/etc/ssh";
        foreach (var (file, account) in Places(Settings(Path.Combine(ssh, "sshd_config"), 0), windows ? WindowsAccounts() : UnixAccounts(), windows ? ssh : null)) Read(file, account);
    }

    /// <summary>The lines of sshd_config with those of the files it includes. Null when there is none.</summary>
    private List<string>? Settings(string file, int depth)
    {
        if (Text(file, "The SSH server's settings") is not { } text) return null;
        List<string> lines = [];
        foreach (var line in text.Split('\n').Select(l => l.Trim()))
        {
            if (depth < 4 && Words(line) is ["include", .. var patterns])
                foreach (var pattern in patterns.Select(p => Path.IsPathRooted(p) ? p : Path.Combine(Path.GetDirectoryName(file)!, p)))
                    try { foreach (var f in Directory.GetFiles(Path.GetDirectoryName(pattern)!, Path.GetFileName(pattern)).Order(StringComparer.Ordinal)) lines.AddRange(Settings(f, depth + 1) ?? []); }
                    catch (DirectoryNotFoundException) { }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { errors.Add(new(pattern, $"The SSH server's settings weren't all read, so keys that may log in can be missing: {ex.Message}")); }
            else lines.Add(line);
        }
        if (depth == 0 && lines.Any(l => Words(l) is ["authorizedkeyscommand", var c, ..] && !c.Equals("none", StringComparison.OrdinalIgnoreCase)))
            errors.Add(new(file, "This SSH server asks a program which keys may log in (AuthorizedKeysCommand). Those aren't in the list of trusted SSH keys."));
        return lines;
    }

    /// <summary>The first word in lower case: sshd doesn't mind its case.</summary>
    private static string[] Words(string line) => line.StartsWith('#') || line.Split([' ', '\t', '='], StringSplitOptions.RemoveEmptyEntries) is not [var first, .. var rest] ? [] : [first.ToLowerInvariant(), .. rest.Select(r => r.Trim('"'))];

    /// <summary>The files to read. What a Match block sets is for some accounts only, so the usual ones are read as well.</summary>
    /// <param name="windowsSsh">Windows' own folder for ssh, where the administrators' keys are. Null elsewhere.</param>
    internal static IEnumerable<(string File, string? Account)> Places(IReadOnlyList<string>? settings, IReadOnlyList<(string Name, string Home)> accounts, string? windowsSsh)
    {
        var patterns = (settings ?? []).Select(Words).Where(w => w is ["authorizedkeysfile", ..]).SelectMany(w => w[1..]).Where(p => !p.Equals("none", StringComparison.OrdinalIgnoreCase))
            .Concat([".ssh/authorized_keys", ".ssh/authorized_keys2"]).Distinct(StringComparer.Ordinal).ToList();
        foreach (var pattern in patterns)
        {
            var path = pattern.Replace("__PROGRAMDATA__", Path.GetDirectoryName(windowsSsh), StringComparison.Ordinal);
            if (!path.Contains('%') && Path.IsPathRooted(path)) { yield return (Path.GetFullPath(path), null); continue; }
            foreach (var (name, home) in accounts)
                yield return (Path.GetFullPath(Path.Combine(home, Token().Replace(path, m => m.Value switch { "%h" => home, "%u" => name, "%%" => "%", var other => other }))), name);
        }
        if (windowsSsh is not null) yield return (Path.Combine(windowsSsh, "administrators_authorized_keys"), null);
    }

    private static List<(string Name, string Home)> UnixAccounts()
    {
        List<(string Name, string Home)> all = [("root", "/root")];
        try { all.AddRange(File.ReadAllLines("/etc/passwd").Select(l => l.Split(':')).Where(p => p.Length > 5 && p[5].Length > 1).Select(p => (p[0], p[5]))); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        // Accounts of a domain aren't in that file, but have a folder when they were used.
        try { all.AddRange(Directory.GetDirectories("/home").Where(d => all.All(a => a.Home != d)).Select(d => (Path.GetFileName(d), d))); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return [.. all.DistinctBy(a => a.Name)];
    }

    private static List<(string Name, string Home)> WindowsAccounts()
    {
        try { return [.. Directory.GetDirectories(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))!).Where(d => new DirectoryInfo(d).LinkTarget is null).Select(d => (Path.GetFileName(d), d))]; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return []; }
    }

    private void Read(string file, string? account)
    {
        if (!_read.Add(file) || Text(file, "The SSH keys that may log in") is not { } text) return;
        var keys = Parse(text);
        if (keys.Count > 0) _files[file] = new(file, account, keys);
    }

    private string? Text(string file, string what)
    {
        try
        {
            var info = new FileInfo(file);
            // Someone else's file, read by root: a pipe would wait forever, and has no length.
            if (info.Exists && info.Length is 0 or > MostBytes) return null;
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = TextEncoding.Open(stream);
            return reader.ReadToEnd();
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { if (_failed.Add(Path.GetDirectoryName(file) ?? file)) errors.Add(new(file, $"{what} weren't read: {ex.Message}")); return null; } // each account has two such files
    }

    internal static List<SshTrustedKey> Parse(string text)
    {
        List<SshTrustedKey> keys = [];
        foreach (var line in text.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && l[0] != '#'))
            if (KeyLine().Match(line) is { Success: true } m && SshFingerprint.OfPublic(m.Groups["key"].Value) is { } print)
                keys.Add(new(print, PlainText.OneLine(m.Groups["comment"].Value.Trim()) is { Length: > 0 } c ? c[..Math.Min(c.Length, 100)] : null, m.Groups["options"].Value.Trim().Length > 0));
        return keys;
    }

    [GeneratedRegex(@"^(?<options>(?:[^\s""]|""(?:[^""\\]|\\.)*"")+\s+)?(?:ssh-|ecdsa-|sk-)[\w@.-]+\s+(?<key>AAAA[A-Za-z0-9+/]+=*)(?<comment>\s.*)?$", RegexOptions.CultureInvariant | RegexOptions.NonBacktracking)]
    private static partial Regex KeyLine();

    [GeneratedRegex("%.")]
    private static partial Regex Token();
}

/// <summary>The fingerprint of a key's public half, as ssh-keygen -l shows it. From a private key it is worked out here; nothing of the private half is in it.</summary>
public static class SshFingerprint
{
    /// <param name="base64">A public key as it stands in authorized_keys or a .pub file.</param>
    public static string? OfPublic(string base64)
    {
        var blob = new byte[base64.Length];
        return Convert.TryFromBase64String(base64, blob, out var n) && n > 8 ? Of(blob.AsSpan(0, n)) : null;
    }

    private static string Of(ReadOnlySpan<byte> blob) => "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('=');

    /// <summary>Adds it to a private key that was found, so the store can look for computers that let it in.</summary>
    /// <param name="besideFile">Reads the public key that ssh-keygen puts beside a private one. For keys that say nothing without their passphrase.</param>
    internal static Finding Mark(Finding f, Func<string, string?> besideFile)
    {
        if (f.Kind != CredentialKind.PrivateKey || f.Value is not { } key) return f;
        var print = OfPrivate(key);
        if (print is null && besideFile(f.FilePath + ".pub") is { } pub) print = SshTrustReader.Parse(pub).FirstOrDefault()?.Fingerprint;
        return print is null ? f : f with { Metadata = new Dictionary<string, string>(f.Metadata) { [FindingKeys.SshKey] = print } };
    }

    /// <summary>Null when it isn't a key that can log in, or only shows it with the passphrase.</summary>
    internal static string? OfPrivate(string key)
    {
        try
        {
            if (key.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal))
            {
                var lines = key.Split('\n').Select(l => l.Trim()).ToList();
                var at = lines.FindIndex(l => l.StartsWith("Public-Lines:", StringComparison.Ordinal));
                return at >= 0 && int.TryParse(lines[at]["Public-Lines:".Length..], out var n) && n is > 0 and < 1000 ? OfPublic(string.Concat(lines.Skip(at + 1).Take(n))) : null;
            }
            if (key.Contains("BEGIN OPENSSH PRIVATE KEY", StringComparison.Ordinal)) return OfOpenSsh(Convert.FromBase64String(string.Concat(key.Split('\n').Select(l => l.Trim()).Where(l => !l.StartsWith('-')))));
            if (key.Contains("ENCRYPTED", StringComparison.Ordinal)) return null;
            if (key.Contains("BEGIN EC ", StringComparison.Ordinal)) return OfEc(key);
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(key);
                var p = rsa.ExportParameters(false);
                return Of([.. Part("ssh-rsa"u8), .. Number(p.Exponent!), .. Number(p.Modulus!)]);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException) { return OfEc(key); }
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException or PlatformNotSupportedException) { return null; }
    }

    private static string? OfEc(string key)
    {
        using var ec = ECDsa.Create();
        ec.ImportFromPem(key);
        var p = ec.ExportParameters(false);
        var name = (p.Curve.Oid.Value ?? p.Curve.Oid.FriendlyName) switch
        {
            "1.2.840.10045.3.1.7" or "nistP256" or "ECDSA_P256" => "nistp256", "1.3.132.0.34" or "nistP384" or "ECDSA_P384" => "nistp384", "1.3.132.0.35" or "nistP521" or "ECDSA_P521" => "nistp521", _ => null,
        };
        return name is null ? null : Of([.. Part(Encoding.ASCII.GetBytes("ecdsa-sha2-" + name)), .. Part(Encoding.ASCII.GetBytes(name)), .. Part([4, .. p.Q.X!, .. p.Q.Y!])]);
    }

    /// <summary>OpenSSH's own format has the public key in front, also when the private one is encrypted.</summary>
    private static string? OfOpenSsh(ReadOnlySpan<byte> data)
    {
        var magic = "openssh-key-v1\0"u8;
        if (!data.StartsWith(magic)) return null;
        data = data[magic.Length..];
        for (var i = 0; i < 3; i++) if (!Next(ref data, out _)) return null; // cipher, kdf and its options
        if (data.Length < 4) return null;
        data = data[4..]; // how many keys: always one
        return Next(ref data, out var blob) ? Of(blob) : null;
    }

    private static bool Next(ref ReadOnlySpan<byte> data, out ReadOnlySpan<byte> part)
    {
        part = default;
        if (data.Length < 4 || BinaryPrimitives.ReadUInt32BigEndian(data) is var n && n > data.Length - 4) return false;
        part = data.Slice(4, (int)n);
        data = data[(4 + (int)n)..];
        return true;
    }

    private static byte[] Part(ReadOnlySpan<byte> bytes)
    {
        var part = new byte[bytes.Length + 4];
        BinaryPrimitives.WriteInt32BigEndian(part, bytes.Length);
        bytes.CopyTo(part.AsSpan(4));
        return part;
    }

    /// <summary>Without zeros in front, but with one when it would look negative.</summary>
    private static byte[] Number(ReadOnlySpan<byte> bytes)
    {
        bytes = bytes.TrimStart((byte)0);
        return Part(bytes.Length > 0 && bytes[0] >= 0x80 ? [0, .. bytes] : bytes);
    }
}
