using System.Security.Cryptography;
using System.Text;

namespace CredRemediation.Store;

/// <summary>
/// Application-level encryption, used on every provider (on top of SQLCipher for SQLite, and as the main protection on
/// SQL Server and PostgreSQL, where DBAs and backups would otherwise see raw secrets).
/// A random 256-bit data key (DEK) is stored in the database wrapped (AES-256-GCM) by a key derived from the user's
/// database key with PBKDF2-SHA256. From the DEK, HKDF derives the key that encrypts secret values and the HMAC key
/// ("pepper") for fingerprints. Changing the database key re-wraps only the DEK.
/// </summary>
internal sealed class KeyVault : IDisposable
{
    public const int Iterations = 600_000;
    private const string ValuePrefix = "v1:";

    private readonly byte[] _valueKey;
    public byte[] Pepper { get; }

    private KeyVault(byte[] dek)
    {
        _valueKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, dek, 32, info: Encoding.UTF8.GetBytes("credrem values v1"));
        Pepper = HKDF.DeriveKey(HashAlgorithmName.SHA256, dek, 32, info: Encoding.UTF8.GetBytes("credrem fingerprints v1"));
        CryptographicOperations.ZeroMemory(dek);
    }

    public sealed record Wrapped(string Salt, int Iterations, string Blob);

    public static (KeyVault Vault, Wrapped Wrapped) Create(string databaseKey)
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        var wrapped = Wrap(dek, databaseKey);
        return (new KeyVault(dek), wrapped);
    }

    public static KeyVault Unlock(string databaseKey, Wrapped wrapped)
    {
        var kek = Rfc2898DeriveBytes.Pbkdf2(databaseKey, Convert.FromBase64String(wrapped.Salt), wrapped.Iterations, HashAlgorithmName.SHA256, 32);
        try
        {
            return new KeyVault(Open(kek, wrapped.Blob, "credrem dek"u8));
        }
        catch (CryptographicException ex)
        {
            throw new InvalidDataException("Cannot open the database: the key is wrong.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kek);
        }
    }

    /// <summary>Re-wraps the data key under a new database key (the old key must unlock it).</summary>
    public static Wrapped Rewrap(string oldKey, string newKey, Wrapped wrapped)
    {
        var kek = Rfc2898DeriveBytes.Pbkdf2(oldKey, Convert.FromBase64String(wrapped.Salt), wrapped.Iterations, HashAlgorithmName.SHA256, 32);
        var dek = Open(kek, wrapped.Blob, "credrem dek"u8);
        CryptographicOperations.ZeroMemory(kek);
        try { return Wrap(dek, newKey); }
        finally { CryptographicOperations.ZeroMemory(dek); }
    }

    private static Wrapped Wrap(byte[] dek, string databaseKey)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var kek = Rfc2898DeriveBytes.Pbkdf2(databaseKey, salt, Iterations, HashAlgorithmName.SHA256, 32);
        try { return new Wrapped(Convert.ToBase64String(salt), Iterations, Seal(kek, dek, "credrem dek"u8)); }
        finally { CryptographicOperations.ZeroMemory(kek); }
    }

    /// <summary>Encrypts a secret value, bound to its credential fingerprint so a value cannot be moved to another row.</summary>
    public string? EncryptValue(string? value, string fingerprint) =>
        value is null ? null : ValuePrefix + Seal(_valueKey, Encoding.UTF8.GetBytes(value), Encoding.UTF8.GetBytes(fingerprint));

    public string? DecryptValue(string? stored, string fingerprint)
    {
        if (stored is null) return null;
        if (!stored.StartsWith(ValuePrefix, StringComparison.Ordinal)) throw new InvalidDataException("Unrecognised secret value format.");
        return Encoding.UTF8.GetString(Open(_valueKey, stored[ValuePrefix.Length..], Encoding.UTF8.GetBytes(fingerprint)));
    }

    internal static string Seal(byte[] key, byte[] plain, ReadOnlySpan<byte> aad)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plain, cipher, tag, aad);
        return Convert.ToBase64String([.. nonce, .. cipher, .. tag]);
    }

    internal static byte[] Open(byte[] key, string sealedText, ReadOnlySpan<byte> aad)
    {
        var all = Convert.FromBase64String(sealedText);
        if (all.Length < 28) throw new CryptographicException("Sealed value is too short.");
        var plain = new byte[all.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(all.AsSpan(0, 12), all.AsSpan(12, plain.Length), all.AsSpan(12 + plain.Length), plain, aad);
        return plain;
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_valueKey);
        CryptographicOperations.ZeroMemory(Pepper);
    }
}
