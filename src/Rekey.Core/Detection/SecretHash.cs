using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Rekey.Core.Bundles;
using Rekey.Core.Models;

namespace Rekey.Core.Detection;

/// <summary>
/// What leaves a computer instead of a secret: a slow, salted hash. Equal secrets have equal hashes within one deployment, so a changed or shared secret is still recognized.
/// The salt comes from the deployment's key pair. So a table made beforehand, or for another deployment, is of no use, and guessing takes the full time for every guess.
/// A weak password can still be guessed by someone who has the hash. So bundles are encrypted, and the store encrypts the hash too.
/// PBKDF2 with HMAC-SHA512. No known attack with a quantum computer makes more of it than fewer guesses, and at this size that still leaves far too many. The remediation scripts make the same
/// hash, so it has to be one that Windows PowerShell and Python have without anything installed; Argon2 isn't.
/// </summary>
public sealed class SecretHash
{
    private const string Algorithm = "pbkdf2-sha512";
    private const int Size = 64;
    /// <summary>OWASP advises 220,000 or more for PBKDF2 with HMAC-SHA512; this takes a gatherer about a third of a second. Only tests lower it.</summary>
    internal static int Rounds { get; set; } = 500_000;
    /// <summary>For tests that lowered <see cref="Rounds"/> here, but also start the real gatherer.</summary>
    internal static int? AlsoAccepted { get; set; }

    private readonly byte[] _salt;
    private readonly ConcurrentDictionary<string, string> _known = new(StringComparer.Ordinal);

    internal SecretHash(byte[] salt)
    {
        _salt = salt;
        Prefix = $"{Algorithm}:{Rounds.ToString(CultureInfo.InvariantCulture)}:{Convert.ToBase64String(salt)}:";
    }

    /// <summary>The hash for a deployment, from either half of its key pair.</summary>
    public static SecretHash For(RSA key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return new(SHA256.HashData([.. "rekey secret hash v1\0"u8, .. key.ExportSubjectPublicKeyInfo()])[..16]);
    }

    /// <summary>What every hash of this deployment starts with. Hashes that start differently can't be compared.</summary>
    public string Prefix { get; }

    public string Of(string value) => _known.GetOrAdd(value, v => Prefix + Convert.ToBase64String(Make(v, _salt, Rounds)));

    /// <summary>The finding without its secret.</summary>
    public Finding Apply(Finding f) => f.Value is null ? f : f with { Value = null, Hash = Of(f.Value), Length = f.Value.Length };

    /// <summary>Makes the hashes of many findings ahead, on all processors but one.</summary>
    public void Prepare(IEnumerable<Finding> findings) =>
        Parallel.ForEach(findings.OfType<Finding>().Select(f => f.Value).OfType<string>().Distinct(StringComparer.Ordinal), new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount - 1) }, v => Of(v));

    /// <summary>True for a hash that this deployment's gatherers could have made.</summary>
    public bool Made(string hash) => Parse(hash) is var p && p.Salt == Convert.ToBase64String(_salt) && (p.Rounds == Rounds || p.Rounds == AlsoAccepted);

    /// <summary>The start of a hash, up to the hash itself. Throws when it isn't one.</summary>
    public static string PrefixOf(string hash)
    {
        var p = Parse(hash);
        return $"{Algorithm}:{p.Rounds.ToString(CultureInfo.InvariantCulture)}:{p.Salt}:";
    }

    public static (int Rounds, string Salt, string Hash) Parse(string hash)
    {
        var p = hash.Split(':');
        var bytes = new byte[Size + 3];
        return p.Length == 4 && p[0] == Algorithm && int.TryParse(p[1], NumberStyles.None, CultureInfo.InvariantCulture, out var rounds) && rounds > 0
               && Convert.TryFromBase64String(p[2], bytes, out var salt) && salt == 16 && Convert.TryFromBase64String(p[3], bytes, out var size) && size == Size
            ? (rounds, p[2], p[3]) : throw new InvalidDataException("The hash of a secret is malformed. Another version of Rekey can make other hashes: then build the gatherer again, start a new project and gather again.");
    }

    /// <summary>True when <paramref name="value"/> is the secret that the hash was made of.</summary>
    public static bool Matches(string hash, string value)
    {
        var p = Parse(hash);
        return CryptographicOperations.FixedTimeEquals(Make(value, Convert.FromBase64String(p.Salt), p.Rounds), Convert.FromBase64String(p.Hash));
    }

    private static byte[] Make(string value, byte[] salt, int rounds) => Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(value), salt, rounds, HashAlgorithmName.SHA512, Size);
}
