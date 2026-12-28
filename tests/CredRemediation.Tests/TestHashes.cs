using System.Runtime.CompilerServices;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;
using CredRemediation.Store;

namespace CredRemediation.Tests;

/// <summary>Loads findings straight from a scan. The store only takes hashes, so they are made here, as writing a bundle does.</summary>
internal static class TestHashes
{
    [ModuleInitializer]
    internal static void Fast() => (SecretHash.AlsoAccepted, SecretHash.Rounds) = (SecretHash.Rounds, 20);

    private static readonly SecretHash Default = new(new byte[16]);
    private static readonly ConditionalWeakTable<CredentialStore, SecretHash> Of = [];
    private static readonly ConditionalWeakTable<CredentialStore, List<string>> Values = [];

    /// <summary>For a store that also gets real bundles: hash as the gatherers of this key do.</summary>
    public static void HashFor(this CredentialStore store, System.Security.Cryptography.RSA key) => Of.AddOrUpdate(store, SecretHash.For(key));

    public static IngestResult Ingest(this CredentialStore store, GatherBundle bundle, string? sourceFile = null, string? sourceSha256 = null)
    {
        var hash = Of.TryGetValue(store, out var h) ? h : Default;
        Values.GetOrCreateValue(store).AddRange(bundle.Findings.Select(f => f.Value).OfType<string>());
        return store.Ingest(bundle, BundlePart.Of(bundle with { Findings = [.. bundle.Findings.Select(hash.Apply)] }), sourceFile, sourceSha256);
    }

    /// <summary>The secrets that were loaded this way, to check that they turn up nowhere.</summary>
    public static IReadOnlyList<string> SecretsFor(this CredentialStore store) => Values.GetOrCreateValue(store).Distinct().ToList();

    public static bool Holds(this CredentialRow c, string value) => c.SecretHash is { } h && SecretHash.Matches(h, value);
}
