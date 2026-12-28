using System.Text.Json;
using System.Text.RegularExpressions;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Store;

/// <summary>An account that an SSH key may log in to.</summary>
/// <param name="Account">Null when the file is for several accounts, or doesn't tell.</param>
/// <param name="Limited">The key has options there, such as a fixed command.</param>
public sealed partial record SshKeyPlace(string Host, string? Account, string File, string? Comment, bool Limited)
{
    /// <summary>"deploy on WEB01, in /home/deploy/.ssh/authorized_keys"</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string Text => $"{(Account is null ? "" : Account + " on ")}{Host}, in {File}{(Limited ? " (with options in front, such as a fixed command)" : "")}";

    /// <summary>What ssh takes, for the usual file on a computer that has it. Null when a person has to look; the names come from scanned computers, so only plain ones pass.</summary>
    internal string? Login => Account is not null && Plain().IsMatch(Account) && Plain().IsMatch(Host) && File.StartsWith('/') && File.EndsWith("/.ssh/authorized_keys", StringComparison.Ordinal) ? $"{Account}@{Host}" : null;

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,250}\z")]
    private static partial Regex Plain();
}

/// <summary>Where an SSH key gets in, as far as computers were scanned.</summary>
/// <param name="Checked">How many computers said which keys they trust.</param>
/// <param name="Replaced">The key isn't used any more.</param>
public sealed record SshKeyUse(string Fingerprint, IReadOnlyList<SshKeyPlace> Trusted, int Checked, bool Replaced)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public string Text => Trusted.Count > 0
        ? $"{(Replaced ? "⚠ It was replaced, but still gets in. Take it out there: " : "")}{string.Join("; ", Trusted.Take(20).Select(t => t.Text))}{(Trusted.Count > 20 ? $"; and {Trusted.Count - 20} more" : "")}. {Rest}"
        : Checked == 0 ? "Not known: no scan said yet which SSH keys a computer trusts." : $"None of the {Checked} computer(s) that said which keys they trust. {Rest}";

    private const string Rest = "Computers that weren't scanned, Git servers and other services aren't known. A host's warnings name the accounts that couldn't be read.";
}

public sealed partial class CredentialStore
{
    /// <summary>Each host and account should have one of its own, also in a web farm.</summary>
    private static bool IsSshKey(string kind, string path) => kind == nameof(CredentialKind.PrivateKey) && SshKeys.StepFor(path) is not null;

    /// <summary>The SSH keys that each host trusts, going by its latest scan that asked.</summary>
    private Dictionary<string, IReadOnlyList<SshTrust>> TrustedSshKeys() =>
        Query<(string Host, string Metadata, string At)>("""
                SELECT h.machine_name, b.metadata, b.gathered_at FROM bundles b JOIN hosts h ON h.id = b.host_id WHERE b.metadata LIKE '%"sshTrust"%'
                """)
            .OrderByDescending(b => b.At, StringComparer.Ordinal).Select(b => (b.Host, Trust: SshTrust.Read(b.Metadata))).Where(b => b.Trust is not null)
            .DistinctBy(b => b.Host.ToLowerInvariant()).ToDictionary(b => b.Host, b => b.Trust!);

    private static string? SshKeyOf(string findingMetadata) => (JsonSerializer.Deserialize<Dictionary<string, string>>(findingMetadata) ?? []).GetValueOrDefault(FindingKeys.SshKey);

    /// <summary>Null for anything but a private key whose public half is known.</summary>
    public SshKeyUse? SshKeyUseOf(long credentialId)
    {
        var print = FindingsFor(credentialId).Where(f => f.Kind == nameof(CredentialKind.PrivateKey))
            .Select(f => SshKeyOf(f.Metadata)).FirstOrDefault(p => p is not null);
        if (print is null) return null;
        var hosts = TrustedSshKeys();
        return new(print, [.. hosts.SelectMany(h => h.Value.SelectMany(f => f.Keys.Where(k => k.Fingerprint == print).Select(k => new SshKeyPlace(h.Key, f.Account, f.File, k.Comment, k.Limited))))
                .Distinct().OrderBy(p => p.Host, StringComparer.OrdinalIgnoreCase).ThenBy(p => p.File, StringComparer.Ordinal)],
            hosts.Count, GetCredential(credentialId)?.Status == CredentialStatus.Rotated);
    }
}
