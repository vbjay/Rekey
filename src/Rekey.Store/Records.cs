namespace Rekey.Store;

public static class CredentialStatus
{
    public const string NeedsRotation = "needs_rotation";
    public const string InProgress = "in_progress";
    public const string Rotated = "rotated";
    /// <summary>The value that replaced a rotated one: in use, nothing to do.</summary>
    public const string Current = "current";
    public const string FalsePositive = "false_positive";
    public const string AcceptedRisk = "accepted_risk";

    /// <summary>Found only on hosts that aren't compromised, so there is nothing to do. Follows from what was noted about the hosts, so nobody sets it by hand.</summary>
    public const string NotExposed = "not_exposed";

    public static readonly string[] All = [NeedsRotation, InProgress, Rotated, Current, NotExposed, FalsePositive, AcceptedRisk];
    /// <summary>Those a person can set.</summary>
    public static readonly string[] Settable = [.. All.Where(s => s != NotExposed)];

    public static string Normalize(string s)
    {
        var n = s.Trim().ToLowerInvariant().Replace('-', '_').Replace(' ', '_');
        return All.Contains(n) ? n : throw new ArgumentException($"Unknown status '{s}'. Use one of: {string.Join(", ", All)}.");
    }
}

public sealed record IngestResult(Guid BundleId, string Host, bool AlreadyIngested, int Findings, int NewCredentials, int Reappeared, int Errors,
    int Rotated = 0, int PartlyRotated = 0)
{
    /// <summary>What loading did to the status of credentials, new ones included.</summary>
    public IReadOnlyList<StatusChange> Changes { get; init; } = [];
}

/// <param name="From">Null for a credential that was new.</param>
public sealed record StatusChange(long CredentialId, string? From, string To);

public sealed record CredentialRow
{
    public long Id { get; init; }
    public required string Kind { get; init; }
    public required string Name { get; init; }
    public required string DisplayName { get; init; }
    public required string Masked { get; init; }
    public string? SecretHash { get; init; }
    public string? Service { get; init; }
    public string? EndpointHost { get; init; }
    public int? EndpointPort { get; init; }
    public string? EndpointInstance { get; init; }
    public string? EndpointLogin { get; init; }
    public required string Status { get; init; }
    public string? StatusNote { get; init; }
    public string? RotatedAt { get; init; }
    public long? GroupId { get; init; }
    public required string Confidence { get; init; }
    public required string FirstSeen { get; init; }
    public required string LastSeen { get; init; }
    public int Occurrences { get; init; }
    public int HostCount { get; init; }
    public string Hosts { get; init; } = "";
    public string ValueFingerprint { get; init; } = "";
}

public sealed record FindingRow(long Id, string Host, string FilePath, string Location, string Name, string Analyzer, string Kind,
    string Metadata, string? Note, string? LinkedFrom, string GatheredAt, string BundleId)
{
    /// <summary>When the file was last changed, by that computer's own account. Easily faked, so it is shown as a hint and nothing is decided by it.</summary>
    public string? FileChanged { get; init; }
}

public sealed record LinkRow(long GroupId, long CredentialId, string Method, string? Reason, string CreatedAt);

public sealed record HistoryRow(string? OldStatus, string NewStatus, string? Note, string ChangedAt);

public sealed record HostRow(long Id, string MachineName, string? Fqdn, string? Os, string IpAddresses, string DnsSuffixes, string FirstSeen, string LastSeen, int Bundles, int Credentials, string? Farm = null, string? Verdict = null)
{
    /// <summary>Whether it is compromised, for people.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string VerdictText => HostVerdict.Text(Verdict);
}

public sealed record CredentialFilter
{
    public string? Status { get; init; }
    public string? Host { get; init; }
    public string? Kind { get; init; }
    /// <summary>Only those at least this certain: Low, Medium or High.</summary>
    public string? Confidence { get; init; }
    public long? GroupId { get; init; }
    public string? Search { get; init; }
    /// <summary>Also the new values of rotated credentials. They aren't findings of their own.</summary>
    public bool Replacements { get; init; }
}

/// <summary>A proposed or applied link between credentials that are the same account.</summary>
/// <param name="SecretsDiffer">They reach the same login by name, but don't hold the same secret. One of the computers may be out of date, or lying: a person has to decide.</param>
public sealed record LinkProposal(IReadOnlyList<long> CredentialIds, string Method, string Reason, bool AlreadyLinked, bool SecretsDiffer = false);

public sealed class DnsLinkOptions
{
    /// <summary>Also resolve names from the machine running rekey (results are saved with source "live").</summary>
    public Func<string, CancellationToken, Task<IReadOnlyList<string>>>? LiveResolver { get; init; }
    /// <summary>Extra suffixes for this run only (saved suffixes and each host's own suffixes are always used).</summary>
    public IReadOnlyList<string> ExtraSuffixes { get; init; } = [];
    public bool DryRun { get; init; }
    /// <summary>Also link those that don't hold the same secret. Otherwise they are only proposed.</summary>
    public bool LinkDifferentSecrets { get; init; }
}
