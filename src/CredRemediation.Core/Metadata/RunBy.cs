using System.Text.Json.Nodes;
using CredRemediation.Core.Gathering;

namespace CredRemediation.Core.Metadata;

/// <summary>Who ran a program, and on which computer. It tells, it doesn't prove: signatures and the machine fingerprint do that.</summary>
/// <param name="Fqdn">Null when neither the computer nor its network has a domain.</param>
public sealed record RunBy(string User, string Machine, string? Fqdn)
{
    /// <summary>Set by docker-up.sh: a container only knows its own made-up names.</summary>
    public const string UserVariable = "CREDREM_HOST_USER", NameVariable = "CREDREM_HOST_NAME";

    public static RunBy Current => From(Environment.GetEnvironmentVariable(UserVariable), Environment.GetEnvironmentVariable(NameVariable), Environment.UserName, Environment.GetEnvironmentVariable("SUDO_USER"));

    private static readonly Lazy<Task<string?>> FullName = new(() => Task.Run(HostInfoCollector.FullName));

    /// <summary>For the log: the account, and the computer's full name, or its short one when it has no domain.</summary>
    /// <param name="wait">How long to wait for DNS, which may not answer. Until it does, the short name has to do.</param>
    public static (string User, string Machine) Names(TimeSpan wait)
    {
        var (user, name) = (Environment.GetEnvironmentVariable(UserVariable), Environment.GetEnvironmentVariable(NameVariable));
        return (Who(user, Environment.UserName, Environment.GetEnvironmentVariable("SUDO_USER")), Clean(name) ?? NameWithin(FullName.Value, wait) ?? WslName.MachineName);
    }

    internal static string? NameWithin(Task<string?> lookup, TimeSpan wait)
    {
        Task.WaitAny([lookup], wait);
        return lookup.IsCompletedSuccessfully ? lookup.Result : null;
    }

    private static string Who(string? user, string account, string? sudo) =>
        Clean(user) ?? Clean(OperatingSystem.IsWindows() ? $"{Environment.UserDomainName}\\{account}" : account == "root" && Clean(sudo) is { } person ? $"root (sudo by {person})" : account) ?? "unknown";

    internal static RunBy From(string? user, string? name, string account, string? sudo = null)
    {
        var who = Who(user, account, sudo);
        return Clean(name) is { } host ? new(who, host.Split('.')[0], host.Contains('.') ? host : null) : new(who, WslName.MachineName, HostInfoCollector.FullName());
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    public JsonObject ToJson() => new() { ["user"] = User, ["machine"] = Machine, ["fqdn"] = Fqdn };

    public override string ToString() => $"{User} on {Fqdn ?? Machine}";
}
