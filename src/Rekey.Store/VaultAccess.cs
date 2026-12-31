using System.Globalization;
using System.Text.Json;
using Rekey.Core.Models;
using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>A way into a cloud that was found on a server: a credential, or an application that reads a vault.</summary>
/// <param name="ToRotate">It still has to be replaced.</param>
/// <param name="Note">What there is to say about it. Empty when nothing.</param>
/// <param name="Compromised">One of its hosts is, and it wasn't replaced since.</param>
/// <param name="How">How to replace this one. Empty when it is a key like any other, or nothing is to be done.</param>
public sealed record VaultKey(long Id, string Name, string Status, bool ToRotate, IReadOnlyList<string> Hosts, string Note, bool Compromised, string How = "")
{
    public bool Equals(VaultKey? o) => o is not null && (Id, Name, Status, ToRotate, Note, Compromised, How) == (o.Id, o.Name, o.Status, o.ToRotate, o.Note, o.Compromised, o.How) && Hosts.SequenceEqual(o.Hosts);
    public override int GetHashCode() => HashCode.Combine(Id, Status);
}

/// <summary>How the servers themselves get into a cloud. That access has to be replaced before the secrets in its vaults: with it, the new ones can be read too.</summary>
/// <param name="Cloud">One of <see cref="VaultServices.Clouds"/>.</param>
/// <param name="Keys">What was found of it.</param>
/// <param name="NoneFound">Hosts that use its vaults, where no key was found that gets in. They must have some other way.</param>
/// <param name="Compromised">For each compromised host whose access wasn't replaced: what it gets into, such as "WEB01 to AWS Parameter Store".</param>
public sealed record VaultAccess(string Cloud, IReadOnlyList<VaultKey> Keys, IReadOnlyList<string> NoneFound, IReadOnlyList<string> Compromised)
{
    public const string Title = "Access to replace first";

    [System.Text.Json.Serialization.JsonIgnore]
    public bool Any => Keys.Count + NoneFound.Count > 0;

    private string Name => VaultServices.CloudText(Cloud);

    [System.Text.Json.Serialization.JsonIgnore]
    public string CompromisedText => CompromisedIs(Compromised);
    internal static string CompromisedIs(IReadOnlyList<string> access) => access.Count == 0 ? "" : $"⚠ Compromised: the access of {string.Join("; ", access.Take(10))}{(access.Count > 10 ? $"; and {access.Count - 10} more" : "")}.";

    [System.Text.Json.Serialization.JsonIgnore]
    public string Text => Keys.Count == 0 ? "" : Keys.Count(k => k.ToRotate) is > 0 and var n
        ? $"This is how servers get into {Name}. {n} of {Keys.Count} still {(n == 1 ? "has" : "have")} to be replaced. Do that before you change the secrets below: whoever has the old access can read the new secrets too. A secret that was changed before this was done has to be changed again."
        : $"This is how servers get into {Name}. All of it was replaced, or doesn't have to be.";

    /// <summary>Above the secrets, while <see cref="Compromised"/> has any.</summary>
    public const string NotYet = "Don't change these yet: replace the compromised access above first.";

    [System.Text.Json.Serialization.JsonIgnore]
    public bool ShowsHow => Keys.Any(k => k is { ToRotate: true, How: "" } && !NoneFound.Intersect(k.Hosts).Any());

    /// <summary>How to replace keys, in the cloud. Other ways in have their own.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string How => Cloud == VaultServices.Aws
        ? "Make a new access key in IAM, put it where the old one is, then deactivate and delete the old one. For a sign-in that the AWS CLI left behind, end that user's sessions in IAM Identity Center."
        : "Add a new client secret or certificate to the app registration, put it where the old one is, then delete the old one. For a sign-in that the Azure CLI left behind, revoke that user's sessions in Entra ID.";

    [System.Text.Json.Serialization.JsonIgnore]
    public string NoneFoundText => NoneFound.Count == 0 ? "" : NoneFoundOn(Cloud, NoneFound);

    internal static string NoneFoundOn(string cloud, IReadOnlyList<string> hosts) =>
        $"No key for {VaultServices.CloudText(cloud)} was found on {string.Join(", ", hosts.Take(10))}{(hosts.Count > 10 ? $" and {hosts.Count - 10} more" : "")}, though something there uses its vaults. " + (cloud == VaultServices.Aws
            ? "They probably get in with an instance role, which has no key to replace. If such a server was entered, revoke the role's active sessions in IAM, and take the role away until the server is clean."
            : "They probably get in with a managed identity or a certificate. A managed identity has no key to replace: if such a server was entered, take away what its identity may do in the vault until the server is clean. A certificate has to be replaced.");

    /// <summary>What someone could have read, and how to find out.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<string> Reach =>
    [
        $"Such access may reach more secrets than the files name, and all it could read count as exposed. {(Cloud == VaultServices.Aws ? "CloudTrail" : "The vault's own log, if it is turned on,")} shows which were read.",
        $"To see which could be exposed, use '{VaultChecks.ListTitle(Cloud)}' at the bottom of this panel: it lists the names of all secrets there. "
            + (Cloud == VaultServices.Aws ? "Do that for Secrets Manager and for Parameter Store, and for every region the server uses." : "Do that for every vault the server may read.")
            + " It shows what your own sign-in can see, which can be more or less than the server could.",
        Cloud == VaultServices.Aws
            ? "Check every AWS account that this access gets into, not only the one the server is in. Companies often have several, and a role in one can be allowed to use roles in others (sts:AssumeRole). For each account: sign in to it as shown below, get the list of each region for both kinds, sign out, and go on with the next. The panel has one sign-in at a time."
            : "Check every subscription and tenant that this access gets into, not only the vaults that the files name.",
    ];

    public bool Equals(VaultAccess? o) => o is not null && Cloud == o.Cloud && Keys.SequenceEqual(o.Keys) && NoneFound.SequenceEqual(o.NoneFound) && Compromised.SequenceEqual(o.Compromised);
    public override int GetHashCode() => HashCode.Combine(Cloud, Keys.Count, NoneFound.Count);
}

/// <summary>The access of compromised hosts to a cloud. Gone when it was replaced; where no key was found, a person has to say so.</summary>
/// <param name="Hosts">The compromised ones.</param>
/// <param name="Access">What each gets into.</param>
/// <param name="NoneFound">Those of them where no key was found.</param>
public sealed record CloudAccessWarning(string Cloud, IReadOnlyList<string> Hosts, IReadOnlyList<string> Access, IReadOnlyList<string> NoneFound, DateTime AtUtc) : ViewerWarning("access:" + Cloud, AtUtc)
{
    public override (string, string) Label => ("cloud with compromised access", "clouds with compromised access");
    public override bool Urgent => true;
    public override bool IsAbout(string host) => Hosts.Any(h => Same(h, host));
    public string Title => VaultServices.CloudText(Cloud);
    public string Text => VaultAccess.CompromisedIs(Access);
    public const string Next = "Replace that before you change the secrets in the vaults: whoever has the old access can read the new secrets too.";
    public string NoneFoundText => NoneFound.Count == 0 ? "" : VaultAccess.NoneFoundOn(Cloud, NoneFound);

    public bool Equals(CloudAccessWarning? o) => o is not null && (Key, AtUtc) == (o.Key, o.AtUtc) && Hosts.SequenceEqual(o.Hosts) && Access.SequenceEqual(o.Access) && NoneFound.SequenceEqual(o.NoneFound);
    public override int GetHashCode() => HashCode.Combine(Key, AtUtc, Access.Count);
}

public sealed partial class CredentialStore
{
    /// <summary>How the servers get into each cloud.</summary>
    public IReadOnlyList<VaultAccess> VaultAccess()
    {
        // Only what can be meant, as this runs with every refresh. CloudAccess decides.
        var found = Query<(long Id, string Shown, string Status, string Kind, string Name, string Location, string File, string Metadata, string Host)>("""
                SELECT DISTINCT c.id, c.display_name, c.status, f.kind, f.name, f.location, f.file_path, f.metadata, h.machine_name
                FROM findings f JOIN credentials c ON c.id = f.credential_id JOIN hosts h ON h.id = f.host_id
                WHERE c.status <> @no AND f.kind <> @reference AND (
                    lower(f.file_path) LIKE '%aws%' OR lower(f.file_path) LIKE '%azure%' OR lower(f.location) LIKE '%aws%' OR lower(f.location) LIKE '%azure%' OR lower(f.name) LIKE '%aws%' OR lower(f.name) LIKE '%azure%'
                    OR lower(f.location) LIKE '%vault%' OR lower(f.location) LIKE '%entra%' OR lower(f.name) LIKE '%vault%' OR lower(f.name) LIKE '%entra%' OR lower(f.name) LIKE '%az login%' OR lower(f.file_path) LIKE '%msal_token_cache%' OR lower(f.file_path) LIKE '%service_principal_entries%' OR lower(f.file_path) LIKE '%accesstokens%' OR f.metadata LIKE '%AWS %' OR f.metadata LIKE '%Entra %')
                """, new { no = CredentialStatus.FalsePositive, reference = nameof(CredentialKind.VaultReference) })
            .Select(f => (f, Detector: Detector(f.Metadata))).Select(x => (x.f, x.Detector, Cloud: CloudAccess.CloudOf(x.f.Kind, x.f.Name, x.f.Location, x.f.File, x.Detector))).Where(x => x.Cloud is not null).ToList();
        // The id beside a secret key says nothing more.
        var withSecret = found.Where(x => x.Cloud == VaultServices.Aws && !CloudAccess.IsOnlyAnId(x.f.Name, x.Detector)).Select(x => (x.f.Host, x.f.File)).ToHashSet();
        found.RemoveAll(x => CloudAccess.IsOnlyAnId(x.f.Name, x.Detector) && withSecret.Contains((x.f.Host, x.f.File)));

        var verdicts = Verdicts();
        bool Bad(string host) => verdicts.GetValueOrDefault(host)?.State == HostVerdict.Compromised;
        static bool Open(string status) => status is CredentialStatus.NeedsRotation or CredentialStatus.InProgress;
        // What names something in a vault, or is an application that reads one.
        var users = Query<(long Id, string Shown, string Status, string Host, string Metadata)>("""
                SELECT DISTINCT c.id, c.name, c.status, h.machine_name, f.metadata FROM findings f JOIN hosts h ON h.id = f.host_id JOIN credentials c ON c.id = f.credential_id WHERE f.kind = @kind AND c.status <> @no
                """, new { kind = nameof(CredentialKind.VaultReference), no = CredentialStatus.FalsePositive })
            .Select(x => (x, Data: Metadata(x.Metadata))).Select(y => (y.x.Id, y.x.Shown, y.x.Status, y.x.Host, Place: VaultPlace.Of(y.Data), Way: SignInWays.ById(y.Data.GetValueOrDefault(FindingKeys.SignInWay)))).Where(x => x.Place is not null).ToList();
        return [.. VaultServices.Clouds.Select(cloud =>
        {
            var its = found.Where(x => x.Cloud == cloud).ToList();
            var uses = users.Where(x => VaultServices.CloudOf(x.Place!.Service) == cloud).ToList();
            // What gets each host in: keys, and other ways such as a certificate. One that only shows that there is a key counts where that key wasn't found.
            var known = its.Select(x => (x.f.Host, x.f.Id, x.f.Status)).ToList();
            var withKey = known.Select(x => x.Host).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var ofHost = known.Concat(uses.Where(x => x.Way is { } w && !(w.ShownByKey && withKey.Contains(x.Host))).Select(x => (x.Host, x.Id, x.Status))).ToLookup(x => x.Host, x => (x.Id, x.Status), StringComparer.OrdinalIgnoreCase);
            var apps = uses.Where(x => x.Place!.IsAccess).ToLookup(x => x.Host, x => x.Status, StringComparer.OrdinalIgnoreCase);
            // The keys that get it in decide. Without one, what a person said about the access of its applications does.
            bool Done(string host) => ofHost[host].Any() ? ofHost[host].All(k => !Open(k.Status)) : apps[host].Any() && apps[host].All(s => !Open(s));

            var keys = its.GroupBy(x => x.f.Id).Select(g =>
                {
                    var hosts = Names(g.Select(x => x.f.Host));
                    var (status, bad) = (g.First().f.Status, hosts.Where(Bad).ToList());
                    var compromised = Open(status) && bad.Count > 0;
                    var files = g.Select(x => x.f.File).Distinct().Order(StringComparer.Ordinal).ToList();
                    return new VaultKey(g.Key, $"{g.First().f.Shown} in {files[0]}{(files.Count > 1 ? $" and {files.Count - 1} more" : "")}", status, Open(status), hosts, compromised ? $"Compromised: it was on {string.Join(", ", bad)}." : "", compromised);
                })
                .Concat(uses.Where(x => x.Place!.IsAccess).GroupBy(x => x.Id).Select(g =>
                {
                    var (x, host) = (g.First(), g.First().Host);
                    var by = ofHost[host].Where(k => k.Id != x.Id).DistinctBy(k => k.Id).OrderBy(k => k.Id).ToList();
                    // An application, or a sign-in of which the key was found, is done when what gets it in is.
                    var follows = x.Way is null || x.Way.ShownByKey && ofHost[host].All(k => k.Id != x.Id) && by.Count > 0;
                    var done = follows && Done(host);
                    var open = Open(x.Status) && !done;
                    var with = string.Join(", ", by.Select(k => $"#{k.Id}"));
                    return new VaultKey(x.Id, x.Shown, x.Status, open, [host], ((open && Bad(host) ? $"Compromised, because {host} is. " : "")
                        + (!Open(x.Status) || !follows ? "" : by.Count == 0 ? "No key was found, so see below." : done ? $"What gets it in was replaced ({with}). Set this one to rotated." : $"It gets in with {with}.")).TrimEnd(), open && Bad(host), open && !follows ? x.Way!.Replace : "");
                }))
                .OrderByDescending(k => k.Compromised).ThenByDescending(k => k.ToRotate).ThenBy(k => k.Id).ToList();
            var all = Names(uses.Select(x => x.Host).Concat(its.Select(x => x.f.Host)));
            return new VaultAccess(cloud, keys, [.. all.Where(h => !ofHost[h].Any() && !Done(h) && verdicts.GetValueOrDefault(h)?.State != HostVerdict.NotCompromised)],
                [.. all.Where(h => Bad(h) && !Done(h)).Select(h => (h, To: uses.Where(x => Same(x.Host, h)).Where(x => x.Way is null).Select(x => VaultServices.Text(x.Place!.Service)).Distinct().Order(StringComparer.Ordinal).ToList())).Select(x => $"{x.h} to {(x.To.Count == 0 ? VaultServices.CloudText(cloud) : string.Join(" and ", x.To))}")]);
        })];

        static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);
        static Dictionary<string, string> Metadata(string json) => JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? [];
        static string? Detector(string json) => Metadata(json).GetValueOrDefault(FindingKeys.Detector);
        static IReadOnlyList<string> Names(IEnumerable<string> hosts) => [.. hosts.Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)];
    }

    private IEnumerable<CloudAccessWarning> CloudAccessWarnings()
    {
        var bad = Verdicts().Values.Where(v => v.State == HostVerdict.Compromised).ToDictionary(v => v.Host, StringComparer.OrdinalIgnoreCase);
        if (bad.Count == 0) yield break;
        foreach (var a in VaultAccess())
        {
            var hosts = bad.Keys.Where(h => a.Compromised.Any(c => c.StartsWith(h + " to ", StringComparison.OrdinalIgnoreCase))).Order(StringComparer.OrdinalIgnoreCase).ToList();
            if (hosts.Count > 0)
                yield return new(a.Cloud, hosts, a.Compromised, [.. a.NoneFound.Where(bad.ContainsKey)], hosts.Max(h => DateTime.Parse(bad[h].At, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal)));
        }
    }
}
