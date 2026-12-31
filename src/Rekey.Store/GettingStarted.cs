using Rekey.Core.Vaults;

namespace Rekey.Store;

/// <summary>Where a step's button goes.</summary>
public enum GuideTarget { None, Allowed, Hosts, Credentials, Remediation, Azure, Aws }

/// <param name="Done">Null when the findings can't tell.</param>
public sealed record GuideStep(string Title, string Text, bool? Done = null, GuideTarget Target = GuideTarget.None, string Button = "")
{
    /// <summary>A second place that the step is about.</summary>
    public GuideTarget Target2 { get; init; }
    public string Button2 { get; init; } = "";

    [System.Text.Json.Serialization.JsonIgnore]
    public IEnumerable<(GuideTarget Target, string Button)> Buttons => new[] { (Target, Button), (Target2, Button2) }.Where(b => b.Item1 != GuideTarget.None);
}

/// <summary>The Getting started panel of both viewers: what to do, in order, and what is already done in the open project.</summary>
public sealed record GettingStarted(IReadOnlyList<GuideStep> Steps)
{
    public const string Title = "Getting started";
    public const string Intro = "From an empty project to credentials that no longer work for whoever copied them.";
    public const string Help = "Nothing arrives? The warnings at the top say which computers are asking to be allowed, and which bundles were held or failed, and why. For another job, start a new project on the Project panel at the left edge.";

    public static readonly GettingStarted None = new([]);

    /// <summary>The first step that isn't done; null when the rest can't be told.</summary>
    public GuideStep? Next => Steps.FirstOrDefault(s => s.Done == false);

    public string Progress => $"{Steps.Count(s => s.Done == true)} of {Steps.Count(s => s.Done is not null)} done";

    /// <summary>Whether to show this instead of the details, which would be empty.</summary>
    public static bool ShowFirst(SummaryView s) => s.Bundles == 0;

    public static async Task<GettingStarted> LoadAsync(IFindings viewer) => await LoadAsync(viewer, await viewer.SummaryAsync(), await viewer.HostsAsync(), await viewer.AllowedHostsAsync());

    public static async Task<GettingStarted> LoadAsync(IFindings viewer, SummaryView s, IReadOnlyList<HostRow> hosts, AllowedHosts allowed, IReadOnlyList<VaultAccess>? access = null)
    {
        // Being replaced is not replaced yet.
        var busy = s.NeedsRotation == 0 && s.Credentials > 0 && (await viewer.CredentialsAsync(new CredentialFilter { Status = CredentialStatus.InProgress })).Count > 0;
        return Of(s, hosts, allowed, busy, access ?? await viewer.VaultAccessAsync());
    }

    /// <summary>One step for the clouds: it leads to the panels where access was found, or to both.</summary>
    private static GuideStep Cloud(string title, string text, bool? done, IReadOnlyList<VaultAccess> found)
    {
        var clouds = VaultServices.Clouds.Where(c => found.Count == 0 || found.Any(a => a.Cloud == c)).Select(c => c == VaultServices.Aws ? (GuideTarget.Aws, "AWS") : (GuideTarget.Azure, "Azure")).ToList();
        var step = new GuideStep(title, text, done, clouds[0].Item1, clouds[0].Item2);
        return clouds.Count > 1 ? step with { Target2 = clouds[1].Item1, Button2 = clouds[1].Item2 } : step;
    }

    public static GettingStarted Of(SummaryView s, IReadOnlyList<HostRow> hosts, AllowedHosts allowed, bool inProgress = false, IReadOnlyList<VaultAccess>? access = null)
    {
        var found = (access ?? []).Where(a => a.Any).ToList();
        var open = found.Sum(a => a.Keys.Count(k => k.ToRotate));
        var notJudged = hosts.Count(h => h.Verdict is null);
        return new([
            new("Allow your computers", "Add the names of the computers you expect results from. Any other computer isn't scanned: the gatherer asks here first, waits about 3 minutes for you to allow it, and otherwise stops without having read anything. "
                + "While it waits, its card is in the warnings at the top: compare the fingerprint, then press Add to allowed hosts, and it goes on by itself. A bundle carried here by hand from such a computer is held until you allow it.",
                allowed.Hosts.Count > 0, GuideTarget.Allowed, "Allowed hosts"),
            new("Build a gatherer", "Use Get gatherer at the top. Pick Windows or Linux. The file holds an upload token, so keep it private.", s.Bundles > 0),
            new("Run it on each computer", "Copy it there and run it as administrator or root. It sends what it finds here by itself: hashes and places, never the secrets."
                + (allowed.Waiting.Count > 0 ? $" Still waiting for {allowed.Waiting.Count} allowed {(allowed.Waiting.Count == 1 ? "host" : "hosts")}." : ""), s.Bundles > 0 && allowed.Waiting.Count == 0),
            new("Say which hosts were compromised", "Check them on the Hosts tab and answer Yes or No. That decides which credentials need replacing, also on other hosts."
                + (notJudged > 0 ? $" Not judged yet: {notJudged} of {hosts.Count}." : ""), hosts.Count > 0 && notJudged == 0, GuideTarget.Hosts, "Hosts"),
            new("Look through the findings", "Pick a row to see where it was found. Link rows that are the same login, and mark what is no real credential as false_positive.", null, GuideTarget.Credentials, "Credentials"),
            Cloud("Replace the access to AWS and Azure first", "Do the servers get secrets from AWS or Azure? Then replace how they get in, before any secret in there: whoever has the old access can read the new secrets too. The panel lists that access under "
                + $"'{VaultAccess.Title}'." + (open > 0 ? $" Still to replace: {open}." : ""), found.Count == 0 ? null : open == 0 && found.All(a => a.Compromised.Count == 0), found),
            Cloud("See which secrets that access could read", $"Sign in on the panel and press Get list, for every vault or region the servers use. It shows names, never values. In AWS, go through every account the servers could get into, one at a time: sign in, get the lists, sign out, next account. "
                + "Count all that the access could read as exposed.", null, found),
            new("Then rotate the secrets", "Start with those that were exposed. Select one, change it where it is used, then make a script per host on the Remediation panel. A script is a dry run until you run it with --apply (-Apply on Windows)."
                + (s.NeedsRotation > 0 ? $" Still to rotate: {s.NeedsRotation}." : ""), s.Credentials > 0 && s.NeedsRotation == 0 && !inProgress, GuideTarget.Remediation, "Remediation"),
            new("Run the gatherer again", "On the same computers. A changed value is marked as rotated once every place has it, and one that is still there gets a warning."),
        ]);
    }
}
