using Rekey.Core.Models;

namespace Rekey.Core.Bundles;

/// <summary>One line of a bundle's contents: first the <see cref="Head"/>, then one file, error, log entry, DNS name or finding each. So a bundle can be written and loaded without ever being in memory as a whole.</summary>
public sealed record BundlePart
{
    /// <summary>Everything about the bundle except its lists, which are empty here.</summary>
    public GatherBundle? Head { get; init; }
    public ScannedFile? File { get; init; }
    public GatherError? Error { get; init; }
    public AnalyzerLogEntry? Log { get; init; }
    public GathererLogEntry? Said { get; init; }
    public DnsResolution? Dns { get; init; }
    public Finding? Finding { get; init; }

    /// <summary>The lists of a bundle that is in memory, part by part.</summary>
    public static IEnumerable<BundlePart> Of(GatherBundle b) =>
        b.Files.Select(x => new BundlePart { File = x })
            .Concat(b.Errors.Select(x => new BundlePart { Error = x }))
            .Concat(b.AnalyzerLog.Select(x => new BundlePart { Log = x }))
            .Concat(b.GathererLog.Select(x => new BundlePart { Said = x }))
            .Concat(b.DnsResolutions.Select(x => new BundlePart { Dns = x }))
            .Concat(b.Findings.Select(x => new BundlePart { Finding = x }));
}
