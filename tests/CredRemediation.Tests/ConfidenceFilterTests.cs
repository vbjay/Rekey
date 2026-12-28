using CredRemediation.Core.Models;
using CredRemediation.Store;

namespace CredRemediation.Tests;

/// <summary>Uncertain findings can be left out of the list.</summary>
public class ConfidenceFilterTests
{
    [Fact]
    public void Uncertain_ones_can_be_left_out_and_become_certain_when_found_in_a_settings_file()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        GatherBundle Bundle(Confidence c, DateTimeOffset at) => new()
        {
            Host = new HostInfo { MachineName = "WEB01" }, GatheredAtUtc = at,
            Findings = [new Finding { Analyzer = "t", FilePath = "/a", Location = "Password", Name = "Password", Kind = CredentialKind.Password, Value = "fakepw1", Confidence = c }],
        };
        store.Ingest(Bundle(Confidence.Low, DateTimeOffset.UtcNow.AddHours(-2)));
        Assert.Single(store.ListCredentials());
        Assert.Single(store.ListCredentials(new() { Confidence = "low" }));
        Assert.Empty(store.ListCredentials(new() { Confidence = "Medium" }));
        store.Ingest(Bundle(Confidence.High, DateTimeOffset.UtcNow.AddHours(-1)));
        store.Ingest(Bundle(Confidence.Low, DateTimeOffset.UtcNow));
        Assert.Equal("High", Assert.Single(store.ListCredentials(new() { Confidence = "High" })).Confidence);
        Assert.Throws<ArgumentException>(() => store.ListCredentials(new() { Confidence = "x" }));
    }
}
