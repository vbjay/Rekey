using CredRemediation.Core.Models;
using CredRemediation.Store;

namespace CredRemediation.Tests;

public class RotationTests
{
    private static readonly DateTimeOffset Day = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static Finding F(string value, string path = "app.json", string location = "Api:Key", string scope = "") => new()
    {
        Analyzer = "test", FilePath = path, Location = location, Name = location, Kind = CredentialKind.ApiKey, Value = value, Scope = scope,
    };

    private static GatherBundle B(int day, string host, params Finding[] findings) =>
        new() { GatheredAtUtc = Day.AddDays(day), Host = new HostInfo { MachineName = host }, Findings = [.. findings] };

    private static CredentialRow Of(CredentialStore s, string value) => s.ListCredentials(new() { Replacements = true }).Single(c => c.SecretValue == value);

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void Changed_value_marks_the_credential_rotated_without_a_new_entry(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("old-value")));
        var r = s.Ingest(B(2, "WEB01", F("new-value")));
        Assert.Equal((1, 0, 0), (r.Rotated, r.PartlyRotated, r.NewCredentials));
        Assert.Equal(CredentialStatus.Rotated, Assert.Single(r.Changes).To);
        Assert.Equal("old-value", Assert.Single(s.ListCredentials()).SecretValue);
        Assert.Equal((1, 0, 1), (s.Summary().Credentials, s.Summary().NeedsRotation, s.Summary().Rotated));
        Assert.Equal("new-value", Assert.Single(s.ListCredentials(new() { Status = CredentialStatus.Current })).SecretValue);
        var (old, @new) = (Of(s, "old-value"), Of(s, "new-value"));
        Assert.Equal(CredentialStatus.Rotated, old.Status);
        Assert.Contains($"#{@new.Id}", old.StatusNote);
        Assert.Equal(CredentialStatus.Current, @new.Status);
        var change = Assert.Single(s.ValueChangesFor(old.Id));
        Assert.Equal((old.Id, @new.Id), (change.OldCredentialId, change.NewCredentialId));
        Assert.Equal(change, Assert.Single(s.ValueChangesFor(@new.Id)));

        // Unchanged reruns change nothing; the next rotation retires the current value.
        r = s.Ingest(B(3, "WEB01", F("new-value")));
        Assert.Equal((0, 0, 0), (r.Rotated, r.PartlyRotated, r.Reappeared));
        Assert.Equal(CredentialStatus.Current, Of(s, "new-value").Status);
        s.Ingest(B(4, "WEB01", F("third-value")));
        Assert.Equal(CredentialStatus.Rotated, Of(s, "new-value").Status);
        Assert.Equal(CredentialStatus.Current, Of(s, "third-value").Status);
        Assert.Equal("old-value", Assert.Single(s.ListCredentials()).SecretValue);

        // Found again after it was replaced itself: now it is a finding.
        s.Ingest(B(5, "WEB02", F("new-value")));
        Assert.Equal(["new-value", "old-value"], s.ListCredentials().Select(c => c.SecretValue!).Order());
    }

    [Fact]
    public void New_value_can_look_like_another_kind_of_secret()
    {
        const string Key = "CMSAzureSharedKey"; // not a common name, so both files hold the same credential
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("old-value", location: Key) with { Kind = CredentialKind.StorageAccountKey }, F("old-value", "bin/app.json", Key) with { Kind = CredentialKind.StorageAccountKey }));
        var r = s.Ingest(B(2, "WEB01", F("new-value", location: Key), F("new-value", "bin/app.json", Key)));
        Assert.Equal((1, 0, 0), (r.Rotated, r.PartlyRotated, r.NewCredentials));
        Assert.Equal(("old-value", CredentialStatus.Rotated), (s.ListCredentials().Single().SecretValue, s.ListCredentials().Single().Status));
    }

    [Fact]
    public void Two_kinds_of_secret_in_one_place_are_followed_one_by_one()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("key-1"), F("pw-1") with { Kind = CredentialKind.Password }));
        s.Ingest(B(2, "WEB01", F("key-1"), F("pw-2") with { Kind = CredentialKind.Password }));
        Assert.Equal((CredentialStatus.NeedsRotation, CredentialStatus.Rotated), (Of(s, "key-1").Status, Of(s, "pw-1").Status));
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void Old_value_still_on_another_host_is_in_progress_until_it_changes_there_too(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("old-value")));
        s.Ingest(B(1, "WEB02", F("old-value")));
        var r = s.Ingest(B(2, "WEB01", F("new-value")));
        Assert.Equal((0, 1), (r.Rotated, r.PartlyRotated));
        Assert.Equal(CredentialStatus.InProgress, Of(s, "old-value").Status);
        Assert.Contains("WEB02", Of(s, "old-value").StatusNote);
        r = s.Ingest(B(3, "WEB02", F("new-value")));
        Assert.Equal((1, 0), (r.Rotated, r.PartlyRotated));
        Assert.Equal(CredentialStatus.Rotated, Of(s, "old-value").Status);

        // A later gather that still finds the old value reopens it.
        Assert.Equal(1, s.Ingest(B(4, "WEB03", F("old-value"))).Reappeared);
        Assert.Equal(CredentialStatus.NeedsRotation, Of(s, "old-value").Status);
    }

    [Fact]
    public void Bundles_loaded_out_of_order_give_the_same_result()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(2, "WEB01", F("new-value")));
        s.Ingest(B(1, "WEB01", F("old-value")));
        Assert.Equal(CredentialStatus.Rotated, Of(s, "old-value").Status);
        Assert.Equal(CredentialStatus.Current, Of(s, "new-value").Status);
    }

    [Fact]
    public void Repointed_reordered_and_removed_settings_are_not_rotations()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("pw-a", location: "Db", scope: "sql|a|sa"), F("k1", location: "Keys:0"), F("k2", location: "Keys:1"), F("gone", location: "Gone")));
        var r = s.Ingest(B(2, "WEB01", F("pw-b", location: "Db", scope: "sql|b|other"), F("k2", location: "Keys:0"), F("k1", location: "Keys:1")));
        Assert.Equal((0, 0), (r.Rotated, r.PartlyRotated));
        Assert.All(s.ListCredentials(), c => Assert.Equal(CredentialStatus.NeedsRotation, c.Status));
    }

    [Fact]
    public void Changing_to_a_value_that_was_already_exposed_does_not_call_it_current()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(0, "WEB09", F("known-bad")));
        s.Ingest(B(1, "WEB01", F("old-value")));
        s.Ingest(B(2, "WEB01", F("known-bad")));
        Assert.Equal(CredentialStatus.Rotated, Of(s, "old-value").Status);
        Assert.Equal(CredentialStatus.NeedsRotation, Of(s, "known-bad").Status);
    }

    [Fact]
    public void Statuses_people_set_are_kept_and_a_group_marked_rotated_leaves_the_current_value()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("not-a-secret"), F("p1", location: "P")));
        s.SetStatus([Of(s, "not-a-secret").Id], CredentialStatus.FalsePositive, null);
        s.Ingest(B(2, "WEB01", F("not-a-secret-2"), F("p2", location: "P")));
        Assert.Equal(CredentialStatus.FalsePositive, Of(s, "not-a-secret").Status);
        Assert.Equal(CredentialStatus.FalsePositive, Of(s, "not-a-secret-2").Status);

        var (p1, p2) = (Of(s, "p1").Id, Of(s, "p2").Id);
        var g = s.Link([p1, p2], "manual", null);
        s.SetStatus([p1], CredentialStatus.Rotated, null);
        s.SetGroupStatus(g, CredentialStatus.Rotated, null);
        Assert.Equal(CredentialStatus.Current, s.GetCredential(p2).Status);
    }

    private static List<(string Method, string Values)> Links(CredentialStore s)
    {
        var byId = s.ListCredentials().ToDictionary(c => c.Id, c => c.Name);
        return s.LinkBySecret(dryRun: false).Select(p => (p.Method, string.Join(",", p.CredentialIds.Select(i => byId[i]).Order()))).ToList();
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void Equal_values_alone_are_reported_but_not_merged_or_linked(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("same", "https://v.vault.azure.net/secrets/BillingFeed", "BillingFeed"), F("same", "a.json", "Reports:Export"),
            F("same", "b.json", "ApiKey"), F("same", "c.json", "ApiKey")));
        Assert.Equal(4, s.ListCredentials().Count);
        Assert.Equal([("reuse", "ApiKey,ApiKey,BillingFeed,Reports:Export")], Links(s));
        Assert.All(s.ListCredentials(), c => Assert.Null(c.GroupId));
    }

    [Fact]
    public void Equal_values_with_a_matching_name_are_one_secret()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("same", "https://v.vault.azure.net/secrets/Stripe--ApiKey", "Stripe--ApiKey"), F("same", "a.json", "Stripe:ApiKey"), F("same", "b.json", "Payments:Stripe:ApiKey")));
        Assert.Equal(2, s.ListCredentials().Count); // the first two are the same name; the longer one is linked
        Assert.Equal("same-secret", Assert.Single(Links(s)).Method);
        Assert.Single(s.ListGroups());
    }

    [Fact]
    public void Rows_from_an_older_database_are_split_by_setting_and_keep_their_status()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("same", "a.json", "Orders:Feed")));
        // Rebuild what the older version stored: one value-only credential holding both settings.
        s.MakeValueOnlyForTest(s.ListCredentials().Single().Id, "same");
        s.Ingest(B(1, "WEB01", F("same", "a.json", "Orders:Feed")));
        Assert.Single(s.ListCredentials());
        s.SetStatus([s.ListCredentials().Single().Id], CredentialStatus.AcceptedRisk, null);
        var r = s.Ingest(B(2, "WEB01", F("same", "a.json", "Orders:Feed"), F("same", "b.json", "Billing:Feed")));
        Assert.Equal((1, 0, 0), (r.NewCredentials, r.Rotated, r.PartlyRotated));
        Assert.Equal([CredentialStatus.AcceptedRisk, CredentialStatus.NeedsRotation], s.ListCredentials().Select(c => c.Status).Order());
        Assert.All(s.ListCredentials(), c => Assert.Equal("same", c.SecretValue));
    }

    [Fact]
    public async Task Matches_wait_for_approval_unless_automatic_linking_is_on()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("same", "a.json", "Stripe:ApiKey"), F("same", "b.json", "Payments:Stripe:ApiKey")));
        var intake = new CredRemediation.Tool.Intake(s, () => throw new InvalidOperationException(), true);
        Assert.Contains("0 by DNS, 1 by same secret. Nothing was linked", await intake.MatchAsync(apply: false, default));
        Assert.Empty(s.ListGroups());
        Assert.StartsWith("Linked 1", await intake.MatchAsync(apply: true, default));
        Assert.Single(s.ListGroups());
        Assert.Null(await intake.MatchAsync(apply: false, default));
    }

    [Fact]
    public void A_vault_change_reported_by_another_machine_waits_for_a_person()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        const string path = "https://v.vault.azure.net/secrets/K";
        s.Ingest(B(1, "PC1", F("old-value", path)));
        var r = s.Ingest(B(2, "PC2", F("new-value", path)));
        Assert.Equal((0, 1), (r.Rotated, r.PartlyRotated));
        Assert.Equal((CredentialStatus.InProgress, CredentialStatus.NeedsRotation), (Of(s, "old-value").Status, Of(s, "new-value").Status));
        Assert.Contains("PC2", Of(s, "old-value").StatusNote);
        // The same reader seeing its own value change is enough.
        Assert.Equal(1, s.Ingest(B(3, "PC2", F("newer-value", path))).Rotated);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_credential_stored_under_a_short_name_gets_the_full_key_when_seen_again(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(B(1, "WEB01", F("v", location: "Smtp:Password") with { Name = "Password" }));
        Assert.Equal("Password", Assert.Single(s.ListCredentials()).DisplayName);
        s.Ingest(B(2, "WEB01", F("v", location: "Smtp:Password")));
        s.Ingest(B(3, "WEB01", F("v", location: "Smtp:Password") with { Name = "Password" })); // from an older gatherer
        var c = Assert.Single(s.ListCredentials());
        Assert.Equal(("Smtp:Password", "Smtp:Password"), (c.Name, c.DisplayName));
    }
}
