using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

public class StoreTests
{
    private const string Key = "test-db-key-not-real";

    private static async Task<GatherBundle> ScanSamples(string machine = "WEB01", DateTimeOffset? at = null, List<DnsResolution>? dns = null,
        List<string>? suffixes = null)
    {
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });
        return b with
        {
            BundleId = Guid.NewGuid(),
            GatheredAtUtc = at ?? DateTimeOffset.UtcNow,
            Host = new HostInfo { MachineName = machine, IpAddresses = ["10.9.9.9"], DnsSuffixes = suffixes ?? [] },
            DnsResolutions = dns ?? [],
        };
    }

    /// <summary>The key goes into a command as text: none may break out of it, and the file stays in SQLCipher 4's format.</summary>
    [Theory]
    [InlineData("it's a key")]
    [InlineData("'; DROP TABLE findings; --")]
    [InlineData("\"\\ p\u00e4ss \u6f22 %$k")]
    public void Any_text_can_be_the_key_of_a_sqlite_file(string key)
    {
        var dialect = new SqliteCipherDialect();
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".db");
        try
        {
            using (var db = dialect.Open(path, key, true))
            {
                Do(db, "CREATE TABLE t (a TEXT)");
                dialect.RekeyDatabase(db, key + "2");
                Do(db, "INSERT INTO t VALUES ('here')");
            }
            using (var db = dialect.Open(path, key + "2", false))
            {
                Assert.Equal("here", Do(db, "SELECT a FROM t"));
                Assert.Equal("sqlcipher", Do(db, "PRAGMA cipher"));
                Assert.Equal(4L, Convert.ToInt64(Do(db, "PRAGMA legacy")));
                Assert.Equal(1L, Do(db, "PRAGMA foreign_keys"));
            }
            Assert.Throws<InvalidDataException>(() => dialect.Open(path, key, false));
            Assert.Throws<ArgumentException>(() => dialect.Open(path, "", false));
        }
        finally { File.Delete(path); }

        static object? Do(System.Data.Common.DbConnection db, string sql)
        {
            using var cmd = db.CreateCommand();
            cmd.CommandText = sql;
            return cmd.ExecuteScalar();
        }
    }

    [Fact]
    public async Task Sqlite_file_is_encrypted_and_needs_the_key()
    {
        using var dir = new TempDir();
        var path = dir.File("findings.db");
        using (var s = CredentialStore.Open(path, Key)) s.Ingest(await ScanSamples());

        var header = new byte[16];
        using (var fs = File.OpenRead(path)) fs.ReadExactly(header);
        Assert.NotEqual("SQLite format 3\0", System.Text.Encoding.ASCII.GetString(header));
        var raw = File.ReadAllBytes(path);
        Assert.DoesNotContain("Fake-Passw0rd!1", System.Text.Encoding.UTF8.GetString(raw));

        Assert.Throws<InvalidDataException>(() => CredentialStore.Open(path, "wrong-key"));
        using var again = CredentialStore.Open(path, Key);
        Assert.NotEmpty(again.ListCredentials());
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Ingest_is_idempotent_and_deduplicates_across_hosts(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        var b1 = await ScanSamples("WEB01");
        var r1 = s.Ingest(b1);
        Assert.True(r1.NewCredentials > 10);
        Assert.True(s.Ingest(b1).AlreadyIngested);

        var r2 = s.Ingest(await ScanSamples("WEB02"));
        // Same configs gathered from a second web server: each credential is now seen on two hosts. Only machine keys are kept per host.
        Assert.Equal(2, r2.NewCredentials);
        Assert.Equal(4, s.ListCredentials().Count(c => c.Kind.StartsWith("MachineKey", StringComparison.Ordinal)));
        var stripe = s.ListCredentials(new CredentialFilter { Search = "StripeKey" }).Single();
        Assert.Equal(2, stripe.HostCount);
        Assert.True(stripe.Holds("sk_test_FAKEFAKEFAKEFAKE1234"));
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task The_database_holds_no_secret(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(await ScanSamples());
        var secrets = s.SecretsFor().Where(v => v.Length >= 6).ToList();
        Assert.True(secrets.Count > 5);
        var rows = System.Text.Json.JsonSerializer.Serialize(s.ListCredentials()) + System.Text.Json.JsonSerializer.Serialize(s.ListCredentials().SelectMany(c => s.FindingsFor(c.Id)));
        Assert.All(secrets, v => Assert.DoesNotContain(v, rows));
        Assert.Contains(s.ListCredentials(), c => c.Holds(secrets[0]));
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Rotated_credential_seen_again_goes_back_to_needs_rotation(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(await ScanSamples(at: DateTimeOffset.UtcNow.AddDays(-2)));
        var stripe = s.ListCredentials(new CredentialFilter { Search = "StripeKey" }).Single();
        s.SetStatus([stripe.Id], "rotated", "rotated in Stripe dashboard");
        Assert.Equal("rotated", s.GetCredential(stripe.Id).Status);

        var r = s.Ingest(await ScanSamples(at: DateTimeOffset.UtcNow.AddMinutes(1)));
        Assert.True(r.Reappeared >= 1);
        Assert.Equal("needs_rotation", s.GetCredential(stripe.Id).Status);
        Assert.Contains(s.HistoryFor(stripe.Id), h => h.Note?.Contains("after being marked rotated") == true);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Reset_changes_the_database_key(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using (var s = db.Open()) { s.Ingest(await ScanSamples()); s.ResetDbKey(Key, "new-key"); }
        Assert.Throws<InvalidDataException>(() => db.Open(Key));
        using var s2 = db.Open("new-key");
        Assert.NotEmpty(s2.ListCredentials());
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Findings_keep_linked_from(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        s.Ingest(await ScanSamples());
        var partner = s.ListCredentials(new CredentialFilter { Search = "PartnerApiKey" }).Single();
        Assert.EndsWith("web.config", s.FindingsFor(partner.Id).Single().LinkedFrom);
    }
}

public class LinkingTests
{
    [Theory]
    [InlineData("", "10.0.0.2", "alias's name")]
    [InlineData(" . ", "10.0.0.2", "alias's name")]
    [InlineData("sql01", " ", "stands for")]
    public void Empty_aliases_are_refused(string name, string target, string message)
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        Assert.Contains(message, Assert.Throws<ArgumentException>(() => s.AddAlias(name, target)).Message);
        Assert.Empty(s.ListResolutions());
    }

    private const string Key = "test-db-key-not-real";

    private static async Task<CredentialStore> Seed(TestDb db, List<DnsResolution>? dns = null, List<string>? suffixes = null)
    {
        var s = db.Open();
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false });
        s.Ingest(b with
        {
            Host = new HostInfo { MachineName = "WEB01", IpAddresses = ["10.9.9.9"], DnsSuffixes = suffixes ?? [] },
            DnsResolutions = dns ?? [],
        });
        return s;
    }

    private static long Id(CredentialStore s, string login, string host) =>
        s.ListCredentials().Single(c => c.EndpointLogin == login && c.EndpointHost == host && c.Kind == "ConnectionStringPassword").Id;

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Links_ip_and_dns_name_using_gatherer_lookups(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db, dns: [new DnsResolution { Name = "somesql.corp.example.test", Addresses = ["10.20.30.40"] }]);
        var ip = Id(s, "orders_app", "10.20.30.40");
        var name = Id(s, "orders_app", "somesql.corp.example.test");

        var proposals = await s.LinkByDnsAsync(new DnsLinkOptions { LinkDifferentSecrets = true });
        var p = proposals.Single(x => x.CredentialIds.Contains(ip));
        Assert.Contains(name, p.CredentialIds);
        Assert.Contains("10.20.30.40", p.Reason);
        Assert.NotNull(s.GetCredential(ip).GroupId);
        Assert.Equal(s.GetCredential(ip).GroupId, s.GetCredential(name).GroupId);
    }

    [Fact]
    public async Task The_same_login_with_different_secrets_is_only_linked_when_a_person_says_so()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        void Host(string name, string password) => s.Ingest(new GatherBundle
        {
            Host = new HostInfo { MachineName = name },
            Findings = [new Finding { Analyzer = "appsettings.json", FilePath = $"/{name}/appsettings.json", Location = "ConnectionStrings:Main", Name = "Main", Kind = CredentialKind.ConnectionStringPassword, Value = password,
                Endpoint = new CredentialEndpoint { Service = "sqlserver", Host = "sql01.corp.example.test", Port = 1433, Login = "orders" } }],
        });
        Host("REAL", "the-real-one");
        Host("OTHER", "something-else");
        var proposal = Assert.Single(await s.LinkByDnsAsync(new DnsLinkOptions()));
        Assert.True(proposal.SecretsDiffer);
        Assert.Empty(s.ListGroups());

        using var viewer = new FindingsViewer(s);
        var shown = Assert.Single(await viewer.PreviewByDnsAsync(live: false));
        Assert.True(shown.CanApply);
        Assert.False(shown.CanCheckAll);
        Assert.Contains("OTHER", shown.Warning);
        await viewer.ApplyProposalsAsync([shown]);
        Assert.Single(s.ListGroups());
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Links_short_name_and_fqdn_with_a_dns_suffix(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db);
        var shortId = Id(s, "crm_user", "somesql");
        var fqdnId = Id(s, "crm_user", "somesql.corp.example.test");

        Assert.DoesNotContain(await s.LinkByDnsAsync(new DnsLinkOptions { DryRun = true }), p => p.CredentialIds.Contains(shortId));

        var withSuffix = await s.LinkByDnsAsync(new DnsLinkOptions { ExtraSuffixes = ["corp.example.test"], DryRun = true });
        Assert.Contains(withSuffix, p => p.CredentialIds.Contains(shortId) && p.CredentialIds.Contains(fqdnId));
        Assert.Null(s.GetCredential(shortId).GroupId); // dry run changed nothing

        s.AddDnsSuffix("corp.example.test");
        await s.LinkByDnsAsync(new DnsLinkOptions { LinkDifferentSecrets = true });
        Assert.NotNull(s.GetCredential(shortId).GroupId);
        Assert.NotNull(s.GetCredential(shortId).GroupId);
        Assert.Equal(s.GetCredential(shortId).GroupId, s.GetCredential(fqdnId).GroupId);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Host_suffixes_from_the_gatherer_are_used(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db, suffixes: ["corp.example.test"]);
        await s.LinkByDnsAsync(new DnsLinkOptions { LinkDifferentSecrets = true });
        Assert.NotNull(s.GetCredential(Id(s, "crm_user", "somesql")).GroupId);
        Assert.Equal(s.GetCredential(Id(s, "crm_user", "somesql")).GroupId, s.GetCredential(Id(s, "crm_user", "somesql.corp.example.test")).GroupId);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Manual_alias_and_live_resolver_link(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db);
        // 10.20.30.41 (production config) is the same server as somesql per a manual alias.
        s.AddAlias("somesql.corp.example.test", "10.20.30.41");
        await s.LinkByDnsAsync(new DnsLinkOptions { LinkDifferentSecrets = true });
        Assert.NotNull(s.GetCredential(Id(s, "crm_user", "10.20.30.41")).GroupId);
        Assert.Equal(s.GetCredential(Id(s, "crm_user", "10.20.30.41")).GroupId, s.GetCredential(Id(s, "crm_user", "somesql.corp.example.test")).GroupId);

        using var db2 = new TestDb(provider);
        using var s2 = await Seed(db2);
        var asked = new List<string>();
        await s2.LinkByDnsAsync(new DnsLinkOptions
        {
            LinkDifferentSecrets = true,
            LiveResolver = (n, _) => { asked.Add(n); return Task.FromResult<IReadOnlyList<string>>(n == "somesql.corp.example.test" ? ["10.20.30.40"] : []); },
        });
        Assert.Contains("somesql.corp.example.test", asked);
        Assert.NotNull(s2.GetCredential(Id(s2, "orders_app", "10.20.30.40")).GroupId);
        Assert.Equal(s2.GetCredential(Id(s2, "orders_app", "10.20.30.40")).GroupId, s2.GetCredential(Id(s2, "orders_app", "somesql.corp.example.test")).GroupId);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Different_logins_on_the_same_server_are_not_linked(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db, dns: [new DnsResolution { Name = "somesql.corp.example.test", Addresses = ["10.20.30.40"] }]);
        await s.LinkByDnsAsync(new DnsLinkOptions { LinkDifferentSecrets = true });
        var orders = s.GetCredential(Id(s, "orders_app", "somesql.corp.example.test")).GroupId;
        var crm = s.GetCredential(Id(s, "crm_user", "somesql.corp.example.test")).GroupId;
        Assert.True(crm is null || crm != orders);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Marking_a_group_marks_every_member_unless_asked_not_to(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db, dns: [new DnsResolution { Name = "somesql.corp.example.test", Addresses = ["10.20.30.40"] }]);
        await s.LinkByDnsAsync(new DnsLinkOptions { LinkDifferentSecrets = true });
        var a = Id(s, "orders_app", "10.20.30.40");
        var b = Id(s, "orders_app", "somesql.corp.example.test");

        var changed = s.SetStatus([a], "rotated", "rotated login in SQL");
        Assert.Contains(b, changed);
        Assert.Equal("rotated", s.GetCredential(b).Status);

        s.SetStatus([a], "in-progress", null, applyToLinkedGroup: false);
        Assert.Equal("in_progress", s.GetCredential(a).Status);
        Assert.Equal("rotated", s.GetCredential(b).Status);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Same_secret_links_and_reuse_is_reported(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db);
        var proposals = s.LinkBySecret(dryRun: false);
        // crm_user's password appears with "somesql" and "somesql.corp.example.test": same secret, same login -> linked.
        Assert.Contains(proposals, p => p.Method == "same-secret" && p.CredentialIds.Contains(Id(s, "crm_user", "somesql")));
        Assert.NotNull(s.GetCredential(Id(s, "crm_user", "somesql")).GroupId);
        Assert.Equal(s.GetCredential(Id(s, "crm_user", "somesql")).GroupId, s.GetCredential(Id(s, "crm_user", "somesql.corp.example.test")).GroupId);
        // mailer's password in web.config (smtp network element) and appsettings.json (Smtp section) has the same
        // host, port and login, so it is already one credential with two occurrences.
        var mailer = s.ListCredentials().Single(c => c.EndpointLogin == "mailer");
        Assert.Equal(2, mailer.Occurrences);
    }

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Manual_link_merges_groups_and_unlink_dissolves(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = await Seed(db);
        var ids = s.ListCredentials().Take(4).Select(c => c.Id).ToList();
        var g1 = s.Link([ids[0], ids[1]], "manual", "same service account");
        var g2 = s.Link([ids[2], ids[3]], "manual", null);
        var merged = s.Link([ids[1], ids[2]], "manual", "all one account");
        Assert.Equal(Math.Min(g1, g2), merged);
        Assert.All(ids, id => Assert.Equal(merged, s.GetCredential(id).GroupId));

        s.Unlink(ids[0]);
        Assert.Null(s.GetCredential(ids[0]).GroupId);
        Assert.Equal(3, s.ListCredentials(new CredentialFilter { GroupId = merged }).Count);
    }
}

public class ServerProviderTests
{
    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task Secret_values_are_encrypted_in_the_database_and_wrong_key_is_refused(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using (var s = db.Open())
            s.Ingest(await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [TestHelpers.SamplesDir], ResolveDns = false }));

        // Read the raw column with plain ADO.NET: values must be ciphertext, never the secret.
        using var conn = Dialect.For(provider).Open(db.Target, TestDb.Key, false);
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT secret_hash FROM credentials WHERE secret_hash IS NOT NULL";
        using var r = cmd.ExecuteReader();
        var count = 0;
        while (r.Read())
        {
            var raw = r.GetString(0);
            Assert.StartsWith("v1:", raw);
            Assert.DoesNotContain("Fake", raw);
            count++;
        }
        Assert.True(count > 10);

        Assert.Throws<InvalidDataException>(() => db.Open("wrong-key"));
    }
}
