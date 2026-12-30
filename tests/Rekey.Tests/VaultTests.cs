using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Rekey.Core.Analyzers;
using Rekey.Core.Models;
using Rekey.Core.Vaults;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

/// <summary>What Rekey does with vaults: it knows names, versions and dates, and never a value.</summary>
public class VaultTests
{
    private const string Key = VaultServices.AzureKeyVault, Secrets = VaultServices.SecretsManager, Parameters = VaultServices.ParameterStore;
    private static readonly VaultPlace Mail = new(Key, "shop-prod", "Mail--Password");

    public static TheoryData<string, string, string?> Places => new()
    {
        { Key, "shop-prod", null }, { Key, "shop-prod", "Mail--Password" }, { Secrets, "eu-west-1", null }, { Secrets, "eu-west-1", "shop/db-AbCdEf" },
        { Parameters, "eu-west-1", null }, { Parameters, "eu-west-1", "/shop/db" },
    };

    [Theory]
    [MemberData(nameof(Places))]
    public void Only_lists_are_asked_for(string service, string where, string? item)
    {
        var c = VaultLookup.Command(new(service, where, item)).ToArray();
        Assert.Contains(string.Join(' ', c.TakeWhile(a => !a.StartsWith("--"))), new[] { "keyvault secret list", "keyvault secret list-versions", "secretsmanager list-secrets", "secretsmanager list-secret-version-ids", "ssm describe-parameters" });
    }

    /// <summary>The options that 'az ... --help' and 'aws ... help' list. The tools refuse a command with any other.</summary>
    [Theory]
    [MemberData(nameof(Places))]
    public void Only_options_that_the_tool_has_are_used(string service, string where, string? item)
    {
        var c = VaultLookup.Command(new(service, where, item)).ToArray();
        string[] known = c[1..3] switch
        {
            ["secret", "list"] => ["--vault-name", "--include-managed", "--query"],
            ["secret", "list-versions"] => ["--vault-name", "--name", "--query"],
            ["list-secrets", _] => ["--region", "--query"],
            ["list-secret-version-ids", _] => ["--region", "--secret-id", "--query"],
            _ => ["--region", "--parameter-filters", "--query"],
        };
        Assert.All(c.Where(a => a.StartsWith("--")), a => Assert.Contains(a, known));
    }

    [Fact]
    public async Task A_vault_that_does_not_exist_is_said_so()
    {
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => Ask(Mail, "", 1, "ERROR: Max retries exceeded (Caused by ProxyError('Unable to connect to proxy', OSError('Tunnel connection failed: 503 Service Unavailable')))"));
        Assert.Contains("no answer from the vault shop-prod", ex.Message);
    }

    [Theory]
    [InlineData(Key, "shop-prod --id x", null)]
    [InlineData(Key, "--help", null)]
    [InlineData(Key, "shop.evil.example", null)]
    [InlineData(Key, "shop-prod", "--id")]
    [InlineData(Key, "shop-prod", "a b")]
    [InlineData(Secrets, "", null)]
    [InlineData(Secrets, "eu-west-1", "--with-decryption")]
    [InlineData(Secrets, "eu-west-1", "a\nb")]
    [InlineData(Parameters, "eu-west-1.evil.example", null)]
    [InlineData(Parameters, "eu-west-1", "/a,Key=Type")]
    [InlineData("other", "x", null)]
    public async Task What_is_no_name_never_gets_to_the_command_line(string service, string where, string? item)
    {
        var ran = false;
        CloudCli cli = (_, _) => { ran = true; return Task.FromResult((0, "[]", "")); };
        foreach (var cloud in new[] { VaultLookup.Azure, VaultLookup.Aws })
            await Assert.ThrowsAsync<ArgumentException>(() => new VaultLookup(cloud, cli).LookUpAsync(new(service, where, item)));
        Assert.False(ran);
    }

    private static Task<IReadOnlyList<VaultItem>> Ask(VaultPlace place, string output, int code = 0, string error = "") =>
        new VaultLookup(VaultLookup.CloudOf(place.Service), (_, _) => Task.FromResult((code, output, error))).LookUpAsync(place);

    [Fact]
    public async Task Answers_are_read()
    {
        Assert.Equal(["A", "B"], (await Ask(Mail with { Item = null }, """[{"id":"https://shop-prod.vault.azure.net/secrets/B","changed":"2026-02-01T10:00:00+00:00"},{"id":"https://shop-prod.vault.azure.net/secrets/A","changed":null}]""")).Select(i => i.Name));
        Assert.Equal(new VaultItem("Mail--Password", "v2", new(2026, 3, 1, 0, 0, 0, default)), Assert.Single(await Ask(Mail,
            """[{"id":"https://shop-prod.vault.azure.net/secrets/Mail--Password/v2","changed":"2026-03-01T00:00:00+00:00"},{"id":"https://shop-prod.vault.azure.net/secrets/Mail--Password/v1","changed":"2026-01-01T00:00:00+00:00"}]""")));
        Assert.Equal(new VaultItem("shop/db", "n", new(2026, 3, 1, 0, 0, 0, default)), Assert.Single(await Ask(new(Secrets, "eu-west-1", "shop/db-AbCdEf", "000000000000"),
            """{"name":"shop/db","arn":"arn:aws:secretsmanager:eu-west-1:000000000000:secret:shop/db-AbCdEf","versions":[{"id":"o","stages":["AWSPREVIOUS"],"changed":"2026-01-01T00:00:00+00:00"},{"id":"p","stages":null,"changed":"2026-04-01T00:00:00+00:00"},{"id":"n","stages":["AWSCURRENT"],"changed":"2026-02-28T19:00:00-05:00"}]}""")));
        Assert.Equal("7", Assert.Single(await Ask(new(Parameters, "eu-west-1", "/shop/db"), """[{"name":"/shop/db","arn":null,"version":7,"changed":"2026-03-01T00:00:00+00:00"}]""")).Version);
        Assert.Empty(await Ask(Mail, "", 3, "ERROR: (SecretNotFound) A secret with (name/id) Mail--Password was not found in this key vault."));
    }

    [Fact]
    public async Task Problems_say_what_to_do()
    {
        async Task<string> Says(VaultPlace p, string output, int code = 1, string error = "") => (await Assert.ThrowsAsync<InvalidOperationException>(() => Ask(p, output, code, error))).Message;
        Assert.EndsWith("docker compose exec azure sign-in", await Says(Mail, "", error: "ERROR: Please run 'az login' to setup account."));
        Assert.EndsWith("docker compose exec aws sign-in", await Says(new(Parameters, "eu-west-1"), "", error: "\nUnable to locate credentials. You can configure credentials by running \"aws login\"."));
        Assert.Contains("(Forbidden)", await Says(Mail, "", error: "ERROR: (Forbidden) Caller is not authorized to perform action on resource."));
        Assert.Contains("signed in to account 111111111111", await Says(new(Parameters, "eu-west-1", "/shop/db", "000000000000"), """[{"name":"/shop/db","arn":"arn:aws:ssm:eu-west-1:111111111111:parameter/shop/db","version":1}]""", 0));
        Assert.Contains("can't be read", await Says(Mail, "<html>", 0));
    }

    [Fact]
    public async Task The_API_asks_the_container_and_has_no_other_way()
    {
        await using var app = VaultService.Create(new VaultLookup(VaultLookup.Azure, (_, _) => Task.FromResult((0, """[{"id":"https://shop-prod.vault.azure.net/secrets/Mail--Password/v2","changed":"2026-03-01T00:00:00+00:00"}]""", ""))),
            "key-of-azure", Serilog.Core.Logger.None, k => k.ListenLocalhost(FreePort));
        await app.StartAsync();
        var client = new VaultClient(cloud => cloud == VaultLookup.Azure ? $"http://localhost:{FreePort}" : null, cloud => "key-of-" + cloud, () => new HttpClientHandler());
        Assert.Equal("v2", Assert.Single(await client.LookUpAsync(Mail)).Version);
        // The container checks again: it doesn't trust the API either.
        using var http = new HttpClient().With("key-of-azure");
        using var bad = await http.PostAsync($"http://localhost:{FreePort}", new StringContent("""{"service":"azure-key-vault","where":"--help"}"""));
        Assert.Equal(System.Net.HttpStatusCode.UnprocessableEntity, bad.StatusCode);
        Assert.Contains("docker-up.sh --aws", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.LookUpAsync(new(Parameters, "eu-west-1")))).Message);
        await app.StopAsync();
        Assert.Contains("docker-up.sh --azure", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.LookUpAsync(Mail))).Message);
    }

    private static readonly int FreePort = TestPort();
    private static int TestPort() { using var l = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0); l.Start(); return ((System.Net.IPEndPoint)l.LocalEndpoint).Port; }

    [Theory]
    [InlineData(Key, "Stripe--ApiKey", "Stripe:ApiKey", true)]
    [InlineData(Key, "Stripe--ApiKey", "Shop:Stripe:ApiKey", true)]
    [InlineData(Parameters, "/shop/Stripe/ApiKey", "Stripe:ApiKey", true)]
    [InlineData(Parameters, "/shop/Stripe/ApiKey", "Stripe__ApiKey", true)]
    [InlineData(Key, "Mail--Password", "Password", false)]
    [InlineData(Key, "Stripe-ApiKey", "Stripe:ApiKey", false)]
    public void Each_kind_of_vault_has_its_own_way_to_write_a_setting(string service, string item, string setting, bool same) => Assert.Equal(same, VaultPlace.SameName(service, item, setting));

    // ---------------------------------------------------------------- findings

    private static Finding Reference(VaultPlace place, string path = "app.json") => place.ToFinding("test", new FileAnalysisContext { FilePath = path, Content = "x" }, 0);
    private static Finding InFile(string value) => new() { Analyzer = "test", FilePath = "app.json", Location = "Mail:Password", Name = "Mail:Password", Kind = CredentialKind.Password, Value = value };
    private static GatherBundle B(DateTimeOffset at, string host, params Finding[] findings) => new() { GatheredAtUtc = at, Host = new HostInfo { MachineName = host }, Findings = [.. findings] };
    private static VaultItem Version(string version, DateTimeOffset at) => new(Mail.Item!, version, at);

    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public void A_newer_version_marks_what_is_only_in_a_vault_as_rotated(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        var now = DateTimeOffset.UtcNow;
        s.Ingest(B(now.AddDays(-2), "WEB01", Reference(Mail)));
        s.Ingest(B(now.AddDays(-2), "WEB02", Reference(Mail, "other.json")));
        var c = Assert.Single(s.ListCredentials()); // one place, whoever names it
        Assert.Equal((2, "Azure Key Vault shop-prod: Mail--Password"), (c.HostCount, s.VaultOf(c.Id)!.Place));
        Assert.False(s.VaultOf(c.Id)!.Linked);

        // What was there before can be what was exposed.
        Assert.False(s.SaveVault(c.Id, Mail, Version("v1", now.AddDays(-30))));
        Assert.Equal((CredentialStatus.NeedsRotation, true, false), (s.GetCredential(c.Id).Status, s.VaultOf(c.Id)!.Linked, s.VaultOf(c.Id)!.Newer));
        Assert.True(s.SaveVault(c.Id, Mail, Version("v2", now.AddMinutes(5))));
        Assert.Equal(CredentialStatus.Rotated, s.GetCredential(c.Id).Status);
        Assert.Contains("version v2", s.GetCredential(c.Id).StatusNote);
        // The file goes on naming the same place.
        s.Ingest(B(now.AddDays(1), "WEB01", Reference(Mail)));
        Assert.Equal(CredentialStatus.Rotated, s.GetCredential(c.Id).Status);
        Assert.True(s.RemoveVault(c.Id));
        Assert.False(s.RemoveVault(c.Id));
    }

    [Fact]
    public void For_a_secret_in_a_file_a_person_decides()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(DateTimeOffset.UtcNow.AddDays(-2), "WEB01", InFile("old-value")));
        var c = Assert.Single(s.ListCredentials());
        Assert.Null(s.VaultOf(c.Id));
        Assert.False(s.SaveVault(c.Id, Mail, Version("v2", DateTimeOffset.UtcNow.AddMinutes(5))));
        Assert.Equal((CredentialStatus.NeedsRotation, true), (s.GetCredential(c.Id).Status, s.VaultOf(c.Id)!.Newer));
        Assert.Contains("only a person can tell", s.VaultOf(c.Id)!.Text);
        Assert.False(s.SaveVault(c.Id, Mail, null));
        Assert.StartsWith("Not in the vault", s.VaultOf(c.Id)!.Text);
        // The one that goes by its name comes first.
        Assert.Equal([("Mail--Password", true), ("Alpha", false)], s.VaultChoices(c.Id, Key, [new("Alpha", null, null), new("Mail--Password", null, null)]).Select(x => (x.Name, x.SameName)));
    }

    [Fact]
    public void Names_of_vaults_are_not_taken_for_the_same_secret()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(DateTimeOffset.UtcNow, "WEB01", Reference(Mail), Reference(Mail with { Where = "other-vault" }), Reference(Mail with { Item = null })));
        Assert.Equal(3, s.ListCredentials().Count);
        Assert.Empty(s.LinkBySecret(dryRun: true));
        Assert.Empty(s.LinkBySetting(dryRun: true));
    }

    private sealed class FakeVaults(Func<VaultPlace, IReadOnlyList<VaultItem>> answer) : IVaults
    {
        public Task<IReadOnlyList<VaultItem>> LookUpAsync(VaultPlace place, CancellationToken ct = default) => Task.FromResult(answer(place));
    }

    [Fact]
    public async Task The_viewers_list_link_check_and_unlink()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(DateTimeOffset.UtcNow.AddDays(-2), "WEB01", InFile("old-value")));
        var id = Assert.Single(s.ListCredentials()).Id;
        var version = "v1";
        using var viewer = new FindingsViewer(s, vaults: new FakeVaults(p => p.Item is null ? [new("Alpha", null, null), new("Mail--Password", null, null)] : p.Item == "Mail--Password" ? [new(p.Item, version, new(2026, 1, 1, 0, 0, 0, default))] : []));
        Assert.Equal("Mail--Password", (await viewer.VaultItemsAsync(id, Key, " shop-prod ", null))[0].Name);
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.CheckVaultAsync(id));
        await Assert.ThrowsAsync<ArgumentException>(() => viewer.LinkVaultAsync(id, Key, "shop-prod", "Gone", null));
        Assert.StartsWith("Version v1", await viewer.LinkVaultAsync(id, Key, "shop-prod", "Mail--Password", null));
        version = "v2";
        Assert.StartsWith("Version v2", await viewer.CheckVaultAsync(id));
        var detail = await viewer.DetailAsync(id);
        Assert.Equal("v2", detail.Vault!.Version);
        Assert.Contains("Azure Key Vault shop-prod: Mail--Password", MarkdownReport.Credential(detail));
        Assert.True(await viewer.UnlinkVaultAsync(id));
        Assert.Null((await viewer.DetailAsync(id)).Vault);
    }

    [Fact]
    public async Task Without_Docker_it_says_what_is_needed()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(DateTimeOffset.UtcNow, "WEB01", Reference(Mail)));
        using var viewer = new FindingsViewer(s, vaults: new VaultClient(_ => null, _ => ""));
        Assert.Contains("docker-up.sh --azure", (await Assert.ThrowsAsync<InvalidOperationException>(() => viewer.CheckVaultAsync(s.ListCredentials()[0].Id))).Message);
    }
}
