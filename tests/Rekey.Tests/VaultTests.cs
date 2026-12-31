using Rekey.Core.Gathering;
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
        Assert.EndsWith("The Azure panel of a viewer shows how.", await Says(Mail, "", error: "ERROR: Please run 'az login' to setup account."));
        Assert.EndsWith("The AWS panel of a viewer shows how.", await Says(new(Parameters, "eu-west-1"), "", error: "\nUnable to locate credentials. You can configure credentials by running \"aws login\"."));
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

    private static Task<VaultSignIn> Who(string cloud, params (int, string, string)[] answers)
    {
        var next = new Queue<(int, string, string)>(answers);
        return new VaultLookup(cloud, (_, _) => Task.FromResult(next.Dequeue())).SignInAsync(cloud);
    }

    [Fact]
    public async Task Who_is_signed_in_is_told_without_anything_secret()
    {
        var me = (0, """{"who":"me@example.com","where":"t1"}""", "");
        Assert.Equal(new(VaultSignIn.SignedIn, "me@example.com (tenant t1)"), await Who(VaultLookup.Azure, me, (0, """{"until":"2026-01-01 10:00:00"}""", "")));
        // The tool still knows the name after the sign-in is over.
        Assert.Equal(new(VaultSignIn.SignedOut), await Who(VaultLookup.Azure, me, (1, "", "ERROR: AADSTS700082: The refresh token has expired due to inactivity.")));
        Assert.Equal(new(VaultSignIn.SignedOut), await Who(VaultLookup.Azure, (1, "", "ERROR: Please run 'az login' to setup account.")));
        Assert.Equal(new(VaultSignIn.SignedIn, "ListOnly/me (account 000000000000)"), await Who(VaultLookup.Aws, (0, """{"who":"arn:aws:sts::000000000000:assumed-role/ListOnly/me","where":"000000000000"}""", "")));
        Assert.Equal(new(VaultSignIn.SignedOut), await Who(VaultLookup.Aws, (255, "", "Error loading SSO Token: Token for x does not exist")));
        Assert.Equal((VaultSignIn.Unknown, true), await Who(VaultLookup.Aws, (255, "", "Could not connect to the endpoint URL")) is var u ? (u.State, u.CanLook) : default);
        // The token itself never leaves Azure's tool.
        Assert.Equal("{until:expiresOn}", VaultLookup.WhoCommands(VaultLookup.Azure, null)[1][^1]);
    }

    [Fact]
    public async Task The_sign_in_is_asked_again_when_asked_to_or_after_a_failure()
    {
        var port = TestPort();
        var signedIn = false;
        var asked = 0;
        CloudCli cli = (a, _) => Task.FromResult(a[0] == "sts" && ++asked > 0 && signedIn ? (0, """{"who":"arn:aws:iam::000000000000:user/me","where":"000000000000"}""", "") : (255, "", "Unable to locate credentials"));
        await using var app = VaultService.Create(new VaultLookup(VaultLookup.Aws, cli), "k", Serilog.Core.Logger.None, k => k.ListenLocalhost(port));
        await app.StartAsync();
        var client = new VaultClient(cloud => cloud == VaultLookup.Aws ? $"http://localhost:{port}/" : null, _ => "k", () => new HttpClientHandler());
        Assert.Equal(VaultSignIn.NotRunning, (await client.SignInAsync(VaultLookup.Azure)).State);
        Assert.Equal(VaultSignIn.SignedOut, (await client.SignInAsync(VaultLookup.Aws)).State);
        signedIn = true;
        Assert.Equal(VaultSignIn.SignedOut, (await client.SignInAsync(VaultLookup.Aws)).State); // still the last answer
        Assert.Equal(VaultSignIn.SignedIn, (await client.SignInAsync(VaultLookup.Aws, again: true)).State);
        await client.SignInAsync(VaultLookup.Aws);
        Assert.Equal(2, asked);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.LookUpAsync(new(Parameters, "eu-west-1")));
        signedIn = false;
        Assert.Equal(VaultSignIn.SignedOut, (await client.SignInAsync(VaultLookup.Aws)).State);
        await app.StopAsync();
        Assert.Equal(VaultSignIn.NotRunning, (await client.SignInAsync(VaultLookup.Aws, again: true)).State);
    }

    [Fact]
    public void The_steps_to_sign_in_fit_what_is_missing()
    {
        string[] Commands(string state, bool demo = false) => [.. VaultChecks.SignInSteps(VaultServices.Azure, demo, new(state)).Select(s => s.Command).OfType<string>()];
        Assert.Equal(["scripts/docker-up.sh --azure", "docker compose exec azure sign-in"], Commands(VaultSignIn.NotRunning));
        Assert.Equal(["docker compose exec azure sign-in"], Commands(VaultSignIn.SignedOut));
        Assert.Equal(["scripts/docker-up.sh --demo --azure", "docker compose --env-file .env.demo exec azure sign-in"], Commands(VaultSignIn.NotRunning, demo: true));
        Assert.Equal(["docker compose exec azure sign-out"], Commands(VaultSignIn.SignedIn));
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
        // A linked one is settled. Without the link, only its name says that it may be the same.
        VaultItem[] items = [new("Alpha", null, null), new("Mail--Password", null, null)];
        Assert.Equal([("Mail--Password", 1, 0), ("Alpha", 0, 0)], s.VaultSecrets(Key, "SHOP-prod", items).Select(x => (x.Name, x.Known.Count, x.Maybe.Count)));
        s.RemoveVault(c.Id);
        Assert.Equal([("Mail--Password", 0, 1), ("Alpha", 0, 0)], s.VaultSecrets(Key, "shop-prod", items).Select(x => (x.Name, x.Known.Count, x.Maybe.Count)));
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
        public Task<VaultSignIn> SignInAsync(string cloud, bool again = false, CancellationToken ct = default) => Task.FromResult(new VaultSignIn(VaultSignIn.SignedIn, "me"));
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
        Assert.Equal(id, Assert.Single((await viewer.VaultSecretsAsync(Key, " shop-prod "))[0].Maybe).Id);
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

    private static readonly DateTimeOffset Old = new(2025, 1, 1, 0, 0, 0, default);

    [Theory]
    [InlineData("ApiKey", "aws_secret_access_key", "default:aws_secret_access_key", "/home/x/.aws/credentials", null, "aws")]
    [InlineData("Token", "refreshToken", "refreshToken", @"C:\Users\x\.aws\sso\cache\a.json", null, "aws")]
    [InlineData("ApiKey", "Key", "Key", "/srv/a.json", "AWS access key id", "aws")]
    [InlineData("ApiKey", "AWS:SecretKey", "AWS:SecretKey", "/srv/appsettings.json", null, "aws")]
    [InlineData("ClientSecret", "AzureAd:ClientSecret", "AzureAd:ClientSecret", "/srv/appsettings.json", null, "azure")]
    [InlineData("ClientSecret", "KeyVault:ClientSecret", "KeyVault:ClientSecret", "/srv/appsettings.json", null, "azure")]
    [InlineData("ClientSecret", "x", "x", "/srv/a.txt", "Entra ID client secret", "azure")]
    [InlineData("Token", "secret", "RefreshToken:a:secret", "/home/x/.azure/msal_token_cache.json", null, "azure")]
    [InlineData("ClientSecret", "Google:ClientSecret", "Google:ClientSecret", "/srv/appsettings.json", null, null)]
    [InlineData("ConnectionStringPassword", "AzureDb", "ConnectionStrings:AzureDb", "/srv/appsettings.json", null, null)]
    [InlineData("StorageAccountKey", "AzureStorage", "AzureStorage", "/srv/appsettings.json", null, null)]
    [InlineData("Password", "password", "central:password", "/srv/laws/app.ini", null, null)]
    public void What_gets_into_a_cloud(string kind, string name, string location, string file, string? detector, string? cloud) => Assert.Equal(cloud, CloudAccess.CloudOf(kind, name, location, file, detector));

    /// <summary>With the access of a compromised server the new secrets could be read as well.</summary>
    [Theory]
    [MemberData(nameof(TestDb.Providers), MemberType = typeof(TestDb))]
    public async Task The_access_of_a_compromised_server_comes_first(StoreProvider provider)
    {
        using var db = new TestDb(provider);
        using var s = db.Open();
        static Finding Aws(string name, string value) => new() { Analyzer = "test", FilePath = "/home/app/.aws/credentials", Location = "default:" + name, Name = name, Kind = CredentialKind.ApiKey, Value = value };
        GatherBundle One(int day, string key) => B(DateTimeOffset.UtcNow.AddDays(day), "WEB01", Reference(Mail), Reference(new(Secrets, "eu-west-1", "shop/db")), Aws("aws_access_key_id", "id-" + key), Aws("aws_secret_access_key", key));
        s.Ingest(One(-2, "first"));
        s.Ingest(B(DateTimeOffset.UtcNow.AddDays(-2), "WEB02", Reference(Mail)));
        using var viewer = new FindingsViewer(s);
        async Task<List<CloudAccessWarning>> Warnings() => [.. (await viewer.WarningsAsync()).Newest.OfType<CloudAccessWarning>()];
        async Task<VaultAccess> Of(string cloud) => (await viewer.VaultAccessAsync()).Single(a => a.Cloud == cloud);

        var key = Assert.Single((await Of(VaultServices.Aws)).Keys); // the id beside it isn't one more
        Assert.Equal((true, "WEB01"), (key.ToRotate, Assert.Single(key.Hosts)));
        Assert.EndsWith(" in /home/app/.aws/credentials", key.Name);
        Assert.Contains("still has to be replaced", (await Of(VaultServices.Aws)).Text);
        Assert.Empty((await Of(VaultServices.Aws)).NoneFound);
        // Where to see what could be read, and that there can be more accounts.
        Assert.All(VaultServices.Clouds, c => Assert.Contains(s.VaultAccess().Single(a => a.Cloud == c).Reach, t => t.Contains($"'{VaultChecks.ListTitle(c)}'", StringComparison.Ordinal)));
        Assert.Contains((await Of(VaultServices.Aws)).Reach, t => t.Contains("every AWS account", StringComparison.Ordinal));
        // Both name a secret in Azure, and nothing says how they get at it.
        Assert.Equal(["WEB01", "WEB02"], (await Of(VaultServices.Azure)).NoneFound);
        Assert.Contains("managed identity", (await Of(VaultServices.Azure)).NoneFoundText);
        Assert.Empty(await Warnings());

        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        s.JudgeHosts(["WEB02"], HostVerdict.NotCompromised);
        var all = await Warnings();
        Assert.Equal(["WEB01 to AWS Secrets Manager"], all.Single(w => w.Cloud == VaultServices.Aws).Access);
        Assert.Empty(all.Single(w => w.Cloud == VaultServices.Aws).NoneFound);
        Assert.Equal(["WEB01"], all.Single(w => w.Cloud == VaultServices.Azure).NoneFound);
        Assert.True((await Of(VaultServices.Aws)).Keys[0].Compromised);
        Assert.Contains((await viewer.HostWarningsAsync("web01")).Newest, w => w is CloudAccessWarning);
        Assert.DoesNotContain((await viewer.HostWarningsAsync("web02")).Newest, w => w is CloudAccessWarning);

        s.Ingest(One(1, "second"));
        Assert.DoesNotContain(await Warnings(), w => w.Cloud == VaultServices.Aws);
        Assert.Contains("All of it was replaced", (await Of(VaultServices.Aws)).Text);
        // An identity has no value to compare: a person says when that is done.
        await viewer.CloseWarningAsync(Assert.Single(await Warnings()));
        Assert.Empty(await Warnings());
    }

    /// <summary>A .NET app that calls AddSystemsManager or AddAzureKeyVault: no secret in any file, only what it was built with.</summary>
    [Theory]
    [InlineData(VaultServices.Aws, "Amazon.Extensions.Configuration.SystemsManager/6.3.0", "AWS Parameter Store")]
    [InlineData(VaultServices.Aws, "AWSSDK.SecretsManager/4.0.0", "AWS Secrets Manager")]
    [InlineData(VaultServices.Azure, "Azure.Extensions.AspNetCore.Configuration.Secrets/1.4.0", "Azure Key Vault")]
    public async Task An_app_that_reads_a_vault_has_compromised_access_on_a_compromised_host(string cloud, string package, string service)
    {
        var app = Assert.Single(AppAccess.Find(cloud, "test", new FileAnalysisContext { FilePath = "/srv/shop/Shop.deps.json", MachineName = "WEB01", Content = $$"""{ "libraries": { "{{package}}": { "type": "package" } } }""" }));
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(DateTimeOffset.UtcNow.AddDays(-1), "WEB01", app));
        using var viewer = new FindingsViewer(s);
        async Task<VaultAccess> Access() => (await viewer.VaultAccessAsync()).Single(a => a.Cloud == cloud);

        Assert.Empty((await Access()).Compromised);
        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        var access = await Access();
        var key = Assert.Single(access.Keys);
        Assert.Equal((true, true, $"access to {service} of WEB01"), (key.Compromised, key.ToRotate, key.Name));
        Assert.Equal($"⚠ Compromised: the access of WEB01 to {service}.", access.CompromisedText);
        Assert.Equal(["WEB01"], access.NoneFound);
        Assert.Contains(service, (await viewer.WarningsAsync()).Newest.OfType<CloudAccessWarning>().Single().Text);
        Assert.Empty(await viewer.VaultsAsync()); // it isn't a secret to follow
        Assert.Contains("replace this access", (await viewer.DetailAsync(key.Id)).Vault!.Text);

        // The person who cut it off says so. A new scan still sees the app, and leaves that.
        s.SetStatus([key.Id], CredentialStatus.Rotated, "New role.");
        s.Ingest(B(DateTimeOffset.UtcNow.AddDays(1), "WEB01", app));
        Assert.Empty((await Access()).Compromised);
        Assert.DoesNotContain((await viewer.WarningsAsync()).Newest, w => w is CloudAccessWarning);
    }

    [Theory]
    [InlineData("Program.cs", "builder.Configuration.AddSystemsManager(\"/shop\");", VaultServices.Aws, 1)]
    [InlineData("Program.cs", "builder.Configuration.AddAzureKeyVault(uri, new DefaultAzureCredential());", VaultServices.Azure, 1)]
    [InlineData("Program.cs", "builder.Configuration.AddAzureKeyVault(uri, new DefaultAzureCredential());", VaultServices.Aws, 0)]
    [InlineData("Shop.csproj", "<PackageReference Include=\"AWSSDK.SimpleSystemsManagement\" Version=\"4.0.0\" />", VaultServices.Aws, 1)]
    [InlineData("Shop.csproj", "<PackageReference Include=\"AWSSDK.SimpleSystemsManagementFake\" Version=\"4.0.0\" />", VaultServices.Aws, 0)]
    [InlineData("package.json", "{ \"dependencies\": { \"@azure/keyvault-secrets\": \"^4.0.0\" } }", VaultServices.Azure, 1)]
    [InlineData("pom.xml", "<dependency><groupId>software.amazon.awssdk</groupId><artifactId>ssm</artifactId></dependency>", VaultServices.Aws, 1)]
    [InlineData("build.gradle", "implementation 'com.azure:azure-security-keyvault-secrets:4.8.0'", VaultServices.Azure, 1)]
    [InlineData("go.mod", "require github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.30.0", VaultServices.Aws, 1)]
    [InlineData("composer.json", "{ \"require\": { \"aws/aws-sdk-php\": \"^3\" } }", VaultServices.Aws, 0)]
    [InlineData("config.php", "$c = new Aws\\Ssm\\SsmClient([]);", VaultServices.Aws, 1)]
    [InlineData("app.rb", "Aws::SecretsManager::Client.new", VaultServices.Aws, 1)]
    [InlineData("app.py", "c = boto3.client('ssm', region_name='eu-west-1')", VaultServices.Aws, 1)]
    [InlineData("start.sh", "DB=$(aws --region eu-west-1 ssm get-parameter --name /shop/db --with-decryption)", VaultServices.Aws, 1)]
    [InlineData("start.sh", "DB=$(az keyvault secret show --vault-name shop --name db)", VaultServices.Azure, 1)]
    [InlineData("start.ps1", "$db = Get-AzKeyVaultSecret -VaultName shop -Name db", VaultServices.Azure, 1)]
    [InlineData("start.sh", "aws s3 ls", VaultServices.Aws, 0)]
    [InlineData("notes.txt", "AWSSDK.SecretsManager", VaultServices.Aws, 0)]
    public void Which_apps_read_a_vault(string file, string content, string cloud, int found) =>
        Assert.Equal(found, AppAccess.Find(cloud, "test", new FileAnalysisContext { FilePath = "/srv/shop/" + file, Content = content }).Count());

    /// <summary>What gets a server in without a key in a file.</summary>
    [Theory]
    [InlineData("roles-anywhere", "/home/app/.aws/config", "[default]\ncredential_process = /usr/bin/aws_signing_helper credential-process --certificate /etc/pki/shop.pem --private-key /etc/pki/shop.key")]
    [InlineData("credential-process", "/home/app/.aws/config", "[default]\ncredential_process = /opt/bin/get-login")]
    [InlineData("web-identity", "/home/app/.aws/config", "[default]\nweb_identity_token_file = /var/run/token")]
    [InlineData("aws-role", "/home/app/.aws/config", "[default]\ncredential_source = Ec2InstanceMetadata")]
    [InlineData("aws-hybrid", "/var/lib/amazon/ssm/registration", """{"ManagedInstanceID":"mi-0123456789abcdef0","Region":"eu-west-1"}""")]
    [InlineData("aws-sso", "/home/app/.aws/config", "[sso-session work]\nsso_start_url = https://example.awsapps.com/start")]
    [InlineData("aws-sdk-store", @"C:\Users\app\AppData\Local\AWSToolkit\RegisteredAccounts.json", """{"x":{"AWSAccessKey":"0123","AWSSecretKey":"4567"}}""")]
    [InlineData("aws-environment", "/proc/dotnet/environ", "AWS_REGION=\nAWS_SECRET_ACCESS_KEY=\n")]
    [InlineData("managed-identity", "/srv/app/Program.cs", "var c = new ManagedIdentityCredential();")]
    [InlineData("managed-identity", "/srv/app/appsettings.json", """{"ConnectionStrings":{"Db":"Server=x;Authentication=Active Directory Managed Identity"}}""")]
    [InlineData("azure-arc", @"C:\ProgramData\AzureConnectedMachineAgent\Config\agentconfig.json", """{"tenantId":"0","resourceName":"WEB01"}""")]
    [InlineData("azure-certificate", "/srv/app/.env", "AZURE_CLIENT_CERTIFICATE_PATH=/etc/pki/shop.pem")]
    [InlineData("azure-certificate", "/srv/app/appsettings.json", """{"KeyVaultName":"shop","AzureADCertThumbprint":"0123456789ABCDEF"}""")]
    [InlineData("azure-certificate", "/srv/app/appsettings.json", """{"AzureAd":{"ClientCertificates":[{"SourceType":"StoreWithThumbprint"}]}}""")]
    [InlineData("azure-federated", "/srv/app/.env", "AZURE_FEDERATED_TOKEN_FILE=/var/run/token")]
    [InlineData("azure-app", "/srv/app/.env", "AzureServicesAuthConnectionString=RunAs=App;AppId=0;TenantId=0;AppKey=0")]
    [InlineData("azure-cli", "/home/app/.azure/azureProfile.json", """{"subscriptions":[{"id":"0","user":{"name":"a@example.com","type":"user"}}]}""")]
    [InlineData("azure-powershell", "/home/app/.Azure/AzureRmContext.json", """{"Contexts":{"x":{"Account":{"Id":"a@example.com"}}}}""")]
    [InlineData("azure-environment", "/proc/node/environ", "AZURE_CLIENT_SECRET=\n")]
    public void Other_ways_into_a_cloud(string way, string file, string content)
    {
        var its = SignInWays.ById(way)!;
        var f = Assert.Single(AppAccess.Find(its.Cloud, "test", new FileAnalysisContext { FilePath = file, MachineName = "WEB01", Content = content }));
        Assert.Equal((way, $"{its.Name} of WEB01", null), (f.Metadata[FindingKeys.SignInWay], f.Name, f.Value));
        Assert.DoesNotContain(AppAccess.Find(its.Cloud == VaultServices.Aws ? VaultServices.Azure : VaultServices.Aws, "test", new FileAnalysisContext { FilePath = file, Content = content }), _ => true);
    }

    [Fact]
    public void Every_way_into_a_cloud_says_how_to_replace_it() => Assert.All(SignInWays.All, w => { Assert.True(w.Replace.Length > 20); Assert.Same(w, SignInWays.ById(w.Id)); });

    /// <summary>An app and its certificate: one has to be replaced, and that settles the other.</summary>
    [Fact]
    public async Task A_certificate_is_replaced_before_the_app_counts_as_done()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        FileAnalysisContext File(string path, string content) => new() { FilePath = path, MachineName = "WEB01", Content = content };
        s.Ingest(B(DateTimeOffset.UtcNow, "WEB01", [.. AppAccess.Find(VaultServices.Aws, "test", File("/srv/shop/app.py", "boto3.client('ssm')")),
            .. AppAccess.Find(VaultServices.Aws, "test", File("/home/app/.aws/config", "credential_process = aws_signing_helper credential-process"))]));
        s.JudgeHosts(["WEB01"], HostVerdict.Compromised);
        using var viewer = new FindingsViewer(s);
        async Task<VaultAccess> Access() => (await viewer.VaultAccessAsync()).Single(a => a.Cloud == VaultServices.Aws);

        var access = await Access();
        var (app, certificate) = (access.Keys.Single(k => k.How.Length == 0), access.Keys.Single(k => k.How.Length > 0));
        Assert.Equal(["WEB01 to AWS Parameter Store"], access.Compromised);
        Assert.Empty(access.NoneFound); // the certificate is how
        Assert.Contains($"It gets in with #{certificate.Id}.", app.Note);
        Assert.Contains("Revoke the old certificate", certificate.How);
        s.SetStatus([certificate.Id], CredentialStatus.Rotated, null);
        Assert.Empty((await Access()).Compromised);
        Assert.All((await Access()).Keys, k => Assert.False(k.ToRotate));
    }

    /// <summary>Of what runs, the names of its variables are enough. Their values stay out.</summary>
    [Fact]
    public void Variables_of_running_programs_are_only_names()
    {
        using var dir = new TempDir();
        foreach (var (id, program, text) in new[] { ("12", "dotnet", "AWS_SECRET_ACCESS_KEY=not-to-be-seen\0HOME=/root\0"), ("13", "dotnet", "PORT=1\0"), ("99", "rekey-scan", "MINE=1\0"), ("self", "x", "NO=1\0") })
        {
            Directory.CreateDirectory(dir.File(id));
            File.WriteAllText(Path.Combine(dir.File(id), "environ"), text);
            File.WriteAllText(Path.Combine(dir.File(id), "comm"), program + "\n");
        }
        var set = Assert.Single(SetVariables.OfPrograms(dir.Path, own: 99));
        Assert.Equal(("/proc/dotnet/environ", "AWS_SECRET_ACCESS_KEY=\nHOME=\nPORT=\n"), (set.Path, set.Text));
    }

    /// <summary>A setting or code says where the login is. Nothing leads the gatherer there otherwise.</summary>
    [Theory]
    [InlineData("a.env", "AWS_SHARED_CREDENTIALS_FILE={0}/creds\n")]
    [InlineData("a.env", "AWS_SHARED_CREDENTIALS_FILE=../private/creds\n")]
    [InlineData("shop.service", "[Service]\nEnvironment=\"AWS_SHARED_CREDENTIALS_FILE={0}/creds\"\n")]
    [InlineData("appsettings.json", "{ \"AWS\": { \"Region\": \"eu-west-1\", \"ProfilesLocation\": \"{0}/creds\" } }")]
    [InlineData("web.config", "<configuration><appSettings><add key=\"AWSProfilesLocation\" value=\"{0}/creds\" /></appSettings></configuration>")]
    [InlineData("Program.cs", "var chain = new CredentialProfileStoreChain(@\"{0}/creds\");")]
    [InlineData("Program.cs", "Environment.SetEnvironmentVariable(\"AWS_SHARED_CREDENTIALS_FILE\", \"{0}/creds\");")]
    [InlineData("app.py", "os.environ['AWS_SHARED_CREDENTIALS_FILE'] = '{0}/creds'")]
    [InlineData("app.js", "const c = fromIni({ profile: 'x', filepath: '{0}/creds' });")]
    [InlineData("run.sh", "export AWS_CONFIG_FILE=\"{0}/creds\"\n")]
    [InlineData("run.ps1", "Set-AWSCredential -ProfileName x -ProfileLocation '{0}/creds'\n")]
    [InlineData("run.sh", "export AZURE_CONFIG_DIR={0}\n")]
    public async Task A_login_in_an_unusual_place_is_found(string file, string content)
    {
        using var dir = new TempDir();
        Directory.CreateDirectory(dir.File("site"));
        Directory.CreateDirectory(dir.File("private"));
        await File.WriteAllTextAsync(Path.Combine(dir.File("site"), file), content.Replace("{0}", dir.File("private").Replace('\\', '/')));
        await File.WriteAllTextAsync(Path.Combine(dir.File("private"), "creds"), "[default]\naws_access_key_id = x\naws_secret_access_key = qT7vZ2mK9xLp4RsW8nYb3HdF6gJc1AeU5tQo0iXk\n");
        await File.WriteAllTextAsync(Path.Combine(dir.File("private"), "msal_token_cache.json"), """{ "RefreshToken": { "a": { "secret": "qT7vZ2mK9xLp4RsW8nYb3HdF6gJc1AeU5tQo0iXj" } } }""");
        var azure = content.Contains("AZURE", StringComparison.Ordinal);
        async Task<GatherBundle> Scan(AnalyzerRegistry with, bool follow = true) => await new ConfigScanner(with).ScanAsync(new ScanOptions { Roots = [dir.File("site")], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, FollowLinkedFiles = follow });
        AnalyzerRegistry Plugins() => TestHelpers.Analyzers().Register(new AwsVaults.AwsVaultAnalyzer()).Register(new AzureVaults.AzureVaultAnalyzer());

        var found = (await Scan(Plugins())).Findings;
        var key = Assert.Single(found, f => f.FilePath.StartsWith(dir.File("private"), StringComparison.Ordinal) && f.Value!.StartsWith("qT7v", StringComparison.Ordinal));
        Assert.Equal(azure ? VaultServices.Azure : VaultServices.Aws, CloudAccess.CloudOf(key.Kind.ToString(), key.Name, key.Location, key.FilePath, null));
        Assert.Contains(found, f => f.Metadata.GetValueOrDefault(FindingKeys.SignInWay) == (azure ? "azure-login-folder" : "aws-login-file"));
        Assert.DoesNotContain((await Scan(Plugins(), follow: false)).Findings, f => f.FilePath.StartsWith(dir.File("private"), StringComparison.Ordinal));
    }

    /// <summary>Both are usual in .NET: settings in a file of their own, and ~/ for the folder of the site.</summary>
    [Fact]
    public async Task A_web_config_can_say_it_in_a_linked_file()
    {
        using var dir = new TempDir();
        foreach (var d in new[] { "site/App_Data", "other" }) Directory.CreateDirectory(dir.File(d));
        await File.WriteAllTextAsync(dir.File("site/web.config"), """<configuration><appSettings file="../other/cloud.settings" /></configuration>""");
        await File.WriteAllTextAsync(dir.File("other/cloud.settings"), """<appSettings><add key="AWSProfilesLocation" value="C:\\none" /><add key="KeyVaultName" value="shop-prod" /><add key="AWS_SHARED_CREDENTIALS_FILE" value="../site/App_Data/creds" /></appSettings>""");
        await File.WriteAllTextAsync(dir.File("site/App_Data/creds"), "[default]\naws_access_key_id = x\naws_secret_access_key = qT7vZ2mK9xLp4RsW8nYb3HdF6gJc1AeU5tQo0iXk\n");
        var found = (await new ConfigScanner(TestHelpers.Analyzers().Register(new AwsVaults.AwsVaultAnalyzer()).Register(new AzureVaults.AzureVaultAnalyzer()))
            .ScanAsync(new ScanOptions { Roots = [dir.File("site/web.config")], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off })).Findings;
        Assert.Contains(found, f => f.Name == "aws_secret_access_key" && f.FilePath == Path.GetFullPath(dir.File("site/App_Data/creds")));
        Assert.Contains(found, f => f.Metadata.GetValueOrDefault(FindingKeys.Vault) == "shop-prod");
        Assert.DoesNotContain(found, f => f.Name == "AWS_SHARED_CREDENTIALS_FILE");
        Assert.Equal([Path.GetFullPath(dir.File("site/App_Data/creds"))], LoginPlaces.Files("~/App_Data/creds", Path.GetFullPath(dir.File("site/web.config"))));
    }

    /// <summary>To look through several AWS accounts, a person signs in to one after the other.</summary>
    [Fact]
    public void A_list_goes_when_another_account_signs_in()
    {
        VaultSignIn now = new(VaultSignIn.SignedIn, "second");
        Assert.True(now.IsOtherThan("first"));
        Assert.False(now.IsOtherThan("second"));
        Assert.False(now.IsOtherThan(null));
        Assert.False(new VaultSignIn(VaultSignIn.SignedOut).IsOtherThan("first")); // still worth reading
    }

    [Fact]
    public void A_place_on_the_network_is_not_followed()
    {
        Assert.Empty(LoginPlaces.Files("//files1/share/creds", "/srv/a.env"));
        Assert.Empty(LoginPlaces.Files(@"\\files1\share\creds", "/srv/a.env"));
        Assert.Empty(LoginPlaces.Files("https://example.test/creds", "/srv/a.env"));
    }

    /// <summary>IIS gives them to an application, or to a pool. The script for a new value finds them there.</summary>
    [Fact]
    public async Task A_key_in_IIS_is_replaced_by_the_script()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.WindowsScriptForTest = false;
        string Pool(string name, string value) => $"<add name=\"{name}\"><environmentVariables><add name=\"AWS_SECRET_ACCESS_KEY\" value=\"{value}\" /></environmentVariables></add>";
        string Config(string a, string b) => $"<configuration>\n  <system.applicationHost><applicationPools>{Pool("shop", a)}{Pool("api", b)}</applicationPools></system.applicationHost>\n</configuration>\n";
        var file = dir.File("applicationHost.config");
        await File.WriteAllTextAsync(file, Config("old-shop-Key-41x", "old-api-Key-42x"));
        s.Ingest(await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [file], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, MachineNameOverride = "WEB01" }));
        var shop = s.ListCredentials().Single(c => s.FindingsFor(c.Id)[0].Location.Contains("'shop'", StringComparison.Ordinal));
        Assert.Equal(2, s.ListCredentials().Count);
        Assert.Equal(2, s.VaultAccess().Single(a => a.Cloud == VaultServices.Aws).Keys.Count);
        var plan = s.PlanRemediation([shop.Id], false);
        var script = Assert.Single(s.MakeRemediation([new RemediationEntry(plan.Items[0].CredentialIds, plan.Items[0].Label, "new-shop-Key-43x")]));
        using var p = System.Diagnostics.Process.Start("/bin/sh", [await script.SaveAsync(Directory.CreateDirectory(dir.File("out")).FullName), "--apply", "--any-host"]);
        await p.WaitForExitAsync();
        Assert.Equal(0, p.ExitCode);
        Assert.Equal(Config("new-shop-Key-43x", "old-api-Key-42x"), await File.ReadAllTextAsync(file));
    }

    /// <summary>Where AWS's own pages say to put a key for a server outside AWS, and what the command line tools leave behind.</summary>
    [Theory]
    [InlineData("shop.service", "[Service]\nEnvironment=AWS_REGION=eu-west-1 \"AWS_SECRET_ACCESS_KEY={0}\"\n", "aws")]
    [InlineData("web.config", "<configuration><system.webServer><aspNetCore processPath=\"dotnet\"><environmentVariables><environmentVariable name=\"AWS_SECRET_ACCESS_KEY\" value=\"{0}\" /></environmentVariables></aspNetCore></system.webServer></configuration>", "aws")]
    [InlineData("applicationHost.config", "<configuration><system.applicationHost><applicationPools><add name=\"shop\"><environmentVariables><add name=\"AWS_SECRET_ACCESS_KEY\" value=\"{0}\" /></environmentVariables></add></applicationPools></system.applicationHost></configuration>", "aws")]
    [InlineData("docker-compose.yml", "services:\n  shop:\n    environment:\n      AZURE_CLIENT_SECRET: {0}\n", "azure")]
    [InlineData("docker-compose.yml", "services:\n  shop:\n    environment:\n      - AWS_SECRET_ACCESS_KEY={0}\n", "aws")]
    [InlineData("appsettings.json", "{ \"AWS\": { \"Region\": \"eu-west-1\", \"SecretKey\": \"{0}\" } }", "aws")]
    [InlineData("run.ps1", "$env:AWS_SECRET_ACCESS_KEY = '{0}'\n", "aws")]
    [InlineData("run.sh", "export AWS_SECRET_ACCESS_KEY='{0}'\n", "aws")]
    [InlineData("run.cmd", "az login --service-principal -u 0 -p {0} --tenant 0\r\n", "azure")]
    [InlineData("run.sh", "aws configure set aws_secret_access_key {0} --profile shop\n", "aws")]
    [InlineData(".aws/sso/cache/0123.json", "{ \"startUrl\": \"https://example.awsapps.com/start\", \"accessToken\": \"{0}\", \"expiresAt\": \"2030-01-01T00:00:00Z\" }", "aws")]
    [InlineData(".aws/cli/cache/0123.json", "{ \"Credentials\": { \"AccessKeyId\": \"x\", \"SecretAccessKey\": \"{0}\", \"SessionToken\": \"y\" } }", "aws")]
    [InlineData(".azure/msal_token_cache.json", "{ \"RefreshToken\": { \"a-b\": { \"home_account_id\": \"a\", \"secret\": \"{0}\", \"credential_type\": \"RefreshToken\" } } }", "azure")]
    [InlineData(".azure/service_principal_entries.json", "[ { \"client_id\": \"0\", \"tenant\": \"0\", \"client_secret\": \"{0}\" } ]", "azure")]
    public async Task Keys_are_found_where_servers_have_them(string file, string content, string cloud)
    {
        const string value = "qT7vZ2mK9xLp4RsW8nYb3HdF6gJc1AeU5tQo0iXk";
        using var dir = new TempDir();
        var path = dir.File(file);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        await File.WriteAllTextAsync(path, content.Replace("{0}", value));
        var bundle = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        var f = bundle.Findings.FirstOrDefault(x => x.Value == value);
        Assert.True(f is not null, "found: " + string.Join(", ", bundle.Findings.Select(x => $"{x.Kind} {x.Location}")));
        Assert.True(cloud == CloudAccess.CloudOf(f.Kind.ToString(), f.Name, f.Location, f.FilePath, f.Metadata.GetValueOrDefault(FindingKeys.Detector)), $"{f.Kind} {f.Name} at {f.Location}");
    }

    /// <summary>Found, looked up, changed in the vault, checked again.</summary>
    [Fact]
    public async Task A_warning_stays_until_the_vaults_say_that_all_were_changed()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var arn = new VaultPlace(Secrets, "eu-west-1", "shop/db-AbCdEf");
        var gone = new VaultPlace(Parameters, "eu-west-1", "/shop/gone");
        s.Ingest(B(DateTimeOffset.UtcNow.AddDays(-2), "WEB01", Reference(Mail), Reference(arn), Reference(gone)));
        var version = ("v1", Old);
        using var viewer = new FindingsViewer(s, vaults: new FakeVaults(p => p.Item == gone.Item ? [] : [new(p.Item!, version.Item1, version.Item2)]));
        async Task<VaultWarning?> Warning(string cloud) => (await viewer.WarningsAsync()).Newest.OfType<VaultWarning>().SingleOrDefault(w => w.Cloud == cloud);

        Assert.Equal((1, 1), (await Warning(VaultServices.Azure))! is var a ? (a.Total, a.Unknown) : default);
        Assert.Equal((2, 2), (await Warning(VaultServices.Aws))! is var w ? (w.Total, w.Unknown) : default);
        Assert.Contains((await viewer.HostWarningsAsync("web01")).Newest, x => x is VaultWarning);

        var said = new List<string>();
        var (text, failed) = await VaultChecks.RunAsync(viewer, VaultChecks.Open(await viewer.VaultsAsync()), said.Add);
        Assert.Equal(("Looked up 3: 2 not changed since found, 1 not in the vault.", false, 3), (text, failed, said.Count));
        Assert.Equal((1, 0), (await Warning(VaultServices.Azure))! is var b ? (b.Total, b.Unknown) : default);

        version = ("v2", DateTimeOffset.UtcNow.AddMinutes(5));
        (text, _) = await VaultChecks.RunAsync(viewer, VaultChecks.Open(await viewer.VaultsAsync()), said.Add);
        Assert.StartsWith("Looked up 3: 2 changed since found", text);
        Assert.Null(await Warning(VaultServices.Azure));
        Assert.Equal(1, (await Warning(VaultServices.Aws))!.Total); // the one that isn't there
        var mail = (await viewer.VaultsAsync()).Single(r => r.Vault.Item == Mail.Item);
        Assert.Equal((CredentialStatus.Rotated, "v2", "v1", "Rotated."), (mail.Status, mail.Vault.Version, mail.Vault.FirstVersion, mail.Next));
        Assert.Contains("At the first look it was version v1, made on", mail.Vault.Text);

        // A list has the name without what Secrets Manager adds to an ARN.
        Assert.Single(Assert.Single(s.VaultSecrets(Secrets, "eu-west-1", [new("shop/db", null, null)])).Known);
    }

    /// <summary>What the demo offers to pick from.</summary>
    [Fact]
    public async Task The_names_to_pick_from_can_be_told_apart_in_a_setting()
    {
        var vaults = new FakeVaults(p => p.Service switch
        {
            Secrets => [new("old", null, Old), new("db/x", null, Old.AddDays(1)), new("/like-a-parameter", null, Old)],
            Parameters => [new("/p/y", null, Old.AddDays(2)), new("no-slash", null, Old)],
            _ => [new("One", null, Old)],
        });
        Assert.Equal(["/p/y\t2025-01-03", "db/x\t2025-01-02", "old\t2025-01-01"], await VaultService.NamesAsync(vaults, VaultLookup.Aws, "eu-west-1"));
        Assert.Equal(["One\t2025-01-01"], await VaultService.NamesAsync(vaults, VaultLookup.Azure, "shop"));
    }

    [Fact]
    public async Task A_cloud_that_nobody_is_signed_in_to_is_not_asked_over_and_over()
    {
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.Ingest(B(DateTimeOffset.UtcNow, "WEB01", [.. Enumerable.Range(0, 5).Select(i => Reference(Mail with { Item = "Item" + i }))]));
        var asked = 0;
        using var viewer = new FindingsViewer(s, vaults: new FakeVaults(_ => { asked++; throw new InvalidOperationException("Nobody is signed in."); }));
        Assert.Equal(("Nobody is signed in.", true), await VaultChecks.RunAsync(viewer, VaultChecks.Open(await viewer.VaultsAsync()), _ => { }));
        Assert.Equal(2, asked);
        Assert.All(await viewer.VaultsAsync(), r => Assert.True(r.Unknown));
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
