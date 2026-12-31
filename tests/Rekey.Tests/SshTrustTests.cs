using System.Diagnostics;
using System.Security.Cryptography;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

/// <summary>Which scanned computers let an SSH key in.</summary>
public class SshTrustTests
{
    private static Task<GatherBundle> Scan(string root, string host) => new ConfigScanner(TestHelpers.Analyzers())
        .ScanAsync(new ScanOptions { Roots = [root], ResolveDns = false, MachineNameOverride = host, UserSecretsCli = UserSecretsCliMode.Off });

    private static string? Keygen(params string[] args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("ssh-keygen", args) { RedirectStandardOutput = true, RedirectStandardError = true })!;
            var text = p.StandardOutput.ReadToEnd();
            p.WaitForExit();
            Assert.Equal(0, p.ExitCode);
            return text;
        }
        catch (System.ComponentModel.Win32Exception) { return null; } // not on this computer
    }

    [Theory]
    [InlineData("ed25519", "", "")]
    [InlineData("ed25519", "", "a passphrase")]
    [InlineData("rsa", "", "")]
    [InlineData("rsa", "PEM", "")]
    [InlineData("rsa", "PEM", "a passphrase")]
    [InlineData("rsa", "PKCS8", "")]
    [InlineData("ecdsa", "", "")]
    [InlineData("ecdsa", "PEM", "")]
    [InlineData("ecdsa", "PKCS8", "")]
    public async Task The_fingerprint_is_the_one_ssh_shows(string type, string format, string passphrase)
    {
        using var dir = new TempDir();
        var file = dir.File("id_" + type);
        if (Keygen(["-q", "-t", type, "-N", passphrase, "-f", file, .. format.Length > 0 ? new[] { "-m", format } : []]) is null) return;
        var shown = Keygen("-l", "-f", file + ".pub")!.Split(' ')[1];
        var bundle = await Scan(dir.Path, "WEB01");
        var found = Assert.Single(bundle.Findings, f => f.Kind == CredentialKind.PrivateKey);
        Assert.Equal(shown, found.Metadata[FindingKeys.SshKey]);
        // Without the .pub only a key that hides its public half as well has none.
        File.Delete(file + ".pub");
        found = Assert.Single((await Scan(dir.Path, "WEB01")).Findings, f => f.Kind == CredentialKind.PrivateKey);
        Assert.Equal(format == "PEM" && passphrase.Length > 0 ? null : shown, found.Metadata.GetValueOrDefault(FindingKeys.SshKey));
    }

    private const string Blob = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    [Fact]
    public void Options_are_noted_but_never_kept()
    {
        var keys = SshTrustReader.Parse($"""
            # ssh-ed25519 {Blob} off
            ssh-ed25519 {Blob} jan@laptop
            command="backup --password \"not to be kept\" ssh-ed25519",no-pty ssh-ed25519 {Blob}
            ssh-ed25519 not-a-key
            something else
            """);
        Assert.Equal([("jan@laptop", false), (null, true)], keys.Select(k => (k.Comment, k.Limited)));
        Assert.Single(keys.Select(k => k.Fingerprint).Distinct());
        Assert.DoesNotContain("not to be kept", SshTrust.ToJson([new("/f", null, keys)]).ToJsonString());
    }

    [Fact]
    public void The_servers_settings_say_where_the_files_are()
    {
        if (OperatingSystem.IsWindows()) return;
        (string, string)[] accounts = [("jan", "/home/jan"), ("app", "/srv/app")];
        Assert.Equal(["/home/jan/.ssh/authorized_keys", "/srv/app/.ssh/authorized_keys", "/home/jan/.ssh/authorized_keys2", "/srv/app/.ssh/authorized_keys2"], SshTrustReader.Places(null, accounts, null).Select(p => p.File));
        var places = SshTrustReader.Places(["# AuthorizedKeysFile /not/this", "authorizedkeysfile /etc/ssh/keys/%u %h/own /etc/ssh/all", "AuthorizedKeysFile none"], accounts, null).ToList();
        Assert.Equal([("/etc/ssh/keys/jan", "jan"), ("/etc/ssh/keys/app", "app"), ("/home/jan/own", "jan"), ("/srv/app/own", "app"), ("/etc/ssh/all", (string?)null)], places.Take(5));
        Assert.Equal(9, places.Count);
    }

    [Fact]
    public async Task A_key_shows_which_scanned_computers_trust_it_until_they_no_longer_do()
    {
        using var dir = new TempDir();
        using var store = CredentialStore.Open(dir.File("v.db"), TestDb.Key);
        string Folder(string host, string file) { var p = dir.File($"{host}/home/deploy/.ssh/{file}"); Directory.CreateDirectory(Path.GetDirectoryName(p)!); return p; }
        string NewKey()
        {
            using var rsa = RSA.Create(2048);
            var pem = rsa.ExportRSAPrivateKeyPem();
            File.WriteAllText(Folder("a", "id_rsa"), pem);
            var p = rsa.ExportParameters(false);
            static byte[] Part(byte[] b) => [0, 0, (byte)(b.Length >> 8), (byte)b.Length, .. b];
            var line = $"ssh-rsa {Convert.ToBase64String([.. Part("ssh-rsa"u8.ToArray()), .. Part(p.Exponent!), .. Part([0, .. p.Modulus!])])} deploy@a\n";
            Assert.Equal(SshTrustReader.Parse(line)[0].Fingerprint, SshFingerprint.OfPrivate(pem));
            return line;
        }
        // Times of its own: the newest scan of a computer counts, and the clock of a test machine can be set back meanwhile.
        var time = DateTimeOffset.UtcNow.AddHours(-1);
        async Task Take(string host) => store.Ingest(await Scan(dir.File(host), host) with { GatheredAtUtc = time = time.AddMinutes(1) });

        var line = NewKey();
        await Take("a");
        var old = Assert.Single(store.ListCredentials());
        Assert.Contains("Not known", store.SshKeyUseOf(old.Id)!.Text);

        File.WriteAllText(Folder("b", "authorized_keys"), line);
        await Take("b");
        var use = store.SshKeyUseOf(old.Id)!;
        Assert.Equal(("b", "deploy", "deploy@a"), (use.Trusted.Single().Host, use.Trusted[0].Account, use.Trusted[0].Comment));
        Assert.Contains("deploy on b", use.Text);
        Assert.False(use.Replaced);

        // The steps by hand name it.
        if (!OperatingSystem.IsWindows()) Assert.Contains(SshKeys.Commands(SshKeys.UserStep, false, use), l => l.Contains("ssh-copy-id") && l.EndsWith(" deploy@b", StringComparison.Ordinal));
        Assert.Contains(SshKeys.Commands(SshKeys.UserStep, false, use), l => l.EndsWith(" USER@SERVER", StringComparison.Ordinal));

        // Replaced, but nobody took the old one out.
        NewKey();
        await Take("a");
        Assert.Contains("still gets in", store.SshKeyUseOf(old.Id)!.Text);
        File.WriteAllText(Folder("b", "authorized_keys"), "# nobody\n");
        await Take("b");
        Assert.Empty(store.SshKeyUseOf(old.Id)!.Trusted);
    }

    [Fact]
    public void Names_from_other_computers_never_get_into_a_command()
    {
        SshKeyPlace Place(string host, string? account, string file = "/home/x/.ssh/authorized_keys") => new(host, account, file, null, false);
        Assert.Equal("app@web-1", Place("web-1", "app").Login);
        foreach (var bad in new[] { "a; reboot", "$(reboot)", "-oProxyCommand=x", "a\nb", "a'b", "" })
        {
            Assert.Null(Place("web-1", bad).Login);
            Assert.Null(Place(bad, "app").Login);
        }
        Assert.Null(Place("web-1", "app", "/etc/ssh/keys/app").Login);
        var steps = SshKeys.Commands(SshKeys.UserStep, false, new("SHA256:x", [Place("web-1\n    reboot", "{key.new}")], 1, false));
        Assert.DoesNotContain(steps, s => s.Contains('\n'));
        Assert.DoesNotContain(steps, s => s.StartsWith("   - ", StringComparison.Ordinal) && s.Contains('{'));
    }
}
