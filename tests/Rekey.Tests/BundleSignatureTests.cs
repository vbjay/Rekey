using System.Text;
using System.Text.Json.Nodes;
using Rekey.Core.Bundles;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tool;

namespace Rekey.Tests;

public class BundleSignatureTests(KeyPairFixture keys) : IClassFixture<KeyPairFixture>
{
    [Fact]
    public void Only_bundles_signed_with_an_issued_token_load_without_a_person()
    {
        using var dir = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        s.AddAllowedHosts(["A"]);
        var pub = keys.Public;
        var issued = new UploadToken { Name = "site-a", Sha256 = UploadToken.Hash("token-a") };
        var other = new UploadToken { Name = "site-b", Sha256 = UploadToken.Hash("token-b") };
        var intake = keys.OpenIntake(s, () => [issued, other]);
        byte[] Make(string? token) => BundleSerializer.Write(new GatherBundle { Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } }, pub, token);
        string Load(byte[] b, bool accept = false, Receipt? receipt = null, byte[]? key = null)
        {
            var f = dir.File(Guid.NewGuid() + ".credbundle");
            File.WriteAllBytes(f, b);
            receipt?.Write(f, key ?? KeyPairFixture.ReceiptKey);
            return intake.IngestFile(f, accept: accept);
        }
        string Refused(byte[] b, bool accept = false) => Assert.Throws<InvalidDataException>(() => Load(b, accept)).Message;

        var good = Make("token-a");
        Assert.DoesNotContain("token-a", Encoding.UTF8.GetString(good));
        Assert.DoesNotContain(issued.Sha256, Encoding.UTF8.GetString(good));
        Assert.Contains("signed with token 'site-a'", Load(good));

        Assert.Contains("isn't signed", Refused(Make(null)));
        Assert.Contains("isn't signed", Refused(TestHelpers.Seal(Make("token-a"), "signature", null)));
        Assert.Contains("didn't issue", Refused(Make("stolen")));
        Assert.Contains("accepted although it isn't signed", Load(Make(null), accept: true));

        // Changed or forged files stay out even when accepted: another token's id, or anything else in the file.
        Assert.Contains("signature is wrong", Refused(TestHelpers.Header(Make("token-a"), "tokenId", BundleSignature.TokenId(other.Sha256)), accept: true));
        Assert.Contains("signature is wrong", Refused(TestHelpers.Seal(Make("token-a"), "signature", "AAAA"), accept: true));
        var signed = Make("token-a");
        var env = BundleSerializer.ReadEnvelope(signed);
        Assert.True(BundleSignature.Verify(env, issued.Sha256));
        foreach (var (field, value) in new[] { ("host", "B"), ("encryptedKey", "AAAA"), ("bundleId", Guid.NewGuid().ToString()), ("gatheredAtUtc", "2026-01-01T00:00:00+00:00"), ("keyId", "x") })
            Assert.False(BundleSignature.Verify(BundleSerializer.ReadEnvelope(TestHelpers.Header(signed, field, value)), issued.Sha256));
        signed[env.ContentLength - 1] ^= 1; // the encrypted contents
        Assert.False(BundleSignature.Verify(BundleSerializer.ReadEnvelope(signed), issued.Sha256));

        issued.RevokedAtUtc = DateTimeOffset.UtcNow;
        Assert.Contains("was revoked", Refused(Make("token-a")));
        Assert.Contains("was revoked", Refused(Make("token-a"), accept: true));
        var arrived = Make("token-a"); // uploaded before the token was revoked, loaded after
        var receipt = new Receipt(BundleSerializer.FileHash(arrived));
        Assert.Contains("was revoked", Assert.Throws<InvalidDataException>(() => Load(arrived, receipt: receipt, key: Receipt.NewKey())).Message); // someone else wrote the receipt
        Assert.Contains("was revoked", Assert.Throws<InvalidDataException>(() => Load(arrived, receipt: receipt with { Sha256 = new('0', 64) })).Message); // it is of another bundle
        Assert.Contains("signed with token 'site-a'", Load(arrived, receipt: receipt));
        Assert.Contains("signature is wrong", Refused(TestHelpers.Seal(Make("token-a"), "signature", "AAAA")));
        Assert.Contains("site-b", Load(Make("token-b"))); // the same computer with a new config is still the same computer
        intake.Dispose();
    }
}
