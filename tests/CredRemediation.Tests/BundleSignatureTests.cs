using System.Text;
using System.Text.Json.Nodes;
using CredRemediation.Core.Bundles;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class BundleSignatureTests
{
    [Fact]
    public void Only_bundles_signed_with_an_issued_token_load_without_a_person()
    {
        using var dir = new TempDir();
        using var db = new TestDb(StoreProvider.Sqlite);
        using var s = db.Open();
        var pair = BundleKeys.Generate(null);
        using var pub = BundleKeys.LoadPublic(pair.PublicKeyPem);
        var issued = new UploadToken { Name = "site-a", Sha256 = UploadToken.Hash("token-a") };
        var other = new UploadToken { Name = "site-b", Sha256 = UploadToken.Hash("token-b") };
        var intake = new Intake(s, () => BundleKeys.LoadPrivate(pair.PrivateKeyPem, null), true, () => [issued, other]);
        byte[] Make(string? token) => BundleSerializer.Write(new GatherBundle { Host = new HostInfo { MachineName = "A", Identity = MachineIdentity.Collect() } }, pub, token);
        string Load(byte[] b, bool accept = false)
        {
            var f = dir.File(Guid.NewGuid() + ".credbundle");
            File.WriteAllBytes(f, b);
            return intake.IngestFile(f, accept: accept);
        }
        string Refused(byte[] b, bool accept = false) => Assert.Throws<InvalidDataException>(() => Load(b, accept)).Message;
        byte[] Change(byte[] b, string field, string? value) { var j = JsonNode.Parse(b)!.AsObject(); j[field] = value; return Encoding.UTF8.GetBytes(j.ToJsonString()); }

        var good = Make("token-a");
        Assert.DoesNotContain("token-a", Encoding.UTF8.GetString(good));
        Assert.DoesNotContain(issued.Sha256, Encoding.UTF8.GetString(good));
        Assert.Contains("signed with token 'site-a'", Load(good));

        Assert.Contains("isn't signed", Refused(Make(null)));
        Assert.Contains("isn't signed", Refused(Change(Make("token-a"), "signature", null)));
        Assert.Contains("didn't issue", Refused(Make("stolen")));
        Assert.Contains("accepted although it isn't signed", Load(Make(null), accept: true));

        // Changed or forged files stay out even when accepted: another token's id, or anything else in the file.
        Assert.Contains("signature is wrong", Refused(Change(Make("token-a"), "tokenId", BundleSignature.TokenId(other.Sha256)), accept: true));
        Assert.Contains("signature is wrong", Refused(Change(Make("token-a"), "signature", "AAAA"), accept: true));
        var env = BundleSerializer.ReadEnvelope(Make("token-a"));
        Assert.True(BundleSignature.Verify(env, issued.Sha256));
        foreach (var changed in new[] { env with { Host = "B" }, env with { Payload = "AAAA" }, env with { Nonce = "AAAA" }, env with { Tag = "AAAA" }, env with { EncryptedKey = "AAAA" }, env with { BundleId = Guid.NewGuid() }, env with { GatheredAtUtc = env.GatheredAtUtc.AddDays(1) } })
            Assert.False(BundleSignature.Verify(changed, issued.Sha256));

        issued.RevokedAtUtc = DateTimeOffset.UtcNow;
        Assert.Contains("was revoked", Refused(Make("token-a")));
        Assert.Contains("was revoked", Refused(Make("token-a"), accept: true));
        var arrived = Make("token-a"); // uploaded before the token was revoked, loaded after
        intake.Uploaded(BundleSerializer.FileHash(arrived));
        Assert.Contains("signed with token 'site-a'", Load(arrived));
        Assert.Contains("signature is wrong", Refused(Change(Make("token-a"), "signature", "AAAA")));
        Assert.Contains("site-b", Load(Make("token-b"))); // the same computer with a new config is still the same computer
        intake.Dispose();
    }
}
