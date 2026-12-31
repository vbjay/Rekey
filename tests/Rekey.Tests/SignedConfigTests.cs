using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Rekey.Core.Transport;
using Xunit;

namespace Rekey.Tests;

public class SignedConfigTests
{
    [Fact]
    public void A_changed_config_key_or_signature_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = key.ExportSubjectPublicKeyInfoPem();
        var json = new GathererConfig { Name = "a", IntakeUrl = "https://10.0.0.5:8443", UploadToken = "t", ServerCertificateSha256 = new string('0', 64), PublicKeyPem = "p", KeyId = "k" }.ToJson();
        var signed = SignedConfig.Sign(json, key);

        var (config, id) = SignedConfig.Read(signed, pub);
        Assert.Equal("https://10.0.0.5:8443", config.IntakeUrl);
        Assert.Equal(SignedConfig.KeyId(key), id);

        void Refused(string s, string pem) => Assert.Contains("was changed", Assert.Throws<CryptographicException>(() => SignedConfig.Read(s, pem)).Message);
        Refused(signed.Replace("10.0.0.5", "10.0.0.6"), pub);
        Refused(SignedConfig.Sign(json, other), pub);
        Refused(SignedText.Sign("rekey-analyzer-packs-1", json, key), pub); // signed, but as something else
        Refused(signed, other.ExportSubjectPublicKeyInfoPem());
        Refused(signed, "not a key");
        foreach (var part in new[] { "content", "signature" })
        {
            var o = JsonNode.Parse(signed)!.AsObject();
            o.Remove(part);
            Refused(o.ToJsonString(), pub);
        }
        foreach (var bad in new[] { "", "null", "{}", "[]", json }) Refused(bad, pub);
    }
}
