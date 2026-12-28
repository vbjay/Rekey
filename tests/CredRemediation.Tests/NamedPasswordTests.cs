using CredRemediation.Core.Detection;
using CredRemediation.Core.Gathering;
using CredRemediation.Core.Models;

namespace CredRemediation.Tests;

/// <summary>Passwords known only by the word before them, in text of any kind: found, and marked as uncertain when they are.</summary>
public class NamedPasswordTests
{
    private static async Task<GatherBundle> ScanAsync(string text, string name = "notes.txt")
    {
        using var dir = new TempDir();
        await File.WriteAllTextAsync(dir.File(name), text);
        return await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off, MachineNameOverride = "WEB01" });
    }

    [Theory]
    [InlineData("Server: db01\nUser: sa\nPassword: FakePw-1234\n", "FakePw-1234", Confidence.Medium)]
    [InlineData("the admin password is fakepw1!", "fakepw1!", Confidence.Medium)]
    [InlineData("pw: fakepw-1", "fakepw-1", Confidence.Low)]
    [InlineData("  DB_PASS = fakepw_1   # change this\n", "fakepw_1", Confidence.Low)]
    [InlineData("var password = \"changeme\";", "changeme", Confidence.Low)]
    [InlineData("const adminPassword = 'FakePw-1234';", "FakePw-1234", Confidence.Medium)]
    [InlineData("x.login({ user: 'a', password: 'fakepw1' })", "fakepw1", Confidence.Low)]
    [InlineData("a\r\npassword =\r\n    \"fakepw1\"\r\nb", "fakepw1", Confidence.Low)]
    [InlineData("first line\nMY_ACCESS_KEY: q8ZfakeR2nT5vX7yB1cD3", "q8ZfakeR2nT5vX7yB1cD3", Confidence.Medium)]
    [InlineData("client_secret=\"q8ZfakeR2nT5vX7yB1cD3\"", "q8ZfakeR2nT5vX7yB1cD3", Confidence.Medium)]
    public async Task Found_with_how_sure_it_is(string text, string value, Confidence confidence)
    {
        var f = Assert.Single((await ScanAsync(text)).Findings);
        Assert.Equal((value, confidence, "text"), (f.Value, f.Confidence, f.Analyzer));
        Assert.True(f.Metadata.ContainsKey(FindingKeys.Line));
    }

    [Theory]
    [InlineData("password = request.password\npassword = getPassword1();\nstring password = pw1;\npassword: string1;")]
    [InlineData("password: str = None\ndef f(password: Optional[str]):\nself.password = self._password1")]
    [InlineData("\"password\": \"Passwort\", \"password\": \"Contraseña\", \"newPassword\": \"New password\", \"password\": \"password\"")]
    [InlineData("The password is required.\nPassword: at least 8 characters\npassword is incorrect\ntoken: 2.0.1\npassword: 2024-01-31")]
    [InlineData("password = \"${DB_PASSWORD}\"\npassword = '%DB_PW%'\npassword='<your password>'\npassword=\"{0}\"\npassword: ********")]
    [InlineData("key: value1\nprimaryKey: \"order_id\"\ntoken = \"identifier\"\napiKey: \"yourkey\"")]
    [InlineData("\"NuGet.Credentials\": \"7.9.1-rc.57119\", \"token\": \"^2.0.1\"")]
    [InlineData("ask_password = on/off\n<see token=\"0x2700072C\" />")]
    [InlineData("A user is identified by the login name.\nEach is identified by one token.")]
    [InlineData("curl https://x.example.test/?token=abc123def&x=1")]
    [InlineData("password_file = \"/run/secrets/db1\"\npassword: /run/secrets/db1\npassword = C:\\secrets\\pw1.txt")]
    [InlineData("input[type=password]\n#password.x1 { color: red }\npassword: '.css-1x2y3z'")]
    public async Task Code_labels_and_sentences_are_not_passwords(string text) => Assert.Empty((await ScanAsync(text)).Findings);

    [Fact]
    public async Task A_better_known_kind_wins_and_a_repeated_value_is_one_finding()
    {
        var key = "ghp_" + "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5";
        var b = await ScanAsync($"token: {key}\npassword: FakePw-1234\nlater again password: FakePw-1234\nServer=db1;User Id=sa;Password=FakePw-5678;\n");
        Assert.Equal(3, b.Findings.Count);
        Assert.Equal(Confidence.High, b.Findings.Single(f => f.Value == key).Confidence);
        Assert.Equal(CredentialKind.ConnectionStringPassword, b.Findings.Single(f => f.Value == "FakePw-5678").Kind);
    }

    [Fact]
    public async Task Packages_of_others_and_JSON_that_is_no_settings_file_give_less()
    {
        using var dir = new TempDir();
        Directory.CreateDirectory(dir.File("site-packages"));
        await File.WriteAllTextAsync(dir.File("site-packages/t.py"), "password = 'FakePw-1234'");
        await File.WriteAllTextAsync(dir.File("de.json"), "{ \"password\": \"Passwort\", \"tokenLabel2\": \"Token\", \"apiKey\": \"Schluessel\" }");
        await File.WriteAllTextAsync(dir.File("users.json"), "{ \"user\": { \"password\": \"fakepw1\" } }");
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false, UserSecretsCli = UserSecretsCliMode.Off });
        var f = Assert.Single(b.Findings);
        Assert.Equal(("user:password", Confidence.Low), (f.Name, f.Confidence));
    }

    [Fact]
    public void Every_name_rule_has_a_word_that_lines_are_chosen_by() =>
        Assert.All(SecretHeuristics.NameTokens, t => Assert.True(t.AsSpan().ContainsAny(SecretHeuristics.WordsInNames), t));
}
