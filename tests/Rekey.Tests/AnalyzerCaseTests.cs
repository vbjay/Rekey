using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Models;
using static Rekey.Tests.NewAnalyzerTests;

namespace Rekey.Tests;

/// <summary>
/// Every row of the analyzers' tables: file types, command-line tools and key formats. A row added without a case here fails a test.
/// The keys are put together from pieces, so that no scanner takes this file for a leak.
/// </summary>
public class AnalyzerCaseTests
{
    [Theory]
    [InlineData("sql", "a.sql", "a.tsql", "a.psql", "a.pgsql", "a.mysql", "a.ddl", "a.pks", "a.pkb", "a.plsql", "A.SQL")]
    [InlineData("script", "a.ps1", "a.psm1", "a.psd1", "a.bat", "a.cmd", "a.sh", "a.bash", "a.zsh", "a.ksh", "a.vbs", "a.wsf", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".bash_history", ".zsh_history", "ConsoleHost_history.txt", "Dockerfile", "Jenkinsfile", "crontab")]
    [InlineData("key-value", ".env", ".env.local", "prod.env", ".npmrc", "_npmrc", ".pypirc", ".s3cfg", ".boto", "rclone.conf", ".my.cnf", "gradle.properties", ".smbcredentials", "a.properties", "a.cnf", "a.cfg", "a.conf", "a.tfvars", "a.toml", "a.service", "a.dsn", "a.udl", ".aws/credentials", ".aws/config")]
    [InlineData("ini", "a.ini", "PHP.INI", "winnt.sif", "sysprep.inf", "unattend.txt")]
    [InlineData("yaml", "a.yml", "a.yaml")]
    [InlineData("xml", "a.dtsx", "a.dtsConfig", "a.conmgr", "a.params", "a.rds", "a.rdl", "a.rdlc", "a.rsds", "a.pubxml", "a.publishsettings", "a.wxs", "a.jdbc", "a.pubxml.user", "autounattend.xml", "unattend-core.xml", "sysprep.xml", "tomcat-users.xml", "server.xml", "settings.xml", "hibernate.cfg.xml", "Groups.xml", "ScheduledTasks.xml")]
    [InlineData("login-file", ".pgpass", "pgpass.conf", ".netrc", "_netrc", ".git-credentials", ".htpasswd", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", ".dockercfg", ".docker/config.json", "a.pem", "a.key", "a.ppk", "a.asc", "a.pfx", "a.p12", "a.jks", "a.keystore")]
    [InlineData("web.config", "web.config", "app.config", "machine.config", "applicationHost.config", "nuget.config", "nlog.config", "log4net.config", "x.exe.config", "x.dll.config")]
    [InlineData("appsettings.json", "appsettings.json", "appsettings.Test.json", "secrets.json", "launchSettings.json", "local.settings.json")]
    [InlineData("text", "a.cs", "a.py", "a.log", "readme.md", "config.json", "a.xml", "other.config")]
    public void Each_file_goes_to_its_analyzer(string analyzer, params string[] files) =>
        Assert.All(files, f => Assert.Contains(analyzer, TestHelpers.Analyzers().For(Path.Combine("x", f)).Select(a => a.Name)));

    [Theory]
    [InlineData("package-lock.json")]
    [InlineData("packages.config")]
    [InlineData("yarn.lock")]
    public void Other_files_are_left_alone(string file) => Assert.Empty(TestHelpers.Analyzers().For(Path.Combine("x", file)));

    // Tool, file, command, login, server. The password is always FakePw1.
    private static readonly (string Tool, string File, string Text, string? User, string? Host)[] Commands =
    [
        ("sqlcmd", "a.bat", "bcp db.dbo.t out x.dat -S sql1 -U sa -P FakePw1", "sa", "sql1"),
        ("sqlcmd", "a.bat", "osql.exe /S sql1 /U sa /P \"FakePw1\"", "sa", "sql1"),
        ("sqlcmd", "a.sql", ":connect sql5 -U sa -P FakePw1", "sa", "sql5"),
        ("mysql", "a.sh", "mysqladmin --user=root --password=FakePw1 --host=db1 status", "root", "db1"),
        ("net use", "a.bat", "net use Z: \\\\files1\\share FakePw1 /user:CORP\\svc", "CORP\\svc", "files1"),
        ("net user", "a.bat", "net user svc FakePw1 /add", "svc", null),
        ("cmdkey", "a.bat", "cmdkey /add:files1 /user:CORP\\svc /pass:FakePw1", "CORP\\svc", "files1"),
        ("schtasks", "a.bat", "schtasks /create /s srv1 /tn t /tr x.exe /ru svc /rp FakePw1", "svc", "srv1"),
        ("sc", "a.bat", "sc \\\\srv1 config Svc obj= CORP\\svc password= FakePw1", "CORP\\svc", null),
        ("psexec", "a.bat", "psexec64 \\\\srv1 -u CORP\\svc -p FakePw1 cmd", "CORP\\svc", "srv1"),
        ("wmic", "a.bat", "wmic /node:srv1 /user:svc /password:FakePw1 os get name", "svc", "srv1"),
        ("curl", "a.sh", "curl --user 'bot:FakePw1' https://api.example.test/x", "bot", "api.example.test"),
        ("wget", "a.sh", "wget --user=bot --password=FakePw1 https://files.example.test/x", "bot", "files.example.test"),
        ("plink", "a.bat", "plink -ssh root@srv1 -pw FakePw1 uptime", "root", "srv1"),
        ("sshpass", "a.sh", "sshpass -p FakePw1 ssh root@srv1", "root", "srv1"),
        ("login", "a.sh", "docker login -u bot -p FakePw1 registry.example.test", "bot", null),
        ("az login", "a.sh", "az login --service-principal -u shop-app -p FakePw1 --tenant example.test", "shop-app", null),
        ("aws configure", "a.sh", "aws configure set aws_secret_access_key FakePw1 --profile shop", null, null),
        ("redis-cli", "a.sh", "redis-cli -h cache1 --user app -a FakePw1 ping", "app", "cache1"),
        ("ldapsearch", "a.sh", "ldapsearch -H ldap://dc1.example.test -D cn=reader -w FakePw1", "cn=reader", "dc1.example.test"),
        ("smbclient", "a.sh", "smbclient //files1/share -U svc%FakePw1", "svc", "files1"),
        ("appcmd", "a.bat", "appcmd set apppool x /processModel.userName:svc /processModel.password:FakePw1", "svc", null),
        ("msdeploy", "a.bat", "msdeploy -verb:sync -dest:auto,computerName=https://web1.example.test:8172/x,userName=dep,password=FakePw1", "dep", "web1.example.test"),
        ("dsadd", "a.bat", "dsadd user CN=svc,DC=corp -pwd FakePw1", "CN=svc,DC=corp", null),
        ("keytool", "a.sh", "keytool -list -keystore a.jks -storepass FakePw1", null, null),
        ("signtool", "a.bat", "signtool sign /f a.pfx /p FakePw1 x.exe", null, null),
        ("certutil", "a.bat", "certutil -f -p FakePw1 -importpfx a.pfx", null, null),
        ("openssl", "a.sh", "openssl pkcs12 -in a.pfx -passin pass:FakePw1", null, null),
    ];

    [Fact]
    public void Every_command_line_tool_gives_its_password_login_and_server()
    {
        Assert.Equal(CommandLines.Tools.Select(t => t.Name).Order(), Commands.Select(c => c.Tool).Distinct().Order());
        Assert.All(Commands, c =>
        {
            var f = One(c.File, c.Text);
            Assert.Equal(("FakePw1", $"{c.Tool} password", c.User, c.Host), (f.Value, f.Name, f.Metadata.GetValueOrDefault(FindingKeys.User), f.Metadata.GetValueOrDefault(FindingKeys.Server)));
            Assert.Empty(In(c.File, c.Text.Replace("FakePw1", c.File.EndsWith(".bat", StringComparison.Ordinal) ? "%PW%" : "$(Password)")));
        });
    }

    private static string From(string alphabet, int length) => new([.. Enumerable.Range(0, length).Select(i => alphabet[(i * 7 + 3) % alphabet.Length])]);
    private static string Hex(int n) => From("0123456789abcdef", n);
    private static string Mix(int n) => From("aB3dE5fG7hJ9kL1mN2pQ4rS6tU8vW0xYzAbCcDeFgHiIjKlMnOoPqRsTuVwXyZ", n);
    private static string Upper(int n) => From("ABCDEFGHJKLMNPQRSTUVWXYZ234567890", n);
    private static string Lower(int n) => From("abcdefghijklmnopqrstuvwxyz234567", n);

    // Label, the setting's name, a value.
    private static readonly (string Label, string Name, string Value)[] Keys =
    [
        ("AWS access key id", "a", "AK" + "IA" + Upper(16)), ("GitHub token", "a", "gh" + "o_" + Mix(36)), ("GitHub fine-grained token", "a", "github" + "_pat_" + Mix(60)),
        ("GitLab token", "a", "gl" + "pat-" + Mix(20)), ("Stripe key", "a", "rk" + "_live_" + Mix(24)), ("Stripe webhook secret", "a", "wh" + "sec_" + Mix(32)),
        ("Slack token", "a", "xo" + "xb-" + Mix(40)), ("Slack app token", "a", "xa" + "pp-1-" + Mix(40)), ("Slack webhook", "a", "https://hooks.slack" + ".com/services/" + Mix(30)),
        ("Teams webhook", "a", "https://corp.webhook.office" + ".com/webhookb2/" + Mix(60)), ("Discord webhook", "a", "https://discord" + ".com/api/webhooks/123456789012345678/" + Mix(60)),
        ("SendGrid key", "a", "S" + "G." + Mix(22) + "." + Mix(43)), ("Google API key", "a", "AI" + "za" + Mix(35)), ("Google client secret", "a", "GOC" + "SPX-" + Mix(28)),
        ("Google access token", "a", "ya" + "29." + Mix(60)), ("JWT", "a", "ey" + "J" + Mix(20) + ".ey" + "J" + Mix(40) + "." + Mix(43)), ("AI provider API key", "a", "s" + "k-proj-" + Mix(40)),
        ("Hugging Face token", "a", "h" + "f_" + Mix(34)), ("npm token", "a", "np" + "m_" + Mix(36)), ("PyPI token", "a", "py" + "pi-" + Mix(60)), ("NuGet API key", "a", "oy" + "2" + Lower(43)),
        ("Docker Hub token", "a", "dckr" + "_pat_" + Mix(27)), ("DigitalOcean token", "a", "dop" + "_v1_" + Hex(64)), ("Databricks token", "a", "da" + "pi" + Hex(32)),
        ("Shopify token", "a", "shp" + "at_" + Hex(32)), ("Square token", "a", "sq" + "0atp-" + Mix(22)), ("Mailgun key", "a", "ke" + "y-" + Hex(32)), ("Mailchimp key", "a", Hex(32) + "-us" + "12"),
        ("Brevo key", "a", "xkey" + "sib-" + Hex(64) + "-" + Mix(16)), ("New Relic key", "a", "NR" + "AK-" + Upper(27)), ("Grafana token", "a", "gl" + "sa_" + Mix(32) + "_" + Hex(8)),
        ("HashiCorp Vault token", "a", "hv" + "s." + Mix(40)), ("Terraform Cloud token", "a", Mix(14) + ".atlas" + "v1." + Mix(64)), ("Atlassian token", "a", "ATA" + "TT3" + Mix(120)),
        ("Linear key", "a", "lin_" + "api_" + Mix(40)), ("Telegram bot token", "a", "123456789:A" + "A" + Mix(33)), ("Entra ID client secret", "a", "abc8Q" + "~" + Mix(34)),
        ("Azure SAS URL", "a", "https://acct.blob.core.windows.net/c/f?sv=2022-11-02&si" + "g=" + Mix(43)),
        ("Twilio key", "twilio_api_key", "S" + "K" + Hex(32)), ("Twilio auth token", "twilio_auth_token", Hex(32)), ("Datadog key", "datadog_key", Hex(40)),
        ("AWS secret access key", "aws_secret_access_key", Mix(40)), ("Azure storage or Cosmos DB key", "cosmos_key", Mix(86) + "=="), ("Azure AI or API Management key", "openai_key", Hex(32)),
        ("Azure DevOps token", "devops_token", Lower(52)), ("Cloudflare token", "cloudflare_token", Mix(40)), ("Atlassian API token", "jira_token", Mix(24)),
        ("Heroku key", "heroku_api_key", $"{Hex(8)}-{Hex(4)}-{Hex(4)}-{Hex(4)}-{Hex(12)}"), ("PagerDuty key", "pagerduty_token", Mix(20)), ("SonarQube token", "sonar_token", Hex(40)),
    ];

    [Fact]
    public void Every_key_format_is_recognized()
    {
        Assert.Equal(SecretPatterns.Labels.Order(), Keys.Select(k => k.Label).Order());
        Assert.All(Keys, k =>
        {
            Assert.Equal(k.Label, SecretPatterns.Classify(k.Value, k.Name)?.Label);
            var found = Assert.Single(SecretPatterns.FindIn($"x\n{k.Name} = \"{k.Value}\";\n"), m => m.Label == k.Label);
            Assert.Equal((k.Value, k.Name.Length + 6), (found.Value, found.Index));
            // Not inside a longer word, and those without a mark not without their keyword.
            Assert.DoesNotContain(SecretPatterns.FindIn($"{k.Name} = \"z{k.Value}\""), m => m.Label == k.Label);
            if (k.Name != "a") Assert.Null(SecretPatterns.Classify(k.Value, "a"));
        });
    }

    [Theory]
    [InlineData("EXEC sp_addapprole 'role1', 'FakePw1'", "role1")]
    [InlineData("EXEC sp_setapprole 'role1', 'FakePw1'", "role1")]
    [InlineData("EXEC sp_approlepassword 'role1', 'FakePw1'", "role1")]
    [InlineData("EXEC sp_xp_cmdshell_proxy_account 'CORP\\svc', 'FakePw1'", "CORP\\svc")]
    public void Sql_procedures_with_a_password(string sql, string login)
    {
        var f = One("a.sql", sql);
        Assert.Equal(("FakePw1", login), (f.Value, f.Metadata[FindingKeys.User]));
    }

    [Theory]
    [InlineData("CREATE USER hr IDENTIFIED BY VALUES 'S:60AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'")]
    [InlineData("CREATE USER 'a'@'%' IDENTIFIED WITH 'mysql_native_password' AS '*0123456789ABCDEF0123456789ABCDEF01234567'")]
    [InlineData("ALTER ROLE a PASSWORD 'SCRAM-SHA-256$4096:FakeSalt1$FakeKey1:FakeKey2'")]
    public void Sql_password_hashes_of_every_server(string sql) => Assert.Contains("hash", One("a.sql", sql).Note);

    [Theory]
    [InlineData("EXEC sp_addlogin 'x', '$(Pw)'")]
    [InlineData("EXEC sp_addlogin 'x'")]
    [InlineData("CREATE CREDENTIAL c WITH IDENTITY = 'x', SECRET = '$(Pw)'")]
    [InlineData("DECLARE @Password nvarchar(99) = 'Type your password here'")]
    [InlineData("DECLARE @Password nvarchar(99) = '$(Pw)'")]
    [InlineData("DECLARE @Title nvarchar(99) = 'x1y2z3'")]
    public void Sql_with_a_variable_instead_of_a_password(string sql) => Assert.True(In("a.sql", sql).Count == 0, Text(In("a.sql", sql)));

    [Fact]
    public void Other_ways_to_write_sql_secrets()
    {
        Assert.Equal("FakePw1", One("a.sql", "CREATE USER MAPPING FOR u SERVER far OPTIONS (password 'FakePw1');").Value);
        Assert.Contains("key in the database", One("a.sql", "OPEN SYMMETRIC KEY k DECRYPTION BY PASSWORD = 'FakePw2'").Note);
        Assert.Equal("a]b", One("a.sql", "CREATE LOGIN [a]]b] WITH PASSWORD = 'FakePw3'").Endpoint!.Login);
    }

    [Theory]
    [InlineData("a.properties", "db.password: FakePw1")]
    [InlineData(".env", "export DB_PASSWORD='FakePw1' # note")]
    [InlineData(".env", "DB_PASSWORD=FakePw1 # note")]
    [InlineData("a.service", "[Service]\nEnvironment=\"DB_PASSWORD=FakePw1\"")]
    [InlineData(".aws/credentials", "[default]\naws_session_token = FakePw1")]
    [InlineData(".my.cnf", "[client]\n! x\nnot a setting\npassword=\"FakePw1\"")]
    [InlineData(".npmrc", "_auth=FakePw1")]
    [InlineData("ldap.conf", "bindpw FakePw1")]
    [InlineData("redis.conf", "masterauth FakePw1")]
    public void Every_way_to_write_a_setting(string file, string text) => Assert.Equal("FakePw1", One(file, text).Value);

    [Fact]
    public void Login_and_key_files_of_every_kind()
    {
        var hash = One(".htpasswd", "# users\nadmin:$apr1$FakeSalt$FakeHash\nbroken\n");
        Assert.Equal("admin", hash.Endpoint!.Login);
        Assert.Contains("hash", hash.Note);
        Assert.Equal("FakePw1", One("_netrc", "default login me password FakePw1").Value);
        Assert.Contains("no passphrase", One("a.ppk", "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\nPrivate-Lines: 1\nabc").Note);
        Assert.Contains("protected by a passphrase", One("a.ppk", "PuTTY-User-Key-File-3: ssh-rsa\nEncryption: aes256-cbc\nPrivate-Lines: 1\nabc").Note);
        Assert.Contains("protected by a passphrase", One("a.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----").Note);
        Assert.Equal("registry.example.test", One(".dockercfg", $"{{\"https://registry.example.test/v1/\":{{\"auth\":\"{B64("bot:FakePw2")}\"}},\"b\":{{\"auth\":\"{B64("no colon here")}\"}},\"c\":{{}},\"d\":1}}").Endpoint!.Host);
        Assert.Empty(In(".docker/config.json", "[]"));
        Assert.Empty(In(".docker/config.json", "{\"auths\":1}"));
        Assert.Throws<FormatException>(() => In(".docker/config.json", "{"));
        Assert.Empty(In(".pgpass", "too:few:parts\n"));
    }

    [Fact]
    public void Other_xml_of_every_kind()
    {
        var policy = One("Groups.xml", "<Groups><User name=\"x\"><Properties userName=\"admin\" cpassword=\"FakeCipherText1\"/></User></Groups>");
        Assert.Equal((Confidence.High, "admin"), (policy.Confidence, policy.Endpoint!.Login));
        Assert.Contains("Microsoft published the key", policy.Note);
        Assert.Equal("FakePw1", One("beans.xml", "<beans><bean><property name=\"password\" value=\"FakePw1\"/></bean></beans>").Value);
        Assert.Equal("FakePw2", One("unattend.xml", "<a><Password><Value>FakePw2</Value><PlainText>true</PlainText></Password></a>").Value);
        Assert.Throws<FormatException>(() => In("server.xml", "<a>"));
    }

    [Theory]
    [InlineData("ConvertTo-SecureString -AsPlainText -Force -String 'Fa$ke1'", "Fa$ke1")]
    [InlineData("ConvertTo-SecureString -String \"FakePw1\" -AsPlainText", "FakePw1")]
    [InlineData("powershell -EncodedCommand {0}", "FakePw1")]
    public void Powershell_secure_strings_and_encoded_commands(string text, string password) =>
        Assert.Equal(password, One("a.ps1", text.Replace("{0}", Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes("sqlcmd -S sql1 -U sa -P FakePw1")))).Value);

    [Fact]
    public void A_powershell_secure_string_from_a_variable_is_not_a_secret() => Assert.Empty(In("a.ps1", "ConvertTo-SecureString \"$plain\" -AsPlainText -Force"));

    [Fact]
    public void Yaml_of_every_shape()
    {
        Assert.Equal("FakePw1", One("a.yml", "? {a: b}\n: {password: FakePw1}\n").Value);
        Assert.Equal("FakePw2", One("a.yml", "base: &b {x: 1}\nuse:\n  <<: *b\n  password: FakePw2\n  list: [*b]\n").Value);
        Assert.Equal("FakePw3", One("a.yml", "- - password: FakePw3\n").Value);
        Assert.Empty(In("a.yml", "just text\n"));
        Assert.Empty(In("a.yml", ""));
        Assert.Contains("PRIVATE KEY", One("a.yml", "a: {{ b }}: [\nkey: |\n  -----BEGIN PRIVATE KEY-----\n  abc\n  -----END PRIVATE KEY-----\n").Value);
    }
}
