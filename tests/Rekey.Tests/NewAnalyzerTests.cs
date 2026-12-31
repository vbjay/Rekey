using System.Text;
using Rekey.Core.Analyzers;
using Rekey.Core.Detection;
using Rekey.Core.Gathering;
using Rekey.Core.Models;

namespace Rekey.Tests;

/// <summary>The analyzers for everything that isn't .NET configuration. All secrets are made up; the ones with a known format are put together here, so that no scanner takes this file for a leak.</summary>
public class NewAnalyzerTests
{
    internal static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
    private static readonly string GitHub = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";
    private static readonly string Aws = "AK" + "IA" + "Q3EGRT5YHB2WSX7C";

    /// <summary>What the whole of rekey-scan finds in a file with this name.</summary>
    internal static List<Finding> In(string file, string text) => TestHelpers.Analyzers().For(Path.Combine("x", file))
        .SelectMany(a => a.Analyze(new FileAnalysisContext { FilePath = Path.Combine("x", file), Content = text, MachineName = "WEB01" })).ToList();

    internal static string Text(IEnumerable<Finding> f) => string.Join("\n", f.Select(x => $"{x.Location} = {x.Value} [{x.Kind}; {x.Endpoint}]"));

    internal static Finding One(string file, string text) { var f = In(file, text); Assert.True(f.Count == 1, $"{text}\n{Text(f)}"); return f[0]; }

    [Theory]
    [InlineData("CREATE LOGIN [app_user] WITH PASSWORD = N'Fake''Pw1', DEFAULT_DATABASE=[Orders]", "app_user", "Fake'Pw1", "sqlserver")]
    [InlineData("ALTER LOGIN sa WITH PASSWORD='FakePw2' UNLOCK;", "sa", "FakePw2", "sqlserver")]
    [InlineData("CREATE USER x FOR LOGIN x\nGO\nCREATE LOGIN y WITH PASSWORD = 'FakePw3'", "y", "FakePw3", "sqlserver")]
    [InlineData("CREATE USER contained\n  WITH PASSWORD = 'FakePw4'", "contained", "FakePw4", "sqlserver")]
    [InlineData("CREATE APPLICATION ROLE [r] WITH PASSWORD = 'FakePw5'", "r", "FakePw5", "sqlserver")]
    [InlineData("EXEC('CREATE LOGIN dyn WITH PASSWORD = ''FakePw6''')", "dyn", "FakePw6", "sqlserver")]
    [InlineData("-- CREATE LOGIN old WITH PASSWORD = 'FakePw7'", "old", "FakePw7", "sqlserver")]
    [InlineData("EXEC sp_addlogin 'legacy', 'FakePw8', 'master'", "legacy", "FakePw8", "sqlserver")]
    [InlineData("EXEC master.dbo.sp_addlogin @passwd = N'FakePw9', @loginame = N'named'", "named", "FakePw9", "sqlserver")]
    [InlineData("exec sp_password NULL, 'FakePw10', 'sa'", "sa", "FakePw10", "sqlserver")]
    [InlineData("CREATE ROLE reporting LOGIN ENCRYPTED PASSWORD 'FakePw11';", "reporting", "FakePw11", "postgres")]
    [InlineData("create user if not exists \"web app\" with password 'FakePw12';", "web app", "FakePw12", "postgres")]
    [InlineData("CREATE USER 'shop'@'%' IDENTIFIED BY 'FakePw13';", "shop", "FakePw13", "mysql")]
    [InlineData("GRANT ALL ON *.* TO `ops`@`10.0.0.%` IDENTIFIED WITH mysql_native_password BY 'FakePw14'", "ops", "FakePw14", "mysql")]
    [InlineData("SET PASSWORD FOR 'root'@'localhost' = PASSWORD('FakePw15');", "root", "FakePw15", "mysql")]
    [InlineData("CREATE USER hr IDENTIFIED BY FakePw16 DEFAULT TABLESPACE users;", "hr", "FakePw16", "oracle")]
    [InlineData("alter user hr identified by \"Fake Pw17\"", "hr", "Fake Pw17", "oracle")]
    public void Finds_sql_logins(string sql, string login, string password, string service)
    {
        var f = One("deploy.sql", sql);
        Assert.Equal((CredentialKind.SqlLogin, password, login, service), (f.Kind, f.Value, f.Endpoint!.Login, f.Endpoint.Service));
        Assert.Equal(login, f.Metadata["user"]);
    }

    [Fact]
    public void Finds_password_hashes_of_sql_logins()
    {
        var f = One("logins.sql", "CREATE LOGIN [migrated] WITH PASSWORD = 0x0200" + new string('A', 60) + "0123456789 HASHED, SID = 0x1234567890ABCDEF1234567890ABCDEF");
        Assert.Contains("hash", f.Note);
        Assert.Contains("hash", One("dump.sql", "CREATE ROLE a PASSWORD 'md5" + new string('b', 30) + "01';").Note!);
    }

    [Fact]
    public void Finds_the_other_credentials_in_sql()
    {
        var linked = One("a.sql", "EXEC master.dbo.sp_addlinkedsrvlogin @rmtsrvname=N'SQL02',@useself=N'False',@locallogin=NULL,@rmtuser=N'link',@rmtpassword='FakePw1'");
        Assert.Equal(("sql02", "link", "FakePw1"), (linked.Endpoint!.Host, linked.Endpoint.Login, linked.Value));
        var credential = One("a.sql", "CREATE CREDENTIAL [Proxy] WITH IDENTITY = 'CORP\\svc', SECRET = 'FakePw2';");
        Assert.Equal(("corp\\svc", "FakePw2"), (credential.Endpoint!.Login, credential.Value));
        var sas = One("a.sql", "CREATE DATABASE SCOPED CREDENTIAL [https://acct.blob.core.windows.net/x] WITH IDENTITY='SHARED ACCESS SIGNATURE', SECRET = 'sv=2020&sr=c&FakeSig3'");
        Assert.Equal((CredentialKind.SharedAccessKey, "acct.blob.core.windows.net"), (sas.Kind, sas.Endpoint!.Host));
        Assert.Equal("FakePw4", One("a.sql", "CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'FakePw4'").Value);
        Assert.Equal("FakePw5", One("a.sql", "DECLARE @AppPassword nvarchar(128) = N'FakePw5'").Value);
        Assert.Equal("FakePw6", One("a.sql", "CREATE USER MAPPING FOR u SERVER far OPTIONS (user 'remote', password 'FakePw6');").Value);
        Assert.Equal("FakePw7", One("a.sql", "SELECT * FROM OPENROWSET('SQLNCLI', 'sql9';'sa';'FakePw7', 'select 1')").Value);
        var mail = One("a.sql", "EXEC msdb.dbo.sysmail_add_account_sp @account_name='a', @mailserver_name='smtp.example.test', @username='m', @password='FakePw8'");
        Assert.Equal(("smtp", "smtp.example.test"), (mail.Endpoint!.Service, mail.Endpoint.Host));
        var step = One("a.sql", "EXEC msdb.dbo.sp_add_jobstep @command = N'sqlcmd -S SQL03 -U job -P FakePw9 -i x.sql'");
        Assert.Equal(("sql03", "job", "FakePw9"), (step.Endpoint!.Host, step.Endpoint.Login, step.Value));
    }

    [Theory]
    [InlineData("CREATE LOGIN [CORP\\web] FROM WINDOWS")]
    [InlineData("CREATE LOGIN x WITH PASSWORD = '$(AppPassword)'")]
    [InlineData("CREATE TABLE Users (Id int, PasswordHash nvarchar(200), Password nvarchar(50) DEFAULT '')")]
    [InlineData("SELECT * FROM Users WHERE Password = @p AND Name = 'x'")]
    [InlineData("CREATE USER x IDENTIFIED BY RANDOM PASSWORD")]
    [InlineData("CREATE USER x FOR LOGIN x; UPDATE t SET Label = 'Password'")]
    public void Sql_without_a_password_gives_nothing(string sql) => Assert.True(In("a.sql", sql).Count == 0, Text(In("a.sql", sql)));

    [Fact]
    public void Two_logins_with_one_name_are_both_kept()
    {
        var f = In("a.sql", "CREATE LOGIN a WITH PASSWORD='FakePw1'\nGO\nALTER LOGIN a WITH PASSWORD='FakePw2'");
        Assert.Equal(["LOGIN a", "LOGIN a (2)"], f.Select(x => x.Location));
        Assert.Equal(["1", "3"], f.Select(x => x.Metadata["line"]));
    }

    [Theory]
    [InlineData("a.ps1", "$dbPassword = 'Fa$ke1'", "Fa$ke1")]
    [InlineData("a.ps1", "New-Thing -User x -Password \"FakePw2\" -Force", "FakePw2")]
    [InlineData("a.ps1", "$s = ConvertTo-SecureString 'FakePw3' -AsPlainText -Force", "FakePw3")]
    [InlineData("a.ps1", "$c = \"Server=sql1;Database=d;User Id=u;Password=FakePw4;\"", "FakePw4")]
    [InlineData("a.cmd", "set DB_PASSWORD=FakePw5\r\n", "FakePw5")]
    [InlineData("a.bat", "sqlcmd -S sql1 -U sa -P \"FakePw6\" -Q \"select 1\"", "FakePw6")]
    [InlineData("a.bat", "sqlcmd -S sql1 -U sa ^\r\n  -P FakePw7", "FakePw7")]
    [InlineData("a.bat", "net use Z: \\\\files\\share FakePw8 /user:CORP\\svc", "FakePw8")]
    [InlineData("a.bat", "net use \\\\files\\share /user:CORP\\svc FakePw9", "FakePw9")]
    [InlineData("a.bat", "schtasks /create /tn t /tr x.exe /ru CORP\\svc /rp FakePw10", "FakePw10")]
    [InlineData("a.sh", "export API_SECRET=FakePw11", "FakePw11")]
    [InlineData("a.sh", "mysqldump -h db1 -u root -pFakePw12 shop", "FakePw12")]
    [InlineData("a.sh", "curl -u admin:FakePw13 https://api.example.test/x", "FakePw13")]
    [InlineData("a.sh", "PGPASSWORD=FakePw14 psql -h pg1 -U app", "FakePw14")]
    [InlineData("a.vbs", "strPassword = \"FakePw15\"", "FakePw15")]
    public void Finds_passwords_in_scripts(string file, string text, string password) => Assert.Equal(password, One(file, text).Value);

    [Theory]
    [InlineData("a.ps1", "$password = $env:PW; $token = \"$(Get-Token)\"; $pwd2 = \"${other}\"")]
    [InlineData("a.ps1", "$passwordPrompt = 'Enter the password'")]
    [InlineData("a.ps1", "sqlcmd -S sql1 -U sa -P $pw")]
    [InlineData("a.bat", "net use Z: \\\\files\\share * /user:x\r\nnet use Z: /delete\r\nset PASSWORD=%1%")]
    [InlineData("a.sh", "curl -u \"$USER:$PASS\" https://x")]
    [InlineData(".env", "DB_PASSWORD=\nAPI_TOKEN=${TOKEN}\nPAGE_SIZE=10")]
    [InlineData("deploy.yml", "permissions:\n  id-token: write\nenv:\n  TOKEN: ${{ secrets.TOKEN }}\npassword: !vault |\n  $ANSIBLE_VAULT;1.1\n")]
    [InlineData("web.config", "<configuration><runtime><assemblyIdentity name=\"x\" publicKeyToken=\"b03f5f7f11d50a3a\" /></runtime></configuration>")]
    [InlineData("a.cs", "var password = Console.ReadLine(); // https://user:password@host/ \nvar id = \"3f2504e0-4f89-11d3-9a0c-0305e82c3301\";")]
    public void Variables_messages_and_empty_values_are_not_secrets(string file, string text) => Assert.True(In(file, text).Count == 0, Text(In(file, text)));

    [Fact]
    public void Settings_beside_a_password_tell_its_login_and_server()
    {
        var env = One(".env.production", "DB_HOST=db1.example.test\nDB_PORT=5433\nDB_USER=app\nDB_PASSWORD=\"Fake#Pw1\"\nMAIL_USER=other");
        Assert.Equal(("db1.example.test", 5433, "app", "Fake#Pw1"), (env.Endpoint!.Host, env.Endpoint.Port, env.Endpoint.Login, env.Value));
        var java = One("application.properties", "spring.datasource.url=jdbc:sqlserver://sql7.example.test:1444;databaseName=x\nspring.datasource.username=svc\nspring.datasource.password=FakePw2");
        Assert.Equal(("sql7.example.test", 1444, "svc", "sqlserver"), (java.Endpoint!.Host, java.Endpoint.Port, java.Endpoint.Login, java.Endpoint.Service));
        var ini = One("odbc.ini", "[Orders]\nServer=sql8\nUID=orders\nPWD=FakePw3\n[Other]\nServer=no");
        Assert.Equal(("Orders:PWD", "sql8", "orders"), (ini.Location, ini.Endpoint!.Host, ini.Endpoint.Login));
        Assert.Equal("FakePw4", One("x.udl", "[oledb]\r\n; Everything after this line is an OLE DB initstring\r\nProvider=SQLOLEDB.1;Password=FakePw4;User ID=u;Data Source=sql9").Value);
        Assert.Equal("FakeNpm5abc", One(".npmrc", "//registry.example.test/:_authToken=FakeNpm5abc").Value);
        Assert.Equal("FakePw6", One("redis.conf", "requirepass FakePw6").Value);
    }

    [Theory]
    [InlineData("[db]\npassword = FakePw1 ; changed in May", "db:password", "FakePw1")]
    [InlineData("[db]\npassword = \"Fake ;Pw1\"\t# note", "db:password", "Fake ;Pw1")]
    [InlineData("[db] ; main\r\npassword=Fake;Pw#1\r\n", "db:password", "Fake;Pw#1")]
    [InlineData("[db]\npassword:FakePw1", "db:password", "FakePw1")]
    [InlineData("[db]\npassword: Fake=Pw1", "db:password", "Fake=Pw1")]
    [InlineData("password = FakePw1", "password", "FakePw1")]
    [InlineData("[password]\nFakePw1", "password", "FakePw1")]
    [InlineData("[user]\napp\n\n[password]\n; the current one\n  FakePw1 ; until May\n\n[mode]\nfast\n", "password", "FakePw1")]
    [InlineData("[api_token]\nRmFrZVB3MQ==\n", "api_token", "RmFrZVB3MQ==")]
    [InlineData("[db]\nhost=a\n[db]\npassword=FakePw1", "db#2:password", "FakePw1")]
    [InlineData("[GuiUnattended]\nAdminPassword=FakePw1\nEncryptedAdminPassword=NO\nOEMSkipRegional=1", "GuiUnattended:AdminPassword", "FakePw1")]
    [InlineData("[a]\nconn = Server=sql1;Uid=u ; Password=FakePw1", "a:conn", "FakePw1")]
    public void Reads_ini(string text, string location, string value)
    {
        var f = One("a.ini", text);
        Assert.Equal((value, "ini"), (f.Value, f.Analyzer));
        Assert.StartsWith(location, f.Location, StringComparison.Ordinal);
    }

    [Fact]
    public void Each_ini_section_keeps_its_own_login_and_server()
    {
        var two = In("a.ini", "[orders]\nserver=sql1.example.test\nuser=orders\npassword=FakePw1\n\n[payroll]\nserver=sql2.example.test\nuser=payroll\npassword=FakePw2\n");
        Assert.Equal([("orders:password", "sql1.example.test", "orders", "FakePw1"), ("payroll:password", "sql2.example.test", "payroll", "FakePw2")],
            two.Select(f => (f.Location, f.Endpoint!.Host!, f.Endpoint.Login!, f.Value!)).Order());
    }

    [Theory]
    [InlineData("[db]\n; password = FakePw1x\npassword = ; none yet\npassword2 =\n")]
    [InlineData("[password-servers]\nweb1.example.test\nweb2.example.test\n[password]\n")]
    [InlineData("[paths]\nC:\\password\\x=1\nhttps://password.example.test/a=2")]
    public void Comments_and_empty_values_in_ini_are_not_secrets(string text) => Assert.True(In("a.ini", text).Count == 0, Text(In("a.ini", text)));

    [Fact]
    public void Reads_yaml()
    {
        var compose = One("docker-compose.yml", "services:\n  db:\n    environment:\n      - POSTGRES_USER=app\n      - POSTGRES_PASSWORD=FakePw1\n");
        Assert.Equal(("services:db:environment:1:POSTGRES_PASSWORD", "FakePw1"), (compose.Location.Replace(":1:", ":1:"), compose.Value));
        var pod = One("pod.yaml", "spec:\n  containers:\n  - name: web\n    env:\n    - name: DB_PASSWORD\n      value: 'Fake''Pw2'\n    - name: MODE\n      value: fast\n");
        Assert.Equal(("DB_PASSWORD", "Fake'Pw2", "spec:containers:0:env:0:value"), (pod.Name, pod.Value, pod.Location));
        var secret = One("secret.yaml", $"kind: ConfigMap\n---\napiVersion: v1\nkind: Secret\ndata:\n  password: {B64("FakePw3")}\n  color: {B64("blue")}\n");
        Assert.Equal("FakePw3", secret.Value);
        var spring = One("application.yml", "spring:\n  datasource:\n    url: jdbc:postgresql://pg1.example.test/x\n    username: app\n    password: FakePw4 # note\n");
        Assert.Equal(("pg1.example.test", "app", "FakePw4"), (spring.Endpoint!.Host, spring.Endpoint.Login, spring.Value));
        Assert.Contains("PRIVATE KEY", One("tls.yaml", "tls:\n  key: |\n    -----BEGIN PRIVATE KEY-----\n    abc\n    -----END PRIVATE KEY-----\nnext: 1\n").Value);
    }

    [Theory]
    [InlineData("")]
    [InlineData("\nx: {{ .Values.y }}: [\n")] // a Helm template, which isn't valid YAML
    public void Reads_yaml_with_and_without_the_parser(string end)
    {
        var f = In("a.yml", "a:\n  db: {user: app, password: 'FakePw1'}\n  list:\n    - TOKEN_SECRET=FakePw2\n    - name: API_SECRET\n      value: FakePw3\n  ref: &x\n    pwd: \"Fake\\\"Pw4\"\n  again: *x\n  password: !vault abc\n" + end);
        Assert.Equal(["a:db:password=FakePw1", "a:list:0:TOKEN_SECRET=FakePw2", "a:list:1:value=FakePw3", "a:ref:pwd=Fake\"Pw4"], f.Select(x => $"{x.Location}={x.Value}"));
        Assert.Equal(["2", "4", "6", "8"], f.Select(x => x.Metadata["line"]));
    }

    [Fact]
    public void Reads_other_xml()
    {
        var publish = In("site.publishsettings", "<publishData><publishProfile publishUrl=\"x.scm.example.test\" userName=\"$x\" userPWD=\"FakePw1\" /></publishData>");
        Assert.Equal(("FakePw1", "$x"), (Assert.Single(publish).Value, publish[0].Endpoint!.Login));
        var answer = Convert.ToBase64String(Encoding.Unicode.GetBytes("FakePw2AdministratorPassword"));
        Assert.Equal("FakePw2", One("unattend.xml", $"<unattend xmlns=\"urn:x\"><a><AdministratorPassword><Value>{answer}</Value><PlainText>false</PlainText></AdministratorPassword></a></unattend>").Value);
        Assert.Equal("FakePw3", One("p.dtsx", "<D:Executable xmlns:D=\"www.x\"><D:ObjectData><D:ConnectionManager D:ConnectionString=\"Data Source=sql1;User ID=u;Password=FakePw3;\" /></D:ObjectData></D:Executable>").Value);
        Assert.Equal("FakePw4", One("c.dtsConfig", "<DTSConfiguration><Configuration ConfiguredType=\"Property\" Path=\"\\Package.Connections[x].Properties[Password]\"><ConfiguredValue>FakePw4</ConfiguredValue></Configuration></DTSConfiguration>").Value);
        var tomcat = One("tomcat-users.xml", "<tomcat-users><user username=\"admin\" password=\"FakePw5\" roles=\"manager\"/></tomcat-users>");
        Assert.Equal("admin", tomcat.Endpoint!.Login);
        var maven = One("settings.xml", "<settings><servers><server><id>nexus</id><username>dep</username><password>FakePw6</password></server></servers></settings>");
        Assert.Equal(("FakePw6", "dep"), (maven.Value, maven.Endpoint!.Login));
        Assert.Equal("FakePw7", One("hibernate.cfg.xml", "<h><property name=\"connection.password\">FakePw7</property></h>").Value);
    }

    [Fact]
    public void Reads_login_and_key_files()
    {
        var pg = One("pgpass.conf", "#c\npg1.example.test:5433:db:app:Fake\\:Pw1\n");
        Assert.Equal(("pg1.example.test", 5433, "app", "Fake:Pw1"), (pg.Endpoint!.Host, pg.Endpoint.Port, pg.Endpoint.Login, pg.Value));
        Assert.Equal("FakePw2", One(".netrc", "machine git.example.test\n  login me\n  password FakePw2").Value);
        Assert.Equal("FakePw3", One(".git-credentials", "https://me:FakePw3@git.example.test\n").Value);
        var docker = One(Path.Combine(".docker", "config.json"), $"{{\"auths\":{{\"registry.example.test\":{{\"auth\":\"{B64("bot:FakePw4")}\"}}}}}}");
        Assert.Equal(("registry.example.test", "bot", "FakePw4"), (docker.Endpoint!.Host, docker.Endpoint.Login, docker.Value));
        Assert.Equal(CredentialKind.PrivateKey, One("id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----").Kind);
        Assert.Empty(In("site.pem", "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"));
        Assert.Null(One("site.pfx", "\0\u0001binary").Value);
    }

    [Fact]
    public void Config_files_give_their_connection_attributes_and_other_sections()
    {
        var f = In("web.config", """
            <configuration><system.web><sessionState mode="SQLServer" sqlConnectionString="data source=sql1;user id=state;password=FakePw1" /></system.web>
            <custom><add key="ServicePassword" value="FakePw2" /></custom></configuration>
            """);
        Assert.Equal(["FakePw1", "FakePw2"], f.Select(x => x.Value).Order());
        Assert.Equal("FakePw3", One("nuget.config", "<configuration><packageSourceCredentials><f><add key=\"Username\" value=\"u\" /><add key=\"ClearTextPassword\" value=\"FakePw3\" /></f></packageSourceCredentials></configuration>").Value);
        Assert.Equal("FakePw4", One("log4net.config", "<log4net><appender><connectionString value=\"server=s;uid=u;pwd=FakePw4\" /></appender></log4net>").Value);
        Assert.Equal("FakePw5", One("launchSettings.json", "{\"profiles\":{\"x\":{\"environmentVariables\":{\"Smtp__Password\":\"FakePw5\"}}}}").Value);
    }

    [Theory]
    [InlineData("a.cs")]
    [InlineData("notes.txt")]
    [InlineData("a.log")]
    [InlineData("data.json")]
    [InlineData("a.sql")]
    [InlineData("a.ps1")]
    public void Keys_with_a_known_format_are_found_in_any_text(string file)
    {
        var f = In(file, $"line one\nx(\"{GitHub}\");\n// {Aws} and https://bot:FakePw1@api.example.test/v1\nAccountKey {B64($"token={GitHub[..^1]}9")}");
        Assert.Equal(["AWS access key id", "GitHub token"], f.Where(x => !x.Metadata.ContainsKey(FindingKeys.Inside) && x.Metadata.ContainsKey("detector")).Select(x => x.Metadata["detector"]).Order());
        Assert.Contains(f, x => x.Value == "FakePw1");
        Assert.Contains(f, x => x.Value == GitHub[..^1] + "9" && x.Metadata[FindingKeys.Inside] == "base64" && x.Metadata["line"] == "4");
    }

    [Fact]
    public void A_keyword_and_a_random_value_make_a_key()
    {
        const string hex = "9f86d081884c7d659a2feaa0c55ad015";
        Assert.Contains(In("a.py", $"datadog_api_key = '{hex}'"), f => f.Value == hex);
        Assert.Empty(In("a.py", $"commit = '{hex}'"));
        Assert.Empty(In("a.py", "datadog_api_key = '00000000000000000000000000000000'"));
        Assert.True(SecretPatterns.LooksRandom(hex));
        Assert.False(SecretPatterns.LooksRandom("customer-region-name1"));
        Assert.Single(In("appsettings.json", $"{{\"Auth\":{{\"HeaderSalt\":\"{hex}\",\"AuthScheme\":\"Negotiate\"}}}}"));
    }

    [Fact]
    public void Every_keyword_of_a_key_format_is_looked_for() => Assert.All(SecretPatterns.Keywords, k => Assert.Matches(SecretPatterns.LineWithKeyword, k));

    [Fact]
    public void Secrets_are_found_at_any_depth_inside_a_file()
    {
        const int deep = 400;
        var json = string.Concat(Enumerable.Repeat("{\"a\":[", deep)) + "{\"ApiSecret\":\"FakeDeep1\"}" + string.Concat(Enumerable.Repeat("]}", deep));
        Assert.Equal("FakeDeep1", One("appsettings.json", json).Value);
        var yaml = string.Concat(Enumerable.Range(0, deep).Select(i => new string(' ', i) + "a:\n")) + new string(' ', deep) + "password: FakeDeep2\n";
        Assert.Equal("FakeDeep2", One("a.yml", yaml).Value);
        var xml = string.Concat(Enumerable.Repeat("<a>", deep)) + "<b password=\"FakeDeep3\"/>" + string.Concat(Enumerable.Repeat("</a>", deep));
        Assert.Equal("FakeDeep3", One("web.config", xml).Value);

        // Text inside text: JSON in a setting, in base64, in JSON.
        var layers = System.Text.Json.JsonSerializer.Serialize(new { Settings = B64("{\"Db\":{\"Password\":\"FakeDeep4\"}}") });
        var f = One("appsettings.json", System.Text.Json.JsonSerializer.Serialize(new { Outer = layers }));
        Assert.Equal(("FakeDeep4", "JSON, base64, JSON"), (f.Value, f.Metadata[FindingKeys.Inside]));
        // And it ends somewhere.
        var many = "{\"Password\":\"FakeDeep5\"}";
        for (var i = 0; i < 12; i++) many = System.Text.Json.JsonSerializer.Serialize(new { x = B64(many) });
        In("appsettings.json", many);
    }

    [Fact]
    public async Task Secrets_are_found_in_deep_folders_and_binary_files_are_left_alone()
    {
        using var dir = new TempDir();
        var deep = Path.Combine([dir.Path, .. Enumerable.Repeat("d", 60)]);
        Directory.CreateDirectory(deep);
        File.WriteAllText(Path.Combine(deep, ".env"), "API_SECRET=FakeDeep1");
        File.WriteAllText(dir.File("empty.txt"), "nothing here");
        File.WriteAllText(dir.File("data.bak"), "TAPE\0\0" + GitHub);
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false });
        Assert.Equal("FakeDeep1", Assert.Single(b.Findings).Value);
        Assert.Equal(".env", Path.GetFileName(Assert.Single(b.Files).Path)); // text files without a finding aren't listed
    }

    [Fact]
    public async Task A_linked_file_is_read_and_listed_once()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("connectionStrings.config"), "<connectionStrings><add name=\"Main\" connectionString=\"Server=sql1;Database=d;User Id=app;Password=FakePw1\" /></connectionStrings>");
        File.WriteAllText(dir.File("web.config"), "<configuration><connectionStrings configSource=\"connectionStrings.config\" /></configuration>");
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false });
        Assert.Equal(("Main", "FakePw1", "web.config"), (Assert.Single(b.Findings).Name, b.Findings[0].Value, b.Findings[0].Analyzer));
        Assert.Equal(["connectionStrings.config", "web.config"], b.Files.Select(f => Path.GetFileName(f.Path)).Order());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(7)]
    public async Task A_large_file_gives_the_same_whatever_its_pieces_cut_through(int shift)
    {
        // Statements at every distance from the cuts, with small pieces so that many of them are cut.
        var text = new StringBuilder(new string(' ', shift));
        for (var i = 0; i < 400; i++) text.Append($"INSERT INTO t VALUES ({i});\nCREATE LOGIN user{i}\n  WITH PASSWORD = 'FakePw{i}x';\n");
        text.Append($"-- {GitHub}\n");
        var sql = new SqlScriptAnalyzer();
        var ctx = new FileAnalysisContext { FilePath = "a.sql", Content = text.ToString() };
        var whole = sql.Analyze(ctx).Select(f => (f.Location, f.Value, f.Metadata["line"])).Order().ToList();
        Assert.Equal(401, whole.Count);
        using var file = new MemoryStream(Encoding.UTF8.GetBytes(ctx.Content));
        var results = await LargeFileReader.ReadAsync(file, [sql], ctx, default, 3000, 1000);
        Assert.Equal(whole, Assert.Single(results).Findings.Select(f => (f.Location, f.Value, f.Metadata["line"])).Order());
    }

    /// <summary>Counts what is read from a file.</summary>
    private sealed class Counted(byte[] content) : MemoryStream(content)
    {
        public long BytesRead { get; private set; }
        public override int Read(byte[] buffer, int offset, int count) // reading into a span ends here too
        {
            var n = base.Read(buffer, offset, count);
            BytesRead += n;
            return n;
        }
    }

    private sealed class Failing : IFileAnalyzer
    {
        public string Name => "failing";
        public bool ReadsPieces => true;
        public bool CanAnalyze(string filePath) => true;
        public IEnumerable<Finding> Analyze(FileAnalysisContext context) => throw new InvalidDataException("quotes the file");
    }

    [Fact]
    public async Task A_large_file_is_read_once_for_all_its_analyzers()
    {
        var text = string.Concat(Enumerable.Range(0, 5000).Select(i => $"-- line {i}\n")) + $"CREATE LOGIN a WITH PASSWORD = 'FakePw1';\n-- {GitHub}\n";
        var bytes = Encoding.UTF8.GetBytes(text);
        var about = new FileAnalysisContext { FilePath = "a.sql", Content = "" };
        IFileAnalyzer[] all = [new SqlScriptAnalyzer(), new Failing(), new PlainTextAnalyzer(), new YamlAnalyzer()];
        using var file = new Counted(bytes);
        var results = await LargeFileReader.ReadAsync(file, all, about, default, 3000, 1000);
        Assert.InRange(file.BytesRead, bytes.Length, bytes.Length + 70_000); // the start is read twice, to find the encoding
        Assert.Equal(all, results.Select(r => r.Analyzer));
        Assert.Equal([2, 0, 2, 2], results.Select(r => r.Findings.Count)); // one that fails doesn't stop the others
        Assert.IsType<InvalidDataException>(results[1].Error);

        // Binary: only the analyzers that insist on the file go on, and without one its end isn't read.
        using var binary = new Counted([.. new byte[1000], 1, .. bytes]);
        var skipped = await LargeFileReader.ReadAsync(binary, [new PlainTextAnalyzer()], about, default, 3000, 1000);
        Assert.True(Assert.Single(skipped).Binary);
        Assert.True(binary.BytesRead < bytes.Length + 70_000);
    }
}

/// <summary>Files are read in the encoding they have.</summary>
public class EncodingTests
{
    public static TheoryData<string, bool> Encodings()
    {
        var d = new TheoryData<string, bool>();
        foreach (var name in new[] { "utf-8", "utf-16", "utf-16BE", "utf-32", "utf-32BE" }) { d.Add(name, true); d.Add(name, false); }
        d.Add("windows-1252", false);
        return d;
    }

    [Theory]
    [MemberData(nameof(Encodings))]
    public async Task Files_are_read_in_their_own_encoding(string name, bool mark)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var encoding = Encoding.GetEncoding(name);
        using var dir = new TempDir();
        const string password = "F\u00e4ke\u00df1";
        void Write(string file, string text) => File.WriteAllBytes(dir.File(file), [.. mark ? encoding.GetPreamble() : [], .. encoding.GetBytes(text)]);
        // An accent in the last line only: the start of the file is plain ASCII, and the large one, just over 10 MB, is read in pieces.
        Write("small.sql", $"CREATE LOGIN a WITH PASSWORD = '{password}';");
        Write("large.sql", string.Concat(Enumerable.Repeat("SELECT 'some words here' FROM t;\n", 330_000 / encoding.GetByteCount(" "))) + $"CREATE LOGIN b WITH PASSWORD = '{password}';");
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false });
        Assert.Equal(2, b.Findings.Count);
        Assert.All(b.Findings, f => Assert.Equal(password, f.Value));
        Assert.Empty(b.Errors);
    }

    [Fact]
    public void An_xml_file_says_its_own_encoding()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var cyrillic = Encoding.GetEncoding("windows-1251");
        var text = "<?xml version=\"1.0\" encoding=\"windows-1251\"?><a password=\"\u043f\u0430\u0440\u043e\u043b\u044c1\"/>";
        using var r = TextEncoding.Open(new MemoryStream(cyrillic.GetBytes(text)));
        Assert.Equal(text, r.ReadToEnd());
    }
}

[Collection("environment")] // it measures the memory of the whole process, so nothing else runs meanwhile
public class LargeFileTests
{
    private static readonly string GitHub = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5";

    [Fact]
    public async Task Large_files_are_scanned_with_little_memory()
    {
        using var dir = new TempDir();
        const int megabytes = 40;
        var filler = string.Concat(Enumerable.Range(0, 1000).Select(i => $"INSERT INTO Orders VALUES ({i}, 'Customer number {i}', '2026-01-01');\n"));
        void Write(string name, string start, string end)
        {
            using var w = new StreamWriter(dir.File(name));
            w.Write(start);
            for (var n = 0; n < megabytes * 1024 * 1024; n += filler.Length) w.Write(filler);
            w.Write(end);
        }
        Write("dump.sql", "CREATE LOGIN first WITH PASSWORD = 'FakePw1';\n", "CREATE LOGIN last WITH PASSWORD = 'FakePw2';\n");
        Write("app.log", "", $"token {GitHub}\n");
        Write("appsettings.json", "{ \"x\": [ { \"Password\": \"FakePw3\" }, \"", "\" ] }");
        long peak = 0;
        using var stop = new CancellationTokenSource();
        GC.Collect();
        var before = GC.GetTotalMemory(true);
        var watch = Task.Run(async () => { while (!stop.IsCancellationRequested) { peak = Math.Max(peak, GC.GetTotalMemory(true) - before); await Task.Delay(100); } });
        var b = await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir.Path], ResolveDns = false });
        await stop.CancelAsync();
        await watch;
        Assert.Equal(["FakePw1", "FakePw2", "FakePw3", GitHub], b.Findings.Select(f => f.Value).Order(StringComparer.Ordinal));
        Assert.Equal(LargeFileReader.LargeFileAnalyzer, b.Findings.Single(f => f.Value == "FakePw3").Analyzer);
        Assert.Contains("too large to read as a whole", Assert.Single(b.Errors).Message);
        Assert.True(peak < 60 * 1048576, $"{peak / 1048576} MB of memory for {3 * megabytes} MB of files");
    }
}
