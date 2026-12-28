using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;

namespace Rekey.Tool;

/// <summary>
/// The made-up configuration files that 'rekey demo' scans: at least one for each analyzer. None of the secrets is valid anywhere, and the servers
/// are under .test, a name that never exists. They stay the same, so a second demo finds the same ones. The keys are put together from pieces,
/// so that no scanner takes this file for a leak.
/// </summary>
internal static partial class DemoFiles
{
    private const string SecretsId = "rekey-demo-shop";

    /// <summary>Under the folder that is scanned: the file, the analyzer it is for, and what it shows.</summary>
    internal static IReadOnlyList<(string File, string Analyzer, string Shows)> All => [.. Texts.Select(t => (t.File, t.Analyzer, t.Shows)), (Archive, "key-value", "a .env inside a zip file")];

    private const string Archive = "backup/old-site.zip", KeyFile = "home/deploy/.ssh/id_rsa";

    /// <summary>Writes them anew. Returns the folder to scan, and the home folder that .NET user secrets are looked up in.</summary>
    internal static (string Samples, string Home) Write(string folder)
    {
        var (samples, home) = (Path.Combine(folder, "samples"), Path.Combine(folder, "home"));
        foreach (var (file, _, _, text) in Texts) Save(Path.Combine(samples, file), text);
        WriteArchive(samples, "Demo-Legacy-61!");
        // Where .NET keeps them: outside the project, so only the project file leads there.
        foreach (var place in new[] { ".microsoft/usersecrets", "Microsoft/UserSecrets" })
            Save(Path.Combine(home, place, SecretsId, "secrets.json"), """{ "Shop:PaymentApiKey": "demo-payment-key-5e1f7a90c2" }""");
        return (samples, home);
    }

    /// <summary>What a person would do: a new key and a new archive, which no script makes. Returns those files.</summary>
    internal static IReadOnlyList<string> ChangeByHand(string samples, Func<string> newValue)
    {
        Save(Path.Combine(samples, KeyFile), Texts.Single(t => t.File == KeyFile).Text.Replace("Demo-Key-90!", newValue(), StringComparison.Ordinal));
        WriteArchive(samples, newValue());
        return [KeyFile, Archive];
    }

    private static void WriteArchive(string samples, string password)
    {
        var zip = Path.Combine(samples, Archive);
        Directory.CreateDirectory(Path.GetDirectoryName(zip)!);
        using (var z = new ZipArchive(File.Create(zip), ZipArchiveMode.Create))
        using (var entry = new StreamWriter(z.CreateEntry("old-site/.env").Open()))
            entry.Write($"DB_HOST=olddb.example.test\nDB_USERNAME=legacy\nDB_PASSWORD={password}\n");
    }

    private static void Save(string path, string text)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // Encoded last, so that a new key can be put in first.
        File.WriteAllText(path, Encoded().Replace(text, m => Convert.ToBase64String(Encoding.UTF8.GetBytes(m.Groups[1].Value))).ReplaceLineEndings("\n") + "\n");
    }

    [GeneratedRegex(@"\[base64:([^\]]*)\]")]
    private static partial Regex Encoded();

    private static readonly (string File, string Analyzer, string Shows, string Text)[] Texts =
    [
        ("intranet/web.config", "web.config", "SQL login, mail password and machine keys of an IIS site", """
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <connectionStrings>
                <add name="Orders" providerName="System.Data.SqlClient"
                     connectionString="Data Source=sql01.example.test;Initial Catalog=Orders;User ID=orders_app;Password=Demo-Orders-17!;" />
              </connectionStrings>
              <system.web>
                <machineKey validationKey="A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90" decryptionKey="0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A6978" validation="HMACSHA256" decryption="AES" />
              </system.web>
              <system.net>
                <mailSettings><smtp><network host="smtp.example.test" port="587" userName="mailer" password="Demo-Mail-42!" /></smtp></mailSettings>
              </system.net>
            </configuration>
            """),
        ("shop/appsettings.json", "appsettings.json", "the same SQL login as intranet/web.config, and a token key", """
            {
              "ConnectionStrings": { "Orders": "Server=sql01.example.test;Database=Orders;User Id=orders_app;Password=Demo-Orders-17!;" },
              "Jwt": { "Issuer": "https://shop.example.test", "SigningKey": "demo-signing-key-93b1c07d5e42" },
              "Logging": { "LogLevel": { "Default": "Information" } }
            }
            """),
        ("shop/Shop.csproj", "user-secrets", "leads to a secrets.json in a user's profile", $"""
            <Project Sdk="Microsoft.NET.Sdk.Web">
              <PropertyGroup><TargetFramework>net10.0</TargetFramework><UserSecretsId>{SecretsId}</UserSecretsId></PropertyGroup>
            </Project>
            """),
        ("api/.env", "key-value", "PostgreSQL and Redis passwords", """
            DB_HOST=pg01.example.test
            DB_USERNAME=api
            DB_PASSWORD=Demo-Api-Pg-28!
            REDIS_URL=redis://:Demo-Redis-33@cache01.example.test:6379/0
            """),
        ("api/docker-compose.yml", "yaml", "a database password in a compose file", """
            services:
              db:
                image: postgres
                environment:
                  POSTGRES_USER: reporting
                  POSTGRES_PASSWORD: Demo-Report-55!
            """),
        ("tomcat/tomcat-users.xml", "xml", "Tomcat's manager login", """
            <tomcat-users>
              <user username="deployer" password="Demo-Tomcat-71!" roles="manager-script" />
            </tomcat-users>
            """),
        ("blog/wp-config.php", "web-code", "WordPress's database login", """
            <?php
            define('DB_NAME', 'blog');
            define('DB_USER', 'wordpress');
            define('DB_PASSWORD', 'Demo-Blog-64!');
            define('DB_HOST', 'mysql01.example.test');
            """),
        ("scripts/nightly-backup.sh", "script", "passwords on command lines", """
            #!/bin/sh
            mysqldump --user=backup --password=Demo-Backup-86! --host=mysql01.example.test blog > /var/backups/blog.sql
            curl --user 'uploader:Demo-Upload-12!' -T /var/backups/blog.sql https://files.example.test/backups/
            """),
        ("scripts/create-logins.sql", "sql", "a login being made on SQL Server", """
            CREATE LOGIN report_reader WITH PASSWORD = 'Demo-Reader-39!';
            GO
            """),
        ("home/deploy/.netrc", "login-file", "a saved Git login", """
            machine git.example.test
              login deploy
              password Demo-Git-77!
            """),
        ("home/deploy/.docker/config.json", "login-file", "a saved registry login", """
            { "auths": { "registry.example.test": { "auth": "[base64:ci:Demo-Registry-20!]" } } }
            """),
        (KeyFile, "login-file", "a private key", "-----BEGIN RSA " + "PRIVATE KEY-----\n[base64:this is not a key, only a sample for the rekey demo: Demo-Key-90!]\n-----END RSA " + "PRIVATE KEY-----"),
        ("notes/server-notes.txt", "text", "a password someone wrote down", """
            Reminder for the holidays:
            the VPN router is at vpn01.example.test
            admin password: Demo-Router-58!
            """),
    ];
}
