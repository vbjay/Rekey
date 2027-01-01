using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Rekey.Core.Vaults;

namespace Rekey.Tool;

/// <summary>
/// The made-up configuration files on the demo's servers: at least one for each analyzer. None of the secrets is valid anywhere, and the servers
/// are under .test, a name that never exists. They stay the same, so a second demo finds the same ones. The keys are put together from pieces,
/// so that no scanner takes this file for a leak.
/// </summary>
internal static partial class DemoFiles
{
    private const string SecretsId = "rekey-demo-shop";

    /// <summary>What the web farm's hosts have, under the folder that is scanned: the file, the analyzer it is for, and what it shows.</summary>
    internal static IReadOnlyList<(string File, string Analyzer, string Shows)> OnFarm => [.. Texts.Select(t => (t.File, t.Analyzer, t.Shows)), (KeyFile, "login-file", "an SSH key that the other host lets in"), (Link, "key-value", "a symbolic link to a folder outside the scanned one, with a database password"), (Archive, "key-value", "a .env inside a zip file")];

    /// <summary>What the server outside the farm has. Nothing on it is the same as on the others.</summary>
    internal static IReadOnlyList<(string File, string Analyzer, string Shows)> OnAlone => [.. AloneTexts.Select(t => (t.File, t.Analyzer, t.Shows))];

    /// <summary>On the farm too, for the analyzers in src/Analyzers/3rdParty. Without those nothing is found in these files.</summary>
    internal static IReadOnlyList<(string File, string Analyzer, string Shows)> ForPlugins => [.. PluginTexts.Select(t => (t.File, t.Analyzer, t.Shows))];

    /// <summary>On the farm when the vaults are the person's own: secrets in a file that are in a vault too, to link. The demo doesn't rotate these, as a rotated one can't be linked from a list.</summary>
    internal static IReadOnlyList<(string File, string Analyzer, string Shows)> ForVaults(DemoCloud cloud) =>
        [.. ToLink(cloud).Select(f => (f.File, "appsettings.json", $"settings to link to {VaultServices.CloudText(f.Cloud)}: {string.Join(", ", f.Settings)}"))];
    internal static IReadOnlyList<(string File, string Cloud, IReadOnlyList<string> Settings)> ToLink(DemoCloud cloud) =>
        [.. new[] { (FileToLink(VaultServices.Azure), VaultServices.Azure, cloud.AzureSettings), (FileToLink(VaultServices.Aws), VaultServices.Aws, cloud.AwsSettings) }.Where(f => f.Item3.Count > 0)];
    /// <summary>How the server itself gets into the clouds. The demo leaves these, so that the panels show what is compromised.</summary>
    internal static readonly string[] AccessFiles = ["home/deploy/.aws/credentials", "api/azure.env", "home/private/shop-login"];
    internal static string FileToLink(string cloud) => $"cloud/{cloud}/appsettings.json";

    private const string Archive = "backup/old-site.zip", KeyFile = "home/deploy/.ssh/id_rsa";

    /// <summary>A link on the farm's hosts, and the folder it leads to. That is outside the folder that is scanned, so only the link leads there.</summary>
    internal const string Link = "warehouse/config", LinkedFolder = "home/shared/warehouse";

    private const string Site = "intranet/web.config";
    private const string ValidationKey = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90", DecryptionKey = "0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A6978";

    /// <summary>Writes the farm's. Returns the folder to scan, and the home folder that .NET user secrets are looked up in.</summary>
    internal static (string Samples, string Home) Write(string folder, DemoCloud? cloud = null)
    {
        var (samples, home) = (Path.Combine(folder, "samples"), Path.Combine(folder, "home"));
        foreach (var (file, _, _, text) in Texts) Save(Path.Combine(samples, file), text);
        foreach (var (file, _, _, text) in PluginTexts) Save(Path.Combine(samples, file), (cloud ?? DemoCloud.MadeUp).Fill(text));
        // Outside the folder that is scanned, so that only shop/web.config leads there.
        Save(Path.Combine(folder, AccessFiles[2]), $"[default]\naws_access_key_id = {"AK" + "IA"}DEMOREKEYSHOPKEY\naws_secret_access_key = Demo-Aws-Key-30-that-is-valid-nowhere");
        Save(Path.Combine(folder, LinkedFolder, "database.env"), "DB_HOST=pg02.example.test\nDB_USERNAME=warehouse\nDB_PASSWORD=Demo-Warehouse-67!");
        foreach (var (file, name, settings) in ToLink(cloud ?? DemoCloud.MadeUp)) Save(Path.Combine(samples, file), DemoCloud.SettingsFile(name, settings));
        MakeKey(samples, Demo.FarmHosts[0]);
        WriteArchive(samples, "Demo-Legacy-61!");
        // Where .NET keeps them: outside the project, so only the project file leads there.
        foreach (var place in new[] { ".microsoft/usersecrets", "Microsoft/UserSecrets" })
            Save(Path.Combine(home, place, SecretsId, "secrets.json"), """{ "Shop:PaymentApiKey": "demo-payment-key-5e1f7a90c2" }""");
        return (samples, home);
    }

    /// <summary>The farm's files are written once, for its first host, and copied to the second. The third server gets its own.</summary>
    /// <param name="folders">By server.</param>
    internal static void WriteAll(IReadOnlyDictionary<string, string> folders, DemoCloud? cloud = null)
    {
        var (first, second, alone) = (folders[Demo.FarmHosts[0]], folders[Demo.FarmHosts[1]], folders[Demo.Alone]);
        Write(first, cloud);
        foreach (var part in new[] { "samples", "home" }) GathererBuilder.CopySource(Path.Combine(first, part), Path.Combine(second, part));
        foreach (var folder in new[] { first, second }) MakeLink(folder);
        foreach (var (file, _, _, text) in AloneTexts) Save(Path.Combine(alone, "samples", file), text);
        Directory.CreateDirectory(Path.Combine(alone, "home"));
        // Each host of the farm has its own SSH key, and lets the other's in: that is how the nightly copy gets across.
        MakeKey(Path.Combine(second, "samples"), Demo.FarmHosts[1]);
        TrustEachOther(first, second);
        // Someone set up the second host of the farm with machine keys of its own, which is what the farm's warning is for.
        var site = Path.Combine(second, "samples", Site);
        File.WriteAllText(site, File.ReadAllText(site).Replace(ValidationKey, "7C4E19A05B8D2F63" + ValidationKey[16..], StringComparison.Ordinal)
            .Replace(DecryptionKey, "93B6D8F1A27C0E45" + DecryptionKey[16..], StringComparison.Ordinal));
    }

    /// <summary>What a person would do on the farm's hosts: a new key and a new archive, which no script makes. Returns those files.</summary>
    internal static IReadOnlyList<string> ChangeByHand(IReadOnlyDictionary<string, string> folders, Func<string> newValue)
    {
        var samples = Path.Combine(folders[Demo.FarmHosts[0]], "samples");
        WriteArchive(samples, newValue());
        File.Copy(Path.Combine(samples, Archive), Path.Combine(folders[Demo.FarmHosts[1]], "samples", Archive), overwrite: true);
        MakeKey(samples, Demo.Compromised); // the key of the other host was never on it
        TrustEachOther(folders[Demo.FarmHosts[0]], folders[Demo.FarmHosts[1]]);
        return [KeyFile, Archive];
    }

    /// <summary>After the files are copied, or the second host would get a folder in its place. Relative, as each server has another path to its folder than the demo.</summary>
    private static void MakeLink(string folder)
    {
        if (OperatingSystem.IsWindows()) return; // only administrators can make one there; the demo's servers are Linux
        var link = Path.Combine(folder, "samples", Link);
        Directory.CreateDirectory(Path.GetDirectoryName(link)!);
        Directory.CreateSymbolicLink(link, Path.Combine("..", "..", LinkedFolder));
    }

    /// <summary>A real key pair, but made for this demo and trusted by nothing outside it.</summary>
    private static void MakeKey(string samples, string host)
    {
        using var rsa = RSA.Create(3072);
        var p = rsa.ExportParameters(false);
        var file = Path.Combine(samples, KeyFile);
        Save(file, rsa.ExportRSAPrivateKeyPem());
        Save(file + ".pub", $"ssh-rsa {Convert.ToBase64String([.. Part("ssh-rsa"u8), .. Part(p.Exponent), .. Part([0, .. p.Modulus!])])} deploy@{host}");

        static byte[] Part(ReadOnlySpan<byte> bytes) => [0, 0, (byte)(bytes.Length >> 8), (byte)bytes.Length, .. bytes];
    }

    private static void TrustEachOther(string first, string second)
    {
        foreach (var (from, to) in new[] { (first, second), (second, first) })
            File.Copy(Path.Combine(from, "samples", KeyFile + ".pub"), Path.Combine(to, "samples", Path.GetDirectoryName(KeyFile)!, "authorized_keys"), overwrite: true);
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

    /// <summary><see cref="DemoCloud"/> fills in the vaults. Unless someone named their own, they don't exist, and account 000000000000 can't.</summary>
    private static readonly (string File, string Analyzer, string Shows, string Text)[] PluginTexts =
    [
        ("sync/nightly.acmelogin", "acme-login", "a made-up kind of file (only with --analyzers)", """
            # server | user | password
            files.example.test | nightly | Demo-Acme-93!
            archive.example.test | reader |
            """),
        ("cloud/azure-settings.json", "azure-vaults", "secrets in Azure Key Vault (only with --analyzers)", """
            {
              "Jwt": { "SigningKey": "@Microsoft.KeyVault(VaultName=[vault];SecretName=[jwt])" },
              "Mail": { "Address": "https://[vault].vault.azure.net/secrets/[mail]" }
            }
            """),
        ("shop/web.config", "aws-vaults", "says that the AWS login is in a file somewhere else, outside the scanned folder (only with --analyzers)", """
            <?xml version="1.0"?>
            <configuration>
              <appSettings>
                <add key="AWSProfileName" value="default" />
                <add key="AWSProfilesLocation" value="../../home/private/shop-login" />
              </appSettings>
            </configuration>
            """),
        ("shop/Shop.deps.json", "aws-vaults", "a .NET app that reads Parameter Store: the server's access counts as compromised with the server (only with --analyzers)", """
            {
              "libraries": {
                "Shop/1.0.0": { "type": "project" },
                "Amazon.Extensions.Configuration.SystemsManager/6.3.0": { "type": "package" }
              }
            }
            """),
        ("api/Api.deps.json", "azure-vaults", "the same for Azure Key Vault (only with --analyzers)", """
            {
              "libraries": {
                "Api/1.0.0": { "type": "project" },
                "Azure.Extensions.AspNetCore.Configuration.Secrets/1.4.0": { "type": "package" }
              }
            }
            """),
        ("cloud/aws.env", "aws-vaults", "secrets in AWS Secrets Manager and Parameter Store (only with --analyzers)", """
            AWS_REGION=[region]
            ORDERS_DB=[orders]
            [stripe]
            """),
    ];

    private static readonly (string File, string Analyzer, string Shows, string Text)[] AloneTexts =
    [
        ("payroll/web.config", "web.config", "another IIS site, with a login and machine keys of its own", """
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <connectionStrings>
                <add name="Payroll" providerName="System.Data.SqlClient"
                     connectionString="Data Source=sql07.example.test;Initial Catalog=Payroll;User ID=payroll_app;Password=Demo-Payroll-46!;" />
              </connectionStrings>
              <system.web>
                <machineKey validationKey="5D2C9B7E1F4A8036E6B1D0C3F7A2958456E8D1B70C3FA92E14D7B6058C9FE321" decryptionKey="C81D5EF20A9B7436D2E47F0B1C6A8953E07B4D92F1A6C358" validation="HMACSHA256" decryption="AES" />
              </system.web>
            </configuration>
            """),
        ("payroll/.env", "key-value", "a queue password", """
            QUEUE_HOST=mq07.example.test
            QUEUE_USERNAME=payroll
            QUEUE_PASSWORD=Demo-Queue-84!
            """),
        ("payroll/docker-compose.yml", "yaml", "a database password in a compose file", """
            services:
              db:
                image: postgres
                environment:
                  POSTGRES_USER: timesheets
                  POSTGRES_PASSWORD: Demo-Timesheets-13!
            """),
    ];

    private static readonly (string File, string Analyzer, string Shows, string Text)[] Texts =
    [
        (Site, "web.config", "SQL login, mail password and machine keys of an IIS site", $"""
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <connectionStrings>
                <add name="Orders" providerName="System.Data.SqlClient"
                     connectionString="Data Source=sql01.example.test;Initial Catalog=Orders;User ID=orders_app;Password=Demo-Orders-17!;" />
              </connectionStrings>
              <system.web>
                <machineKey validationKey="{ValidationKey}" decryptionKey="{DecryptionKey}" validation="HMACSHA256" decryption="AES" />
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
        ("reports/settings.ini", "ini", "a reporting tool's database login, with a comment behind it", """
            ; settings of the report server
            [database]
            server = reports01.example.test
            user = report_app
            password = Demo-Reports-58! ; ask the DBAs before changing this

            [output]
            folder = /srv/reports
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
        (AccessFiles[0], "key-value", "how the server itself gets into AWS: to replace before the secrets there", $"""
            [default]
            aws_access_key_id = {"AK" + "IA"}DEMOREKEYNOTREAL
            aws_secret_access_key = Demo-Aws-Key-29-that-is-valid-nowhere
            """),
        (AccessFiles[1], "key-value", "how the server itself gets into Azure: to replace before the secrets there", """
            AZURE_TENANT_ID=00000000-0000-0000-0000-000000000000
            AZURE_CLIENT_ID=00000000-0000-0000-0000-000000000000
            AZURE_CLIENT_SECRET=Demo-Azure-App-36!
            """),
        ("notes/server-notes.txt", "text", "a password someone wrote down", """
            Reminder for the holidays:
            the VPN router is at vpn01.example.test
            admin password: Demo-Router-58!
            """),
    ];
}
