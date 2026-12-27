namespace CredRemediation.Tests;

/// <summary>
/// The files most tests scan. They are written from the text here, so tests know what is in them. The Samples folder is for trying things out:
/// change it as you like, <see cref="SampleFolderTests"/> compares findings with whatever it holds.
/// </summary>
internal static class TestFiles
{
    private static readonly Lazy<string> Written = new(() =>
    {
        var root = Directory.CreateTempSubdirectory("credrem-testfiles-").FullName;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => { try { Directory.Delete(root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { } };
        foreach (var (name, text) in All)
        {
            var path = Path.Combine(root, name);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
        }
        return root;
    });

    public static string Folder => Written.Value;

    // Every secret below is fake.
    private static (string Name, string Text)[] All =>
    [
        ("site1/web.config", """
            <?xml version="1.0" encoding="utf-8"?>
            <!-- Sample only: every secret below is fake. -->
            <configuration>
              <configSections>
                <section name="secureAppSettings" type="System.Configuration.NameValueSectionHandler" />
              </configSections>
              <connectionStrings>
                <add name="Main" providerName="System.Data.SqlClient"
                     connectionString="Data Source=10.20.30.40,1433;Initial Catalog=Orders;User ID=orders_app;Password=Fake-Passw0rd!1;" />
                <add name="Reporting" providerName="System.Data.SqlClient"
                     connectionString="Data Source=rpt01;Initial Catalog=Reports;Integrated Security=SSPI;" />
                <add name="CrmEntities" providerName="System.Data.EntityClient"
                     connectionString="metadata=res://*/Crm.csdl|res://*/Crm.ssdl|res://*/Crm.msl;provider=System.Data.SqlClient;provider connection string=&quot;data source=somesql;initial catalog=Crm;user id=crm_user;password=FakeCrmPass#22;MultipleActiveResultSets=True&quot;" />
                <add name="LocalCache" connectionString="Server=.;Database=Cache;User Id=cache_user;Password=FakeLocal$3;" />
              </connectionStrings>
              <appSettings file="secrets.config">
                <add key="PageSize" value="20" />
                <add key="StripeKey" value="sk_test_FAKEFAKEFAKEFAKE1234" />
                <add key="SmtpPassword" value="FakeSmtp!Pass" />
                <add key="TokenEndpoint" value="https://login.example.test/oauth2/token" />
                <add key="DeployToken" value="#{DeployToken}#" />
                <add key="ApiBaseUrl" value="https://api.example.test/" />
              </appSettings>
              <secureAppSettings configProtectionProvider="RsaProtectedConfigurationProvider">
                <EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Element" xmlns="http://www.w3.org/2001/04/xmlenc#">
                  <CipherData>
                    <CipherValue>RkFLRUNJUEhFUlRFWFRGT1JURVNUUw==</CipherValue>
                  </CipherData>
                </EncryptedData>
              </secureAppSettings>
              <system.web>
                <compilation debug="false" targetFramework="4.8" />
                <machineKey validationKey="A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F607182"
                            decryptionKey="0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A6978"
                            validation="HMACSHA256" decryption="AES" />
              </system.web>
              <system.net>
                <mailSettings>
                  <smtp from="noreply@example.test">
                    <network host="smtp.example.test" port="587" userName="mailer" password="FakeMailPw9" />
                  </smtp>
                </mailSettings>
              </system.net>
            </configuration>
            """),
        ("site1/secrets.config", """
            <?xml version="1.0" encoding="utf-8"?>
            <appSettings>
              <add key="PartnerApiKey" value="FAKE-partner-key-1234567890" />
            </appSettings>
            """),
        ("site2/web.config", """
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <connectionStrings configSource="config\connectionStrings.config" />
              <system.web>
                <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />
              </system.web>
            </configuration>
            """),
        ("site2/config/connectionStrings.config", """
            <?xml version="1.0" encoding="utf-8"?>
            <connectionStrings>
              <add name="Main" providerName="System.Data.SqlClient"
                   connectionString="Server=tcp:somesql.corp.example.test,1433;Database=Orders;User Id=orders_app;Password=Fake-Passw0rd!1-old;" />
            </connectionStrings>
            """),
        ("site3/appsettings.json", """
            {
              // Sample only: every secret below is fake.
              "Logging": { "LogLevel": { "Default": "Information" } },
              "AllowedHosts": "*",
              "ConnectionStrings": {
                "Default": "Server=somesql.corp.example.test;Database=Crm;User Id=crm_user;Password=FakeCrmPass#22;TrustServerCertificate=True",
                "Integrated": "Server=rpt01;Database=Reports;Trusted_Connection=True;"
              },
              "Jwt": {
                "Issuer": "https://app.example.test",
                "SigningKey": "fake-signing-key-0123456789abcdef"
              },
              "Smtp": {
                "Host": "smtp.example.test",
                "Port": 587,
                "User": "mailer",
                "Password": "FakeMailPw9"
              },
              "Aws": { "AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Region": "us-east-1" },
              "Mongo": { "Url": "mongodb://app:FakeMongo%21@mongo1.example.test:27017,mongo2.example.test/appdb" },
              "Kestrel": { "Certificates": { "Default": { "Path": "cert.pfx", "Password": "FakeCertPw" } } },
              "Placeholders": { "ApiKey": "${API_KEY}", "ClientSecret": "" },
            }
            """),
        ("site3/appsettings.Production.json", """
            {
              "ConnectionStrings": {
                "Default": "Server=10.20.30.41;Database=Crm;User Id=crm_user;Password=FakeProdCrm#9"
              },
              "Payments": { "Webhooks": [ "https://hooks.slack.com/services/TFAKE/BFAKE/FAKEFAKEFAKE" ] }
            }
            """),
        ("site3/node_modules/pkg/appsettings.json", """
            { "ApiKey": "should-be-skipped-1234567890" }
            """),
    ];
}
