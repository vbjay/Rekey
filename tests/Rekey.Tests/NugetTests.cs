using System.Net;
using System.Net.Sockets;
using System.Text;
using Rekey.Tool;

namespace Rekey.Tests;

public class NugetTests
{
    private static NugetFeeds Read(string xml) => NugetFeeds.Read(new MemoryStream(Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(xml)).ToArray()));

    [Fact]
    public void Only_feeds_are_taken_from_a_config()
    {
        var feeds = Read("""
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <packageSources>
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
                <add key="Acme Feed" value="https://builder:Made-Up-Url-1@nuget.acme.test:8443/v3/index.json?key=Made-Up-Query-2" />
                <add key="Old" value="https://old.acme.test/index.json" />
                <add key="Plain" value="http://plain.acme.test/index.json" />
                <add key="Local" value="C:\packages" />
              </packageSources>
              <disabledPackageSources><add key="Old" value="true" /></disabledPackageSources>
              <packageSourceCredentials><Acme_x0020_Feed><add key="Username" value="builder" /><add key="ClearTextPassword" value="Made-Up-Password-3" /></Acme_x0020_Feed></packageSourceCredentials>
              <apikeys><add key="https://nuget.acme.test" value="Made-Up-Key-4" /></apikeys>
              <config><add key="http_proxy.password" value="Made-Up-Proxy-5" /></config>
              <packageSourceMapping>
                <packageSource key="Acme Feed"><package pattern="Acme.*" /></packageSource>
                <packageSource key="Old"><package pattern="*" /></packageSource>
              </packageSourceMapping>
            </configuration>
            """);

        Assert.Equal("api.nuget.org,nuget.acme.test:8443", feeds.Hosts);
        Assert.Contains("""<add key="Acme_Feed" value="https://nuget.acme.test:8443/v3/index.json" />""", feeds.Config);
        Assert.Contains("""<package pattern="Acme.*" />""", feeds.Config); // or a package of theirs could come from another feed
        Assert.Contains("<clear />", feeds.Config);
        Assert.Contains(NugetFeeds.Mark, feeds.Config);
        foreach (var secret in new[] { "Made-Up", "builder", "Credentials", "old.acme", "plain.acme", "packages\"" }) Assert.DoesNotContain(secret, feeds.Config);
        Assert.DoesNotContain(feeds.Notes, n => n.Contains("Made-Up"));
        Assert.Contains(feeds.Notes, n => n.Contains("needs a login") && n.EndsWith("NuGetPackageSourceCredentials_Acme_Feed"));
        Assert.Equal(5, feeds.Notes.Count); // turned off, not https, a folder, the address's login, the login
    }

    [Theory]
    [InlineData("not xml")]
    [InlineData("<configuration><packageSources /></configuration>")]
    [InlineData("""<!DOCTYPE x [<!ENTITY a "b">]><configuration>&a;</configuration>""")]
    public void A_file_without_feeds_is_refused(string xml) => Assert.Throws<InvalidDataException>(() => Read(xml));

    [Fact]
    public void Logins_become_the_variables_that_NuGet_reads()
    {
        var logins = NugetFeeds.Logins("Acme_Feed=Username=u;Password=a=b\n\nnonsense\n");
        Assert.Equal("Username=u;Password=a=b", Assert.Single(logins).Value);
        Assert.Equal("NuGetPackageSourceCredentials_Acme_Feed", logins.Single().Key);
    }

    [Fact]
    public void Packages_of_a_project_are_read_without_evaluating_it()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("a.csproj"), """
            <Project><ItemGroup><PackageReference Include="Acme.One" Version="1.0.0" /><PackageReference Include="Acme.Two"><Version>2.0.0</Version></PackageReference>
            <PackageReference Include="Acme.Var" Version="$(V)" /><PackageReference Include="Acme.None" /></ItemGroup></Project>
            """);
        Assert.Equal([("Acme.One", "1.0.0"), ("Acme.Two", "2.0.0")], AnalyzerBuilder.PackagesOf(dir.File("a.csproj"), dir.File("missing.csproj")));
    }
}
