using CredRemediation.Store;

namespace CredRemediation.Tests;

public class DatabaseTargetTests(DeploymentFixture setup) : IClassFixture<DeploymentFixture>
{
    [Fact]
    public void Reads_the_setting_a_file_or_a_variable()
    {
        using var dir = new TempDir();
        File.WriteAllText(dir.File("db.txt"), "Host=db\n");
        var name = "CREDREM_TEST_" + Guid.NewGuid().ToString("N");
        Environment.SetEnvironmentVariable(name, "Host=env");
        try { Assert.Equal("Host=env", DatabaseTarget.Read("env:" + name)); }
        finally { Environment.SetEnvironmentVariable(name, null); }
        Assert.Equal("data/findings.db", DatabaseTarget.Read("data/findings.db"));
        Assert.Equal("Host=db", DatabaseTarget.Read("file:" + dir.File("db.txt")));
        Assert.Equal("Host=db", DatabaseTarget.Read("file:/run/secrets/db.txt", p => dir.File(Path.GetFileName(p))));
    }

    [Fact]
    public void A_missing_variable_stops_the_intake_and_the_viewers_too()
    {
        var config = Path.Combine(Path.GetDirectoryName(setup.Deployment.IntakeConfig)!, "variable.json");
        (setup.Config with { Database = "env:CREDREM_TEST_NOT_SET" }).Save(config);
        Assert.Contains("CREDREM_TEST_NOT_SET is not set", Assert.Throws<InvalidOperationException>(() => IntakeConfigHost.Resolve(config)).Message);
    }
}
