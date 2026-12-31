using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Rekey.Core.Gathering;
using Rekey.Core.Models;
using Rekey.Store;

namespace Rekey.Tests;

/// <summary>Runs the generated scripts on real files. Each run starts a program, so the tests are in several classes: those run beside each other.</summary>
public abstract class RemediationRun
{
    protected static readonly string? Python = OperatingSystem.IsWindows() ? ToolFinder.Find("python.exe") : ToolFinder.Find("python3");

    public static TheoryData<bool> Kinds()
    {
        var d = new TheoryData<bool>();
        if (OperatingSystem.IsWindows() || ToolFinder.Find("pwsh") is not null) d.Add(false);
        if (Python is not null) d.Add(true);
        return d;
    }

    protected static async Task<GatherBundle> Scan(string dir) =>
        await new ConfigScanner(TestHelpers.Analyzers()).ScanAsync(new ScanOptions { Roots = [dir], ResolveDns = false, MachineNameOverride = Environment.MachineName });

    // Every secret is old-something. A * says how a value with quotes and the like ends up there: written, or left to a person when quoting isn't certain.
    protected static readonly (string File, string Text)[] AnyFiles =
    [
        (".env", "DB_HOST=db1\nDB_USER=u\nDB_PASSWORD=old-Env-11\nAPI_PASSWORD='old-Env-12' # old\nREDIS_URL=redis://:old-Env-13@cache:6379/0\n"),
        ("php.ini", "[mail]\nsmtp_password = \"old-Ini-21\"\n[db]\npassword = old-Ini-22\n[other]\npassword:old-Ini-23 ; keep this comment\n[api_password]\nold-Ini-24\n"),
        ("deploy.yaml", "app:\n  password: old-Yaml-31\n  other:\n    apiPassword: 'old-Yaml-32'\n    dbPassword: \"old-Yaml-33\"\nservices:\n  db:\n    environment:\n      - POSTGRES_PASSWORD=old-Yaml-34\n"),
        ("secret.yaml", "apiVersion: v1\nkind: Secret\ndata:\n  password: b2xkLUs4cy0zNQ==\n"),
        ("tomcat-users.xml", "<tomcat-users>\n  <user username=\"a\"\n        password=\"old-Xml-41\" />\n</tomcat-users>\n"),
        ("other.xml", "<x>\n  <setting password=\"old-Xml-42&amp;b\" />\n</x>\n"),
        ("other.json", "{\n  \"service\": { \"password\": \"old-Json-51\" }\n}\n"),
        ("run.sh", "#!/bin/sh\nmysqldump --user=b --password=old-Sh-61 --host=db1 blog\ncurl --user 'up:old-Sh-62' https://files.example.test/\nPASSWORD=\"old-Sh-63\"\n"),
        ("run.ps1", "$password = 'old-Ps-71'\r\nnet use Z: \\\\files1\\share old-Ps-72 /user:CORP\\svc\r\n"),
        ("run.bat", "sqlcmd -S sql1 -U sa -P old-Bat-81\r\n"),
        ("logins.sql", "CREATE LOGIN r WITH PASSWORD = 'old-Sql-91';\n"),
        ("wp-config.php", "<?php\ndefine('DB_USER', 'w');\ndefine('DB_PASSWORD', 'old-Php-01');\ndefine('DB_HOST', 'h');\n"),
        (".netrc", "machine git.example.test\n  login d\n  password old-Net-02\n"),
        (".docker/config.json", "{ \"auths\": {\n  \"registry.example.test\": {\n    \"auth\": \"Y2k6b2xkLURvY2stMDM=\"\n  } } }\n"),
        ("notes.txt", "admin password: old-Note-04\n"),
    ];

    protected static readonly (string Name, string Old)[] InBase64 = [("secret.yaml", "old-K8s-35"), (".docker/config.json", "ci:old-Dock-03")];

    protected Dictionary<string, string> _environment = [];

    protected bool _utf8Console;

    protected (int Code, string Output) Run(RemediationScript s, string dir, bool apply, bool shell, params string[] more)
    {
        var file = Path.Combine(dir, s.FileName);
        Directory.CreateDirectory(dir);
        File.WriteAllText(file, s.Content);
        Assert.All(s.Content, c => Assert.True(c < 127));
        ProcessStartInfo psi;
        if (shell)
        {
            // The part that sh hands to Python.
            var program = Regex.Match(s.Content, @"<<'REKEY_END'\n([\s\S]*)\nREKEY_END\n").Groups[1].Value;
            File.WriteAllText(file + ".py", program);
            psi = new(Python!) { ArgumentList = { "-I", file + ".py" }, Environment = { ["REKEY_SCRIPT"] = file, ["PYTHONIOENCODING"] = "utf-8" } };
            if (apply) psi.ArgumentList.Add("--apply");
        }
        else
        {
            psi = new(OperatingSystem.IsWindows() ? "powershell.exe" : "pwsh") { ArgumentList = { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass" } };
            if (_utf8Console) psi.ArgumentList.Add("-Command");
            else psi.ArgumentList.Add("-File");
            psi.ArgumentList.Add(_utf8Console ? $"[Console]::InputEncoding = [Text.Encoding]::UTF8; & '{file}' {(apply ? "-Apply" : "")}; exit $LASTEXITCODE" : file);
            if (apply && !_utf8Console) psi.ArgumentList.Add("-Apply");
        }
        foreach (var m in more) psi.ArgumentList.Add(m);
        foreach (var (k, v) in _environment) psi.Environment[k] = v;
        psi.RedirectStandardOutput = psi.RedirectStandardError = psi.RedirectStandardInput = true;
        psi.CreateNoWindow = true; // a console of its own: programs that share one also share its encoding
        using var p = Process.Start(psi)!;
        p.StandardInput.Close();
        var (o, e) = (p.StandardOutput.ReadToEndAsync(), p.StandardError.ReadToEndAsync());
        Assert.True(p.WaitForExit(120_000));
        return (p.ExitCode, o.Result + e.Result);
    }
}
