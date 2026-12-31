using System.Text.RegularExpressions;
using Rekey.Core.Detection;
using Rekey.Core.Models;

namespace Rekey.Core.Analyzers;

/// <summary>Programs that take a password on the command line, and how. Group "v" is the value; <see cref="Value"/> reads one with or without quotes.</summary>
internal static partial class CommandLines
{
    /// <param name="Command">Finds the program's name; group "args" is the rest of the line.</param>
    internal sealed record Tool(string Name, Regex Command, Regex Password, Regex? User = null, Regex? Host = null, string? Service = null);

    public static readonly Tool[] Tools =
    [
        new("sqlcmd", SqlcmdCommand, SqlcmdPassword, SqlcmdUser, SqlcmdHost, Services.SqlServer),
        new("mysql", MysqlCommand, MysqlPassword, MysqlUser, MysqlHost, Services.MySql),
        new("net use", NetUseCommand, NetUsePassword, NetUseUser, NetUseHost),
        new("net user", NetUserCommand, NetUserPassword, NetUserUser, null),
        new("cmdkey", CmdkeyCommand, CmdkeyPassword, CmdkeyUser, CmdkeyHost),
        new("schtasks", SchtasksCommand, SchtasksPassword, SchtasksUser, SchtasksHost),
        new("sc", ScCommand, ScPassword, ScUser, null),
        new("psexec", PsexecCommand, PsexecPassword, PsexecUser, PsexecHost),
        new("wmic", WmicCommand, WmicPassword, WmicUser, WmicHost),
        new("curl", CurlCommand, CurlPassword, CurlUser, CurlHost),
        new("wget", WgetCommand, WgetPassword, WgetUser, WgetHost),
        new("plink", PlinkCommand, PlinkPassword, PlinkUser, PlinkHost, Services.Ssh),
        new("sshpass", SshpassCommand, SshpassPassword, SshpassUser, SshpassHost, Services.Ssh),
        new("az login", AzLoginCommand, LoginPassword, LoginUser, null),
        new("aws configure", AwsConfigureCommand, AwsConfigurePassword),
        new("login", LoginCommand, LoginPassword, LoginUser, null),
        new("redis-cli", RedisCliCommand, RedisCliPassword, RedisCliUser, RedisCliHost, Services.Redis),
        new("ldapsearch", LdapsearchCommand, LdapsearchPassword, LdapsearchUser, LdapsearchHost, Services.Ldap),
        new("smbclient", SmbclientCommand, SmbclientPassword, SmbclientUser, SmbclientHost),
        new("appcmd", AppcmdCommand, AppcmdPassword, AppcmdUser, null),
        new("msdeploy", MsdeployCommand, MsdeployPassword, MsdeployUser, MsdeployHost),
        new("dsadd", DsaddCommand, DsaddPassword, DsaddUser, null),
        new("keytool", KeytoolCommand, KeytoolPassword, null, null),
        new("signtool", SigntoolCommand, SigntoolPassword, null, null),
        new("certutil", CertutilCommand, CertutilPassword, null, null),
        new("openssl", OpensslCommand, OpensslPassword, null, null),
    ];

    private const RegexOptions Options = RegexOptions.CultureInvariant;
    private const string Before = @"(?<![\w-])(?:";
    private const string Arguments = @")(?<args>[ \t""'][^\r\n]{1,4000})";
    private const string Value = """(?:"(?<v>[^"\r\n]{1,300})"|'(?<v>[^'\r\n]{1,300})'|(?<v>[^\s"';|&]{1,300}))""";

    [GeneratedRegex(Before + @"(?:sqlcmd|osql|isql|bcp)(?:\.exe)?|:connect" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SqlcmdCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)[-/]P\s*" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex SqlcmdPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)[-/]U\s*" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex SqlcmdUser { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)[-/]S\s*" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex SqlcmdHost { get; }

    [GeneratedRegex(Before + @"(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump)(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex MysqlCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)(?:-p(?=\S)|--password=)" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex MysqlPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)(?:-u\s*|--user[= ])" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex MysqlUser { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)(?:-h\s*|--host[= ])" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex MysqlHost { get; }

    [GeneratedRegex(Before + @"net(?:\.exe)?\s+use" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUseCommand { get; }
    [GeneratedRegex("(?:" + @"(?:\\\\[^\s""']+""?|/user:\S+)\s+(?![/*])" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUsePassword { get; }
    [GeneratedRegex("(?:" + "/u(?:ser)?:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUseUser { get; }
    [GeneratedRegex(@"\\\\(?<v>[^\\\s""']+)", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUseHost { get; }

    [GeneratedRegex(Before + @"net(?:\.exe)?\s+user" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUserCommand { get; }
    [GeneratedRegex("(?:" + @"^\s*(?:""[^""]+""|[^\s/""]+)\s+(?![/*])" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUserPassword { get; }
    [GeneratedRegex("(?:" + @"^\s*(?!/)" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex NetUserUser { get; }

    [GeneratedRegex(Before + @"cmdkey(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CmdkeyCommand { get; }
    [GeneratedRegex("(?:" + "/p(?:ass)?:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CmdkeyPassword { get; }
    [GeneratedRegex("(?:" + "/user:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CmdkeyUser { get; }
    [GeneratedRegex("(?:" + "/(?:add|generic):" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CmdkeyHost { get; }

    [GeneratedRegex(Before + @"schtasks(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SchtasksCommand { get; }
    [GeneratedRegex("(?:" + @"/rp\s+(?!\*)" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SchtasksPassword { get; }
    [GeneratedRegex("(?:" + @"/ru\s+" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SchtasksUser { get; }
    [GeneratedRegex("(?:" + @"/s\s+" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SchtasksHost { get; }

    [GeneratedRegex(Before + @"sc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:config|create)" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex ScCommand { get; }
    [GeneratedRegex("(?:" + @"\bpassword=\s*" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex ScPassword { get; }
    [GeneratedRegex("(?:" + @"\bobj=\s*" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex ScUser { get; }

    [GeneratedRegex(Before + @"psexec(?:64)?(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex PsexecCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)[-/]p\s+" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex PsexecPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)[-/]u\s+" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex PsexecUser { get; }
    [GeneratedRegex(@"\\\\(?<v>[^\\\s""']+)", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex PsexecHost { get; }

    [GeneratedRegex(Before + @"wmic(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex WmicCommand { get; }
    [GeneratedRegex("(?:" + "/password:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex WmicPassword { get; }
    [GeneratedRegex("(?:" + "/user:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex WmicUser { get; }
    [GeneratedRegex("(?:" + "/node:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex WmicHost { get; }

    [GeneratedRegex(Before + @"(?:curl|wget)(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CurlCommand { get; }
    [GeneratedRegex(@"(?<=\s)(?:-u\s*|--user[= ]|--proxy-user[= ])[""']?[^\s:""']{1,100}:(?<v>[^\s""']{1,300})", Options, SecretPatterns.Limit)] private static partial Regex CurlPassword { get; }
    [GeneratedRegex(@"(?<=\s)(?:-u\s*|--user[= ]|--proxy-user[= ])[""']?(?<v>[^\s:""']{1,100})", Options, SecretPatterns.Limit)] private static partial Regex CurlUser { get; }
    [GeneratedRegex(@"\w+://(?<v>[^/\s""':?]+)", Options, SecretPatterns.Limit)] private static partial Regex CurlHost { get; }

    [GeneratedRegex(Before + @"wget(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex WgetCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)--(?:http-|ftp-)?password[= ]" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex WgetPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)--(?:http-|ftp-)?user[= ]" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex WgetUser { get; }
    [GeneratedRegex(@"\w+://(?<v>[^/\s""':?]+)", Options, SecretPatterns.Limit)] private static partial Regex WgetHost { get; }

    [GeneratedRegex(Before + @"(?:plink|pscp|psftp|putty)(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex PlinkCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-pw\s+" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex PlinkPassword { get; }
    [GeneratedRegex(@"(?:(?<=\s)-l\s+(?<v>[^\s""']+)|(?<v>[\w.-]+)@)", Options, SecretPatterns.Limit)] private static partial Regex PlinkUser { get; }
    [GeneratedRegex(@"@(?<v>[\w.-]+)", Options, SecretPatterns.Limit)] private static partial Regex PlinkHost { get; }

    [GeneratedRegex(Before + "sshpass" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SshpassCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-p\s*" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex SshpassPassword { get; }
    [GeneratedRegex(@"(?<v>[\w.-]+)@[\w.-]+", Options, SecretPatterns.Limit)] private static partial Regex SshpassUser { get; }
    [GeneratedRegex(@"@(?<v>[\w.-]+)", Options, SecretPatterns.Limit)] private static partial Regex SshpassHost { get; }

    [GeneratedRegex(Before + @"(?:docker|podman|helm\s+registry|oc|argocd|skopeo)(?:\.exe)?\s+login" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex LoginCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)(?:-p\s*|--password[= ])" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex LoginPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)(?:-u\s*|--username[= ])" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex LoginUser { get; }

    [GeneratedRegex(Before + @"az(?:\.cmd|\.exe)?\s+login" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex AzLoginCommand { get; }
    [GeneratedRegex(Before + @"aws(?:\.exe)?\s+configure\s+set" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex AwsConfigureCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)aws_(?:secret_access_key|session_token)\s+" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex AwsConfigurePassword { get; }

    [GeneratedRegex(Before + @"redis-cli(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex RedisCliCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)(?:-a\s+|--pass\s+)" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex RedisCliPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)--user\s+" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex RedisCliUser { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-h\s+" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex RedisCliHost { get; }

    [GeneratedRegex(Before + "ldap(?:search|modify|add|delete|passwd)" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex LdapsearchCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-w\s*" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex LdapsearchPassword { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-D\s*" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex LdapsearchUser { get; }
    [GeneratedRegex(@"ldaps?://(?<v>[^/\s""':]+)", Options, SecretPatterns.Limit)] private static partial Regex LdapsearchHost { get; }

    [GeneratedRegex(Before + "smbclient|mount\\.cifs" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SmbclientCommand { get; }
    [GeneratedRegex(@"(?<=\s)-U\s*[""']?[^\s%""']+%(?<v>[^\s""']+)", Options, SecretPatterns.Limit)] private static partial Regex SmbclientPassword { get; }
    [GeneratedRegex(@"(?<=\s)-U\s*[""']?(?<v>[^\s%""']+)", Options, SecretPatterns.Limit)] private static partial Regex SmbclientUser { get; }
    [GeneratedRegex(@"//(?<v>[^/\s""']+)", Options, SecretPatterns.Limit)] private static partial Regex SmbclientHost { get; }

    [GeneratedRegex(Before + @"appcmd(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex AppcmdCommand { get; }
    [GeneratedRegex("(?:" + @"processModel\.password:|virtualDirectoryDefaults\.password:|(?<=\s)/password:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex AppcmdPassword { get; }
    [GeneratedRegex("(?:" + @"processModel\.userName:|(?<=\s)/username:" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex AppcmdUser { get; }

    [GeneratedRegex(Before + @"msdeploy(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex MsdeployCommand { get; }
    [GeneratedRegex(@"(?<=[,\s""])password=(?<v>[^,\s""']+)", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex MsdeployPassword { get; }
    [GeneratedRegex(@"(?<=[,\s""])userName=(?<v>[^,\s""']+)", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex MsdeployUser { get; }
    [GeneratedRegex(@"computerName=[""']?(?:https?://)?(?<v>[^,/:\s""']+)", Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex MsdeployHost { get; }

    [GeneratedRegex(Before + @"ds(?:add|mod)(?:\.exe)?\s+user" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex DsaddCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-pwd\s+(?!\*)" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex DsaddPassword { get; }
    [GeneratedRegex("(?:" + @"^\s*" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex DsaddUser { get; }

    [GeneratedRegex(Before + "keytool|jarsigner" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex KeytoolCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-(?:storepass|keypass)\s+" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex KeytoolPassword { get; }

    [GeneratedRegex(Before + @"signtool(?:\.exe)?\s+sign" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SigntoolCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)/p\s+" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex SigntoolPassword { get; }

    [GeneratedRegex(Before + @"certutil(?:\.exe)?" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CertutilCommand { get; }
    [GeneratedRegex("(?:" + @"(?<=\s)-p\s+" + ")" + Value, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex CertutilPassword { get; }

    [GeneratedRegex(Before + "openssl" + Arguments, Options | RegexOptions.IgnoreCase, SecretPatterns.Limit)] private static partial Regex OpensslCommand { get; }
    [GeneratedRegex("(?:" + @"\bpass:" + ")" + Value, Options, SecretPatterns.Limit)] private static partial Regex OpensslPassword { get; }
}
