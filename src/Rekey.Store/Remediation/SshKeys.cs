using System.Text.RegularExpressions;

namespace Rekey.Store;

/// <summary>
/// How to replace an SSH key. No script does it: the new key has to be let in on other computers before the old one goes, and only a person knows which.
/// The scripts show these lines on the host, where a line that starts with spaces is a command to copy and {key.new} is the key's file name with .new behind it.
/// </summary>
internal static partial class SshKeys
{
    internal const string UserStep = "It is an SSH key. Make a new pair beside it, let that in everywhere the old one is trusted, try it, and only then take the old one out. The script for this host shows the commands.";
    internal const string HostStep = "It is the key that this SSH server proves its name with. Make a new one, restart the SSH server, and have the computers that connect to it learn the new one. The script for this host shows the commands.";

    /// <summary>Told by its name or folder. Null for other private keys, such as a certificate's, and for PuTTY's own format.</summary>
    internal static string? StepFor(string path)
    {
        var cut = path.LastIndexOfAny(['/', '\\']);
        var (folder, name) = (path[..Math.Max(cut, 0)], path[(cut + 1)..]);
        if (name.EndsWith(".ppk", StringComparison.OrdinalIgnoreCase)) return null;
        return HostKeyName().IsMatch(name) ? HostStep : SshFolder().IsMatch(folder) || KeyName().IsMatch(name) ? UserStep : null;
    }

    /// <param name="use">Where the key gets in, as far as Rekey knows.</param>
    internal static IReadOnlyList<string> Commands(string step, bool windows, SshKeyUse? use = null) => (step, windows) switch
    {
        (UserStep, false) => User(use, "cat ~/.ssh/config ~/.ssh/known_hosts",
            "ssh-copy-id -f -i {key.new.pub} -o IdentityFile={key} USER@SERVER",
            "mv {key} {key.old} && mv {key.new} {key} && mv {key.new.pub} {key.pub}",
            "rm {key.old}"),
        (UserStep, true) => User(use, "Get-Content ~/.ssh/config, ~/.ssh/known_hosts",
            "$new = Get-Content -LiteralPath {key.new.pub}; ssh -i {key} USER@SERVER \"echo '$new' >> .ssh/authorized_keys\"",
            "Move-Item -LiteralPath {key} {key.old}; Move-Item -LiteralPath {key.new} {key}; Move-Item -LiteralPath {key.new.pub} {key.pub} -Force",
            "Remove-Item -LiteralPath {key.old}"),
        (HostStep, false) => Host("mv {key} {key.old} && ssh-keygen -A", "sshd -t && { systemctl restart ssh || systemctl restart sshd; }", "rm {key.old}"),
        (HostStep, true) => Host("Move-Item -LiteralPath {key} {key.old}; ssh-keygen -A", "Restart-Service sshd", "Remove-Item -LiteralPath {key.old}"),
        _ => [],
    };

    private const string Target = "USER@SERVER";

    /// <summary>A command for each account that is known, and as it is for the others.</summary>
    private static IEnumerable<string> ForEach(SshKeyUse? use, string command) =>
        (use?.Trusted.Select(t => t.Login).OfType<string>().Distinct().Take(50) ?? []).Append(Target).Select(login => "    " + command.Replace(Target, login, StringComparison.Ordinal));

    /// <summary>The names in it come from scanned computers: one line, and no braces that the script would fill in.</summary>
    private static IEnumerable<string> Known(SshKeyUse? use) => use is null || use.Checked == 0 ? []
        : use.Trusted.Count == 0 ? [$"   None of the {use.Checked} computer(s) that Rekey checked trusts it."]
        : [$"   Rekey found it trusted here. Of the scanned computers these are all; others and Git servers it doesn't know:", .. use.Trusted.Take(50).Select(t => "   - " + Core.PlainText.OneLine(t.Text).Replace('{', '(').Replace('}', ')'))];

    private static string[] User(SshKeyUse? use, string known, string letIn, string swap, string delete) =>
    [
        "If someone may have used the old key already, do step 6 first. Connections that need it then fail until you are done.",
        "1. Make the new pair. Give it a passphrase, unless a program uses it with nobody there to type one:",
        "    ssh-keygen -t ed25519 -f {key.new}",
        "2. Find where the old one is trusted. The first shows its public key, to look for in authorized_keys files and on the key pages of Git servers. The second shows servers that this account connects to; names in known_hosts can be scrambled:",
        "    ssh-keygen -y -f {key}",
        "    " + known,
        .. Known(use),
        "3. Let the new one in on each of those servers, while the old one still works. On a Git server, paste {key.new.pub} on the key page instead:",
        .. ForEach(use, letIn),
        "4. Try it on each. Go on only when this gets in:",
        .. ForEach(use, "ssh -F none -o IdentitiesOnly=yes -o PasswordAuthentication=no -i {key.new} " + Target),
        "5. Put it in the old one's place, so that everything that uses this file has the new one:",
        "    " + swap,
        "6. Take the old one out on each server and key page. Until then it still gets in. Delete the line with this public key from .ssh/authorized_keys (the old key is called {key.old} after step 5):",
        "    ssh-keygen -y -f {key.old}",
        "7. When everything works, delete the old key. The next scan then sees that it was replaced, and Rekey says when a scanned computer still trusts the old one:",
        "    " + delete,
    ];

    private static string[] Host(string make, string restart, string delete) =>
    [
        "1. Keep this session open until you have connected again. Make the new key, as an administrator (ssh-keygen -A makes the ones that are missing):",
        "    " + make,
        "2. Restart the SSH server. Connections that are open stay:",
        "    " + restart,
        "3. Note the new fingerprint, to give to the people who connect:",
        "    ssh-keygen -lf {key.pub}",
        "4. On each computer that connects here, forget the old key, connect, and compare the fingerprint:",
        "    ssh-keygen -R SERVER",
        "5. When that works, delete the old key:",
        "    " + delete,
    ];

    [GeneratedRegex(@"^ssh_host_\w+_key$", RegexOptions.IgnoreCase)]
    private static partial Regex HostKeyName();

    [GeneratedRegex(@"[/\\]\.ssh$", RegexOptions.IgnoreCase)]
    private static partial Regex SshFolder();

    [GeneratedRegex(@"(^id_|[_.-])(rsa|dsa|ecdsa|ed25519)$", RegexOptions.IgnoreCase)]
    private static partial Regex KeyName();
}
