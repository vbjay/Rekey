using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using CredRemediation.Store;
using CredRemediation.Tool;

namespace CredRemediation.Tests;

[SupportedOSPlatform("windows")]
public class FolderAccessTests
{
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);

    /// <summary>Like a folder made under C:\: every local account gets in.</summary>
    private static void OpenUp(string dir)
    {
        var a = new DirectoryInfo(dir).GetAccessControl();
        a.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.Modify, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(a);
    }

    private static void Setup_(string dir) => Setup.Run(new Setup.Options(dir, StoreProvider.Sqlite, null, ["localhost"], 8443, "local", [], false));

    [Fact]
    public void Setup_locks_everything_even_where_new_folders_are_open_to_all()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var parent = new TempDir();
        OpenUp(parent.Path);
        var dir = parent.File("deploy");
        Setup_(dir);
        Assert.NotEmpty(FolderAccess.OpenTo(parent.Path));
        Assert.All(Directory.EnumerateFileSystemEntries(dir, "*", SearchOption.AllDirectories).Append(dir), p => Assert.Empty(FolderAccess.OpenTo(p)));
        File.AppendAllText(new Deployment(dir).Tokens, " "); // still usable by the person who ran it
    }

    [Fact]
    public void Protect_locks_an_older_deployment_including_files_with_their_own_permissions()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var parent = new TempDir();
        var d = new Deployment(parent.File("deploy"));
        Setup_(d.Dir);
        OpenUp(d.Secrets);
        var key = new FileInfo(d.Secret("db_key"));
        var a = key.GetAccessControl();
        a.AddAccessRule(new FileSystemAccessRule(Users, FileSystemRights.Read, AccessControlType.Allow));
        key.SetAccessControl(a);
        Assert.NotEmpty(Setup.OpenFolders(d));

        Assert.Equal(0, Setup.Protect(d.Dir, ["NT AUTHORITY\\LOCAL SERVICE"]));
        Assert.Empty(Setup.OpenFolders(d));
        var who = new FileInfo(key.FullName).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Select(r => r.IdentityReference).ToHashSet();
        Assert.Equal(4, who.Count); // me, Administrators, SYSTEM and the one named
        Assert.Contains(new SecurityIdentifier(WellKnownSidType.LocalServiceSid, null), who);
        Assert.Throws<ArgumentException>(() => Setup.Protect(d.Dir, ["no-such-account-here"]));
    }

    [Fact]
    public void A_folder_that_holds_other_things_keeps_its_own_permissions()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var dir = new TempDir();
        OpenUp(dir.Path);
        File.WriteAllText(dir.File("someone-elses.txt"), "");
        Setup_(dir.Path);
        Assert.NotEmpty(FolderAccess.OpenTo(dir.File("someone-elses.txt")));
        Assert.Empty(Setup.OpenFolders(new Deployment(dir.Path)));
    }
}
