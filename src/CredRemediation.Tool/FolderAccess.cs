using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace CredRemediation.Tool;

/// <summary>
/// Windows permissions for keys and secrets. A folder made under C:\ is readable and changeable by every local account until its inherited
/// permissions are cut off. Afterwards only the person running this, Administrators, SYSTEM and any named extra account get in.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class FolderAccess
{
    private const FileSystemRights Sensitive = FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete
        | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    public static SecurityIdentifier Account(string name)
    {
        try { return (SecurityIdentifier)new NTAccount(name).Translate(typeof(SecurityIdentifier)); }
        catch (IdentityNotMappedException) { throw new ArgumentException($"There is no Windows account named '{name}'."); }
    }

    /// <summary>Locks a folder and everything in it. Permissions set on single items inside are dropped, so they follow the folder.</summary>
    public static void LockFolder(string path, IEnumerable<SecurityIdentifier>? alsoAllow = null) => Explain(path, () =>
    {
        var acl = new DirectorySecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var who in Allowed(alsoAllow))
            acl.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(path).SetAccessControl(acl);

        // Never through a link: what it points at isn't ours.
        var all = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = false, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var item in new DirectoryInfo(path).EnumerateFileSystemInfos("*", all))
        {
            if (item is DirectoryInfo d) { var a = d.GetAccessControl(AccessControlSections.Access); if (Reset(a)) d.SetAccessControl(a); }
            else if (item is FileInfo f) { var a = f.GetAccessControl(AccessControlSections.Access); if (Reset(a)) f.SetAccessControl(a); }
        }
    });

    public static void LockFile(string path) => Explain(path, () =>
    {
        var acl = new FileSecurity();
        acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var who in Allowed(null)) acl.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
    });

    /// <summary>The wide groups (Everyone, Users, Authenticated Users...) that can read or change a file or folder. Empty when it is locked.</summary>
    public static IReadOnlyList<string> OpenTo(string path)
    {
        FileSystemSecurity acl = Directory.Exists(path) ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access) : new FileInfo(path).GetAccessControl(AccessControlSections.Access);
        return acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & Sensitive) != 0 && IsWide((SecurityIdentifier)r.IdentityReference))
            .Select(r => Name((SecurityIdentifier)r.IdentityReference)).Distinct().ToList();
    }

    private static bool Reset(FileSystemSecurity acl)
    {
        var own = acl.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        if (own.Count == 0 && !acl.AreAccessRulesProtected) return false;
        foreach (var r in own) acl.RemoveAccessRuleSpecific(r);
        acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
        return true;
    }

    private static IEnumerable<SecurityIdentifier> Allowed(IEnumerable<SecurityIdentifier>? extra) =>
        new[] { WindowsIdentity.GetCurrent().User!, new(WellKnownSidType.BuiltinAdministratorsSid, null), new(WellKnownSidType.LocalSystemSid, null) }.Concat(extra ?? []).Distinct();

    private static bool IsWide(SecurityIdentifier s) =>
        new[] { WellKnownSidType.WorldSid, WellKnownSidType.AuthenticatedUserSid, WellKnownSidType.BuiltinUsersSid, WellKnownSidType.InteractiveSid, WellKnownSidType.NetworkSid,
            WellKnownSidType.BuiltinGuestsSid, WellKnownSidType.AnonymousSid, WellKnownSidType.LocalSid }.Any(s.IsWellKnown)
        || s.IsWellKnown(WellKnownSidType.AccountDomainUsersSid) || s.IsWellKnown(WellKnownSidType.AccountDomainGuestsSid);

    private static string Name(SecurityIdentifier s)
    {
        try { return s.Translate(typeof(NTAccount)).Value; }
        catch (IdentityNotMappedException) { return s.Value; }
    }

    private static void Explain(string path, Action change)
    {
        try { change(); }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException)
        {
            throw new InvalidOperationException($"Windows did not allow changing who can open {path}. Run this again from a terminal opened with 'Run as administrator'.", ex);
        }
    }
}
