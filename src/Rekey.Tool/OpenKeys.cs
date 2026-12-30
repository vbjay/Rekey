using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// PostgreSQL, Seq and Vector can't open a locked file. The container 'open-keys' does it for them, into memory: a volume for each, which only that one reads.
/// It has the encryption keys of these files and no others, and no network.
/// </summary>
internal static class OpenKeys
{
    /// <summary>For whom, which file of the deployment, and its name in their volume.</summary>
    internal static readonly IReadOnlyList<(string For, string File, string Name)> Files =
    [
        ("db", "postgres/password.txt", "password.txt"),
        ("db", "postgres/" + DatabaseLogin.ApiPasswordFile, DatabaseLogin.ApiPasswordFile),
        ("db", "postgres/" + DatabaseLogin.PasswordFile, DatabaseLogin.PasswordFile),
        ("seq", "seq/admin_password.txt", "admin_password.txt"),
        ("logs", "seq/api_key.txt", "api_key.txt"),
    ];

    /// <summary>A file that isn't there is skipped: PostgreSQL or Seq is turned off.</summary>
    public static void Run(string secrets = "/run/secrets", string to = "/open", string? keyFile = null)
    {
        foreach (var (who, file, name) in Files)
        {
            var from = Path.Combine(secrets, file);
            if (!File.Exists(from)) continue;
            LockedFile.Write(Path.Combine(to, who, name), LockedFile.Read(from, keyFile));
            // PostgreSQL has a user of its own. No other container sees this volume.
            if (who == "db" && !OperatingSystem.IsWindows()) File.SetUnixFileMode(Path.Combine(to, who, name), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
        }
        Console.WriteLine("The keys for PostgreSQL, Seq and Vector are ready, in memory.");
    }
}
