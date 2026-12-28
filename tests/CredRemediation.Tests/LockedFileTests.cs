using CredRemediation.Store;

namespace CredRemediation.Tests;

public class LockedFileTests
{
    private const string Key = "unlock-key-for-tests-0123456789-0123456789";

    private static (string Db, string Password, string KeyFile) Files(TempDir dir)
    {
        File.WriteAllText(dir.File("db_key.txt"), "database-key\n");
        File.WriteAllText(dir.File("key_password.txt"), "key-password");
        File.WriteAllText(dir.File("unlock.key"), Key + "\n");
        return (dir.File("db_key.txt"), dir.File("key_password.txt"), dir.File("unlock.key"));
    }

    [Fact]
    public void Locked_files_open_only_with_the_unlock_key()
    {
        using var dir = new TempDir();
        var (db, password, key) = Files(dir);
        Assert.Equal((0, false), LockedFile.Lock([db, password], first: false, key)); // a key nobody said is kept
        Assert.Equal("database-key", LockedFile.Read(db, dir.File("missing")));

        Assert.Equal((2, true), LockedFile.Lock([db, password], first: true, key));
        Assert.DoesNotContain("database-key", File.ReadAllText(db));
        Assert.Equal(("database-key", "key-password"), (LockedFile.Read(db, key), LockedFile.Read(password, key)));
        Assert.Equal((0, true), LockedFile.Lock([db, password], first: false, key));

        Assert.Contains("docker-up.sh", Assert.Throws<InvalidOperationException>(() => LockedFile.Read(db, dir.File("missing"))).Message);
        File.WriteAllText(dir.File("other"), Key.Replace('u', 'x'));
        Assert.Throws<InvalidOperationException>(() => LockedFile.Read(db, dir.File("other")));
        File.Copy(db, password, overwrite: true); // one in the other's place
        Assert.Throws<InvalidOperationException>(() => LockedFile.Read(password, key));
    }

    [Fact]
    public void A_replaced_file_is_locked_again_but_never_with_another_key()
    {
        using var dir = new TempDir();
        var (db, password, key) = Files(dir);
        LockedFile.Lock([db, password], first: true, key);
        File.WriteAllText(db, "a-new-database-key");
        File.WriteAllText(dir.File("other"), Key.Replace('u', 'x'));
        Assert.Throws<InvalidOperationException>(() => LockedFile.Lock([db, password], first: true, dir.File("other")));
        Assert.False(LockedFile.IsLocked(db));
        Assert.Equal((1, true), LockedFile.Lock([db, password], first: false, key));
        Assert.Equal("a-new-database-key", LockedFile.Read(db, key));
    }
}
