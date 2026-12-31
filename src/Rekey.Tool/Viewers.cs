using Rekey.Store;

namespace Rekey.Tool;

/// <summary>Viewer configs (viewers/&lt;name&gt;.json) and their tokens: who may use the API. config/api-tokens.json has only the hashes.</summary>
internal static class Viewers
{
    /// <summary>The web viewer's own in Docker, where it runs beside the API; and the one for the desktop viewer.</summary>
    public const string Web = "web", Desktop = "desktop";
    /// <summary>For the configs that someone makes for others. The deployment's own two don't expire.</summary>
    public const int DefaultDays = 90;

    public static string FileOf(Deployment d, string name) => Path.Combine(d.Viewers, name + ".json");

    /// <summary>Makes the config, or brings its address up to date. It keeps its token as long as that is valid. Returns the file.</summary>
    public static string Ensure(Deployment d, string name, string url)
    {
        var (file, tokens) = (FileOf(d, name), UploadToken.Load(d.ApiTokens));
        var old = File.Exists(file) ? Read(file) : null;
        if (old is not null && UploadToken.Match(tokens, old.Token) is { ReadOnly: false, ExpiresAtUtc: null })
        {
            var now = old with { ApiUrl = url, CertificateSha256 = CertificateOf(d) };
            if (now != old) Write(d, file, now);
            return file;
        }
        foreach (var lost in tokens.Where(t => t.Name == name && t.RevokedAtUtc is null)) lost.RevokedAtUtc = DateTimeOffset.UtcNow;
        Write(d, file, New(d, name, url, tokens));
        return file;
    }

    /// <summary>'rekey viewer-config': one more, for another person or program, that can be revoked without the others noticing.</summary>
    /// <param name="days">After how many days it stops working. 0: never.</param>
    public static int Add(string dir, string name, string? outPath, bool readOnly = false, int days = DefaultDays)
    {
        if (days is < 0 or > 3650) throw new ArgumentException("--days must be from 0 (never expires) to 3650.");
        var d = Setup.Existing(dir);
        if (!GathererMaker.IsName(name)) throw new ArgumentException("Use letters, digits, - and _ for the name (at most 40).");
        var tokens = UploadToken.Load(d.ApiTokens);
        if (tokens.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && t.RevokedAtUtc is null && !t.IsExpired))
            throw new ArgumentException($"A live API token named '{name}' exists. Pick another --name, or 'rekey api-token revoke {name}' first.");
        var url = UrlOf(IntakeConfig.Load(d.IntakeConfig));
        DateTimeOffset? expires = days == 0 ? null : DateTimeOffset.UtcNow.AddDays(days);
        var about = $"It opens every finding{(readOnly ? ", but can't change anything" : "")}: keep it as private as a password. It {(expires is { } e ? $"works until {e:yyyy-MM-dd}" : "never expires")}. Revoke it with 'rekey api-token revoke {name}'.";
        if (outPath == "-") // for another place than the deployment, where nothing should be lying around unlocked
        {
            var config = New(d, name, url, tokens, readOnly, expires);
            Console.WriteLine(config.ToJson());
            Console.Error.WriteLine(about);
            return 0;
        }
        if (outPath is null && LockedFile.IsLocked(d.Tokens))
            throw new ArgumentException($"The keys here are locked, so this doesn't leave one that isn't. Save it where the viewer is: docker compose exec -T intake rekey viewer-config --name {name} --out - > {name}.json");
        var file = Path.GetFullPath(outPath ?? FileOf(d, name));
        if (outPath is not null && File.Exists(file)) throw new ArgumentException($"{file} already exists; not overwriting it.");
        Write(d, file, New(d, name, url, tokens, readOnly, expires));
        if (outPath is not null && OperatingSystem.IsWindows()) FolderAccess.LockFile(file);
        Console.WriteLine($"Wrote {file}");
        Console.WriteLine($"  For a viewer on this computer: rekey-desktop --config {file}");
        Console.WriteLine("  " + about);
        return 0;
    }

    /// <summary>The API as programs on this computer reach it.</summary>
    public static string UrlOf(IntakeConfig cfg) => $"https://127.0.0.1:{cfg.ApiLocalPort ?? cfg.ApiPortInUse}";

    private static string CertificateOf(Deployment d) => File.ReadAllText(d.ApiCertificateHash).Trim();

    private static ViewerConfig New(Deployment d, string name, string url, List<UploadToken> tokens, bool readOnly = false, DateTimeOffset? expires = null)
    {
        var token = ViewerConfig.NewToken();
        tokens.Add(new UploadToken { Name = name, Sha256 = UploadToken.Hash(token), ReadOnly = readOnly, ExpiresAtUtc = expires });
        UploadToken.Save(d.ApiTokens, tokens);
        return new ViewerConfig { Name = name, ApiUrl = url, CertificateSha256 = CertificateOf(d), Token = token };
    }

    private static ViewerConfig? Read(string file)
    {
        try { return System.Text.Json.JsonSerializer.Deserialize<ViewerConfig>(LockedFile.Read(file), IntakeConfig.Json); }
        catch (System.Text.Json.JsonException) { return null; }
    }

    private static void Write(Deployment d, string file, ViewerConfig c)
    {
        Setup.PrivateFolder(d.Viewers);
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var w = new StreamWriter(file + ".new", options)) w.WriteLine(c.ToJson());
        File.Move(file + ".new", file, overwrite: true);
    }
}
