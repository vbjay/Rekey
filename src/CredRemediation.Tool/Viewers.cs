using CredRemediation.Store;

namespace CredRemediation.Tool;

/// <summary>Viewer configs (viewers/&lt;name&gt;.json) and their tokens: who may use the API. config/api-tokens.json has only the hashes.</summary>
internal static class Viewers
{
    /// <summary>The web viewer's own in Docker, where it runs beside the API; and the one for the desktop viewer.</summary>
    public const string Web = "web", Desktop = "desktop";

    public static string FileOf(Deployment d, string name) => Path.Combine(d.Viewers, name + ".json");

    /// <summary>Makes the config, or brings its address up to date. It keeps its token as long as that is valid. Returns the file.</summary>
    public static string Ensure(Deployment d, string name, string url)
    {
        var (file, tokens) = (FileOf(d, name), UploadToken.Load(d.ApiTokens));
        var old = File.Exists(file) ? Read(file) : null;
        if (old is not null && UploadToken.Match(tokens, old.Token) is not null)
        {
            var now = old with { ApiUrl = url, CertificateSha256 = CertificateOf(d) };
            if (now != old) Write(d, file, now);
            return file;
        }
        foreach (var lost in tokens.Where(t => t.Name == name && t.RevokedAtUtc is null)) lost.RevokedAtUtc = DateTimeOffset.UtcNow;
        Make(d, name, url, file, tokens);
        return file;
    }

    /// <summary>'credrem viewer-config': one more, for another person or program, that can be revoked without the others noticing.</summary>
    public static int Add(string dir, string name, string? outPath)
    {
        var d = Setup.Existing(dir);
        if (!GathererMaker.IsName(name)) throw new ArgumentException("Use letters, digits, - and _ for the name (at most 40).");
        var tokens = UploadToken.Load(d.ApiTokens);
        if (tokens.Any(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase) && t.RevokedAtUtc is null))
            throw new ArgumentException($"A live API token named '{name}' exists. Pick another --name, or 'credrem api-token revoke {name}' first.");
        var file = Path.GetFullPath(outPath ?? FileOf(d, name));
        if (outPath is not null && File.Exists(file)) throw new ArgumentException($"{file} already exists; not overwriting it.");
        Make(d, name, UrlOf(IntakeConfig.Load(d.IntakeConfig)), file, tokens);
        if (outPath is not null && OperatingSystem.IsWindows()) FolderAccess.LockFile(file);
        Console.WriteLine($"Wrote {file}");
        Console.WriteLine($"  For a viewer on this computer: credrem-desktop --config {file}");
        Console.WriteLine($"  It opens every finding and secret: keep it as private as a password. Revoke it with 'credrem api-token revoke {name}'.");
        return 0;
    }

    /// <summary>The API as programs on this computer reach it.</summary>
    public static string UrlOf(IntakeConfig cfg) => $"https://127.0.0.1:{cfg.ApiLocalPort ?? cfg.ApiPortInUse}";

    private static string CertificateOf(Deployment d) => File.ReadAllText(d.ApiCertificateHash).Trim();

    private static void Make(Deployment d, string name, string url, string file, List<UploadToken> tokens)
    {
        var token = ViewerConfig.NewToken();
        tokens.Add(new UploadToken { Name = name, Sha256 = UploadToken.Hash(token) });
        UploadToken.Save(d.ApiTokens, tokens);
        Write(d, file, new ViewerConfig { Name = name, ApiUrl = url, CertificateSha256 = CertificateOf(d), Token = token });
    }

    private static ViewerConfig? Read(string file)
    {
        try { return System.Text.Json.JsonSerializer.Deserialize<ViewerConfig>(File.ReadAllText(file), IntakeConfig.Json); }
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
