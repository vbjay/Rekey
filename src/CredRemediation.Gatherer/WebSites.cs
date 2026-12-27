using CredRemediation.Core.Metadata;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace CredRemediation.Gatherer;

/// <summary>
/// Finds websites that don't run in IIS: nginx, Apache, Caddy, Tomcat, services of their own, and the bundles WampServer, XAMPP, LAMPP, Laragon and Bitnami. Only what is on
/// this computer counts. It reads their configuration and the system's list of open ports (see <see cref="Listeners"/>); it connects to nothing.
/// </summary>
internal static partial class WebSites
{
    // Configuration is scanned too: it can hold passwords itself.
    private static readonly string[] LinuxConfig =
    [
        "/etc/nginx", "/usr/local/nginx/conf", "/usr/local/etc/nginx", "/usr/local/openresty/nginx/conf", "/etc/apache2", "/etc/httpd", "/usr/local/apache2/conf", "/etc/caddy", "/etc/php", "/etc/php-fpm.d", "/etc/php.ini",
        "/etc/tomcat*", "/opt/tomcat*/conf", "/usr/share/tomcat*/conf", "/var/lib/tomcat*/conf", "/opt/lampp/etc", "/opt/bitnami/*/conf", "/etc/mysql", "/etc/my.cnf", "/etc/my.cnf.d", "/etc/phpmyadmin", "/etc/wordpress",
    ];

    // Where sites are unless someone chose another place.
    private static readonly string[] LinuxSites =
    [
        "/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/var/lib/tomcat*/webapps", "/opt/tomcat*/webapps", "/usr/share/tomcat*/webapps",
        "/opt/lampp/htdocs", "/opt/lampp/phpmyadmin/config.inc.php", "/opt/bitnami/wordpress", "/opt/bitnami/apps", "/usr/share/phpmyadmin/config.inc.php",
    ];

    // On nearly every computer, with or without a website. They tell which services run, and hold their environment.
    private static readonly string[] LinuxServices = ["/etc/systemd/system", "/etc/supervisor", "/etc/supervisord.d", "/etc/default", "/etc/sysconfig"];

    // Where the same programs are installed on Windows. The bundles usually run without a service.
    private static readonly string[] WindowsHomes = ["/Apache24", "/nginx*", "/tomcat*", "/xampp", "/wamp64", "/wamp", "/laragon", "/Bitnami/*", "/Program Files/Apache Software Foundation/*", "/Program Files/Apache24", "/Program Files/nginx"];

    // What such a folder holds, whichever of them it is.
    private static readonly string[] HomeConfig =
    [
        "/conf", "/apache/conf", "/tomcat/conf", "/etc/apache2", "/etc/nginx", "/bin/apache/*/conf", "/bin/nginx/*/conf", "/alias",
        "/php/php.ini", "/bin/php/*/php.ini", "/mysql/bin/my.ini", "/bin/mysql/*/my.ini", "/bin/mariadb/*/my.ini",
    ];
    private static readonly string[] HomeSites = ["/htdocs", "/html", "/www", "/webapps", "/tomcat/webapps", "/phpMyAdmin/config.inc.php", "/apps/phpmyadmin*/config.inc.php", "/etc/apps/phpMyAdmin/config.inc.php"];

    /// <summary>A setting that wrong or common values could turn into a scan of the whole computer: these are never scanned because a configuration names them.</summary>
    private static readonly HashSet<string> TooWide = new(StringComparer.OrdinalIgnoreCase)
    {
        "", "/bin", "/boot", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt", "/root", "/sbin", "/tmp", "/usr", "/usr/local", "/usr/local/bin", "/usr/share", "/var", "/var/lib", "/var/log", "/var/tmp",
        "/Program Files", "/Program Files (x86)", "/ProgramData", "/Users", "/Windows",
    };
    private static readonly string[] OfTheSystem = ["/proc", "/sys", "/dev", "/run", "/var/run", "/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/Windows"];

    // The folder a server shows is often only a part of the site, and its settings are kept one above.
    private static readonly HashSet<string> Shown = new(StringComparer.OrdinalIgnoreCase) { "public", "public_html", "web", "webroot", "html", "www", "wwwroot", "dist", "build", "static", "pub" };

    /// <param name="root">The start of every path: empty, or a folder that stands for a computer in a test.</param>
    /// <returns>Empty when there is no web server, site or service of its own.</returns>
    /// <param name="running">Programs that listen on a web port. They find a site that was started by hand.</param>
    public static List<string> OnLinux(Serilog.ILogger log, string root = "", IReadOnlyCollection<Listeners.Program>? running = null)
    {
        var config = LinuxConfig.SelectMany(p => Expand(root, p)).Where(Exists).ToList();
        var services = LinuxServices.Select(p => root + p).Where(Exists).ToList();
        var named = Named([.. config, .. services], log).Where(p => p.StartsWith('/')).Select(Whole).Where(p => !IsTooWide(p)).Select(p => root + p);
        var started = (running ?? []).SelectMany(p => Absolute().Matches(JavaSetting().Replace(p.Command, "")).Select(m => m.Value[..Math.Max(m.Value.LastIndexOf('/'), 0)]).Concat(CatalinaBase().Matches(p.Command).Select(m => m.Groups[1].Value)).Append(p.Folder ?? ""))
            .Select(Whole).Where(p => !IsTooWide(p) && !p.StartsWith("/var/lib/", StringComparison.Ordinal)).Select(p => root + p); // a database's data is no site
        var found = Existing([.. config, .. LinuxSites.SelectMany(p => Expand(root, p)), .. named, .. started]);
        return found.Count == 0 ? found : Existing([.. found, .. services]);
    }

    /// <summary>The same programs on Windows, where one of them is installed or runs as a service.</summary>
    public static List<string> OnWindows(Serilog.ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return [];
        var drive = (Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\").TrimEnd('\\');
        var homes = WindowsHomes.SelectMany(p => Expand(drive, p)).ToList();
        try
        {
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            foreach (var name in services?.GetSubKeyNames() ?? [])
            {
                using var service = services!.OpenSubKey(name);
                if (service?.GetValue("ImagePath") is string image && HomeOf(image) is { } home) homes.Add(home);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or global::System.Security.SecurityException) { log.Warning("Could not read the list of services: {Error}", ex.Message); }
        var running = Listeners.OnWebPorts();
        homes.AddRange(running.Select(p => HomeOf(p.File ?? "")).OfType<string>());
        return Existing([.. InHomes(homes, log), .. running.Select(p => AppOf(p.File)).OfType<string>()]);
    }

    /// <summary>The folder of a program that is a website by itself: one with .NET settings beside it. Null for others, such as an agent with a status page.</summary>
    internal static string? AppOf(string? file) =>
        Path.GetDirectoryName(file) is { Length: > 0 } dir && !IsTooWide(dir.Replace('\\', '/')) && (File.Exists(Path.Combine(dir, "appsettings.json")) || File.Exists(Path.Combine(dir, "web.config")) || File.Exists(file + ".config")) ? dir : null;

    /// <summary>The folder of a web server from its service's command: the one above bin, or the program's own. Null for any other service.</summary>
    internal static string? HomeOf(string command)
    {
        var m = ServerProgram().Match(Environment.ExpandEnvironmentVariables(command));
        if (!m.Success) return null;
        var dir = m.Groups["dir"].Value.TrimEnd('\\');
        return dir.EndsWith(@"\bin", StringComparison.OrdinalIgnoreCase) ? dir[..^4] : dir;
    }

    /// <summary>The configuration and sites of what is installed in these folders.</summary>
    internal static List<string> InHomes(IEnumerable<string> homes, Serilog.ILogger log)
    {
        var found = new List<string>();
        foreach (var home in homes.Where(Directory.Exists).Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var config = HomeConfig.SelectMany(p => Expand(home, p)).Where(Exists).ToList();
            found.AddRange(config);
            found.AddRange(HomeSites.SelectMany(p => Expand(home, p)));
            // "root html;" is in the server's own folder, and /Apache24 is on its drive.
            found.AddRange(Named(config, log).Select(p => Whole(Path.GetFullPath(p, home).Replace('\\', '/'))).Where(p => !IsTooWide(p)));
        }
        return Existing(found);
    }

    /// <summary>What configuration names: folders of sites and services, and files with their environment.</summary>
    private static List<string> Named(IEnumerable<string> config, Serilog.ILogger log)
    {
        var texts = config.SelectMany(c => ConfigFiles(c, log)).Select(f => Read(f, log)).ToList();
        // Apache's own variables. WampServer writes all its paths with ${INSTALL_DIR}.
        var defined = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var m in texts.SelectMany(t => Define().Matches(t))) defined.TryAdd(m.Groups["name"].Value, m.Groups["value"].Value.Trim('"'));
        var folders = texts.SelectMany(t => Folder().Matches(t)).Select(m => m.Groups["path"].Value.Trim().Trim('"', '\''));
        // A service of its own, such as "dotnet /srv/shop/Shop.dll" behind nginx: the folder of what it runs.
        var run = texts.SelectMany(t => Command().Matches(t)).SelectMany(m => Absolute().Matches(m.Groups["command"].Value)).Select(m => m.Value[..Math.Max(m.Value.LastIndexOf('/'), 0)]);
        return folders.Concat(run).Select(p => Variable().Replace(p, m => defined.GetValueOrDefault(m.Groups[1].Value, m.Value)))
            .Where(p => p.Length > 0 && p.IndexOfAny(['$', '*', '%']) < 0).Distinct(StringComparer.Ordinal).ToList();
    }

    private static string Read(string file, Serilog.ILogger log)
    {
        try { return new FileInfo(file).Length is 0 or > 4 * 1024 * 1024 ? "" : File.ReadAllText(file); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warning("Could not read {File} for its sites: {Error}", file, ex.Message); return ""; }
    }

    private static string Whole(string path)
    {
        path = path.TrimEnd('/');
        var at = path.LastIndexOf('/');
        if (at <= 0 || !Shown.Contains(path[(at + 1)..])) return path;
        return IsTooWide(path[..at]) ? path : path[..at];
    }

    private static bool IsTooWide(string path)
    {
        if (path.Length > 1 && path[1] == ':') path = path[2..]; // C:/Users
        return TooWide.Contains(path) || path.Contains("/..", StringComparison.Ordinal) || Home().IsMatch(path)
            || OfTheSystem.Any(s => path.Equals(s, StringComparison.OrdinalIgnoreCase) || path.StartsWith(s + "/", StringComparison.OrdinalIgnoreCase));
    }

    private static IEnumerable<string> ConfigFiles(string place, Serilog.ILogger log)
    {
        if (File.Exists(place)) return [place];
        try
        {
            // Files that are links count (sites-enabled); the depth is limited because folders can be links too.
            return Directory.EnumerateFiles(place, "*", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true, AttributesToSkip = 0 })
                .Where(f => Path.GetExtension(f).ToLowerInvariant() is ".conf" or ".service" or ".vhost" or ".ini" or ".caddy" || Path.GetFileName(f) == "Caddyfile" || Path.GetFileName(Path.GetDirectoryName(f))!.StartsWith("sites-", StringComparison.Ordinal)).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warning("Could not read {Folder}: {Error}", place, ex.Message); return []; }
    }

    private static bool Exists(string path) => Directory.Exists(path) || File.Exists(path);

    /// <summary>A path with a "*" at the end of one of its folders, as in /opt/tomcat*/conf.</summary>
    private static IEnumerable<string> Expand(string root, string path)
    {
        if (path.IndexOf('*') is var star && star < 0) return [root + path];
        var (above, rest) = (path[..path.LastIndexOf('/', star)], path[(star + 1)..]);
        try { return Directory.GetDirectories(root + above + "/", path[(above.Length + 1)..(star + 1)]).Select(d => d + rest).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    /// <summary>What is there, by its real path: a "current" link and the release it leads to are one site.</summary>
    private static List<string> Existing(IEnumerable<string> paths) =>
        paths.Where(Exists).Select(p =>
        {
            try { return (Directory.Exists(p) ? new DirectoryInfo(p).ResolveLinkTarget(true) : new FileInfo(p).ResolveLinkTarget(true))?.FullName ?? Path.GetFullPath(p); }
            catch (IOException) { return Path.GetFullPath(p); }
        }).Distinct(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal).ToList();

    /// <summary>Someone's whole home folder.</summary>
    [GeneratedRegex("^/(?:home|Users)/[^/]+$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Home();

    [GeneratedRegex("""^[ \t]*Define[ \t]+(?<name>\w+)[ \t]+(?<value>"[^"\r\n]+"|\S+)""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Define();

    [GeneratedRegex(@"(?<!\S)-[DX]\S+")]
    private static partial Regex JavaSetting();

    [GeneratedRegex(@"-Dcatalina\.(?:base|home)=(\S+)")]
    private static partial Regex CatalinaBase();

    [GeneratedRegex(@"\$\{(\w+)\}")]
    private static partial Regex Variable();

    /// <summary>nginx: root, alias. Apache: DocumentRoot, Alias, WSGI. Caddy: root. systemd: WorkingDirectory, EnvironmentFile, CATALINA_BASE. supervisor: directory.</summary>
    [GeneratedRegex("""(?:^|[{;])[ \t]*(?:(?:root|alias)[ \t]+(?:\*[ \t]+)?(?<path>"[^"\r\n]+"|[^;\s]+)|DocumentRoot[ \t]+(?<path>"[^"\r\n]+"|\S+)|(?:Alias|ScriptAlias|WSGIScriptAlias)[ \t]+\S+[ \t]+(?<path>"[^"\r\n]+"|\S+)|(?:WorkingDirectory|EnvironmentFile)[ \t]*=[ \t]*-?(?<path>\S+)|Environment[ \t]*=[ \t]*["']?CATALINA_(?:BASE|HOME)=(?<path>[^\s"']+)|directory[ \t]*=[ \t]*(?<path>\S+))""", RegexOptions.Multiline | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Folder();

    [GeneratedRegex(@"^[ \t]*(?:ExecStart|command)[ \t]*=(?<command>[^\r\n]+)", RegexOptions.Multiline | RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Command();

    [GeneratedRegex("""(?<![^\s"'=@+-])/[^\s"';:]+""", RegexOptions.CultureInvariant, 5000)]
    private static partial Regex Absolute();

    [GeneratedRegex("""^\s*"?(?<dir>[A-Za-z]:\\[^"]*?)\\(?:httpd|nginx|tomcat\d*w?)\.exe\b""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ServerProgram();
}
