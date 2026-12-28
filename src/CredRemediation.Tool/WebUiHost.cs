using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CredRemediation.Core.Logging;
using CredRemediation.Store;
using CredRemediation.Tool.Components;
using Microsoft.AspNetCore.DataProtection;
using Serilog;

namespace CredRemediation.Tool;

/// <summary>
/// The Blazor findings viewer for 'credrem serve --gui web'. A separate web host from the intake: it listens on its own
/// address (127.0.0.1 by default) and port, and every request needs the access token of this start in an HttpOnly,
/// SameSite=Strict cookie, which a browser gets for a link that works once (<see cref="OneTimeLinks"/>). Values from hosts are rendered as text by Razor, never as markup.
/// </summary>
internal static class WebUiHost
{
    private const string CookieName = "credrem_viewer";

    public static string NewToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <returns>The address, ending in a slash. <paramref name="links"/> makes links to it.</returns>
    public static async Task<(WebApplication App, string Address)> StartAsync(Func<IFindings> newWindow, IPAddress bind, int port, X509Certificate2? httpsCertificate,
        OneTimeLinks links, CancellationToken ct, Serilog.ILogger? log = null, Action<IWebHostBuilder>? listener = null, Relaunch? relaunch = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            EnvironmentName = Environments.Production,
            ApplicationName = typeof(WebUiHost).Assembly.GetName().Name,
        });
        builder.Logging.ClearProviders();
        if (log is not null) builder.Logging.AddSerilog(log);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Listen(bind, port, l => { l.OnlyPrivateNetworks(); if (httpsCertificate is not null) l.UseHttps(httpsCertificate); });
        });
        listener?.Invoke(builder.WebHost); // tests: in memory instead of a port
        var files = newWindow(); // for downloads
        builder.Services.AddSingleton(relaunch ?? new Relaunch((string?)null));
        builder.Services.AddSingleton(new DetailLinks(newWindow));
        // Keys only protect live viewer sessions in this process: keep them in memory (nothing written, works on a read-only container).
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        var formCookie = $"credrem_form_{port}"; // browsers share cookies between the ports of a computer
        builder.Services.AddAntiforgery(o => o.Cookie.Name = formCookie);
        builder.Services.AddRazorComponents().AddInteractiveServerComponents();
        // ASP.NET still starts the usual key store, which nothing uses: it would write a key to the home folder and warn about it.
        foreach (var d in builder.Services.Where(d => d.ServiceType == typeof(IHostedService) && d.ImplementationType?.Name == "DataProtectionHostedService").ToList()) builder.Services.Remove(d);

        var app = builder.Build();
        var audit = log?.ForContext(LogContext.Part, Parts.WebViewer);
        var secure = httpsCertificate is not null;
        app.Use(async (ctx, next) =>
        {
            using var part = LogContext.InPart(Parts.WebViewer);
            var h = ctx.Response.Headers;
            h["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";
            h["X-Content-Type-Options"] = "nosniff";
            h["Referrer-Policy"] = "no-referrer";
            h["X-Frame-Options"] = "DENY";

            // Cross-site requests (including WebSocket upgrades from other sites) are refused.
            var origin = ctx.Request.Headers.Origin.ToString();
            if (origin.Length > 0 && !(Uri.TryCreate(origin, UriKind.Absolute, out var o) && string.Equals(o.Authority, ctx.Request.Host.Value, StringComparison.OrdinalIgnoreCase)))
            {
                ctx.Response.StatusCode = 403;
                audit?.Audit("Refuse").ForContext("Outcome", "Refused").Warning("web viewer refused a request from another website");
                return;
            }

            if (ctx.Request.Path == "/" && ctx.Request.Query.TryGetValue("link", out var presented))
            {
                var known = ctx.Request.Cookies.TryGetValue(CookieName, out var has) && Same(has, links.Token);
                if (!links.Use(presented.ToString()) && !known) // this browser may be in already, and opened its link again
                {
                    audit?.Audit("Refuse").ForContext("Outcome", "Refused").Warning("web viewer refused a wrong or old link from {Remote}", ctx.Connection.RemoteIpAddress?.ToString());
                    await Deny(ctx);
                    return;
                }
                audit?.Audit("OpenViewer").Information("web viewer opened with its link from {Remote}", ctx.Connection.RemoteIpAddress?.ToString());
                ctx.Response.Cookies.Append(CookieName, links.Token, new CookieOptions
                {
                    HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = secure, Path = "/", IsEssential = true,
                });
                ctx.Response.Cookies.Delete(formCookie); // one from an earlier run can't be read with this run's keys
                ctx.Response.Redirect("/"); // drops the id from the address bar and history
                return;
            }
            if (!ctx.Request.Cookies.TryGetValue(CookieName, out var cookie) || !Same(cookie, links.Token)) { await Deny(ctx); return; }
            ctx.Response.Headers.CacheControl = "no-store";
            await next();
        });
        app.MapGet("/report.md", async (HttpContext ctx) =>
        {
            var md = await Spans.RunAsync("make report", _ => MarkdownReport.FullAsync(files));
            audit?.Audit("Report").Information("report of all findings downloaded from the web viewer");
            ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"credential-report-{DateTime.UtcNow:yyyyMMdd-HHmm}.md\"";
            return Results.Text(md, "text/markdown; charset=utf-8");
        });
        app.MapGet("/gatherer/{name}", (string name, string? runtime) => Download(() => files.OpenGathererAsync(name, runtime), (runtime ?? GathererBuilder.DefaultRuntime).StartsWith("win", StringComparison.OrdinalIgnoreCase) ? "credgather.exe" : "credgather"));
        app.MapGet("/projects/{name}", (string name) => Download(() => files.OpenProjectFileAsync(name), name));
        app.UseAntiforgery();
        app.MapWebFiles();
        app.MapRazorComponents<App>().AddInteractiveServerRenderMode(o => o.ContentSecurityFrameAncestorsPolicy = null); // our own CSP already says frame-ancestors none
        await app.StartAsync(ct);

        var host = IPAddress.Any.Equals(bind) || IPAddress.IPv6Any.Equals(bind) || IPAddress.IsLoopback(bind) ? "127.0.0.1" : bind.ToString();
        return (app, $"{(secure ? "https" : "http")}://{host}:{port}/");
    }

    private static async Task<IResult> Download(Func<Task<Stream>> file, string name)
    {
        try { return Results.File(await file(), "application/octet-stream", name); }
        catch (KeyNotFoundException) { return Results.NotFound(); }
        catch (InvalidOperationException ex) { return Results.Text(ex.Message, statusCode: StatusCodes.Status502BadGateway); }
    }

    private static bool Same(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    /// <summary>How to get another link.</summary>
    internal static string NewLink => GathererBuilder.InContainer ? $"Get one with: {ViewerLink.Command}" : "Type 'gui' in the window of 'credrem serve' to open the viewer with one.";

    private static Task Deny(HttpContext ctx)
    {
        ctx.Response.StatusCode = 401;
        ctx.Response.ContentType = "text/plain; charset=utf-8";
        return ctx.Response.WriteAsync("This needs a new link. A link works once, for 15 minutes, and not after the viewer was started again.\n\n" + NewLink);
    }

    public static void TryOpenBrowser(string url)
    {
        try
        {
            if (OperatingSystem.IsWindows()) System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(url) { UseShellExecute = true });
            else if (OperatingSystem.IsMacOS()) System.Diagnostics.Process.Start("/usr/bin/open", url);
            else if (CredRemediation.Core.Gathering.ToolFinder.Find("xdg-open") is { } opener) System.Diagnostics.Process.Start(opener, url);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
    }
}

/// <summary>Finds and starts the Avalonia desktop viewer for 'credrem serve --gui desktop'.</summary>
internal static class DesktopLauncher
{
    private static string ExeName => OperatingSystem.IsWindows() ? "credrem-desktop.exe" : "credrem-desktop";

    public static string? Find(string? explicitPath)
    {
        foreach (var c in new[] { explicitPath, Environment.GetEnvironmentVariable("CREDREM_DESKTOP"), Path.Combine(AppContext.BaseDirectory, ExeName) })
            if (!string.IsNullOrEmpty(c) && File.Exists(c)) return Path.GetFullPath(c);
        // From the source tree (dotnet run): newest build of the desktop project.
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var bin = Path.Combine(dir.FullName, "src", "CredRemediation.Desktop", "bin");
            if (Directory.Exists(bin))
                return Directory.GetFiles(bin, ExeName, SearchOption.AllDirectories).OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
        }
        return null;
    }

    /// <param name="viewerConfig">The API's address and the token it needs. Only where the file is goes on the command line.</param>
    public static void Start(string exe, string viewerConfig)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = false };
        psi.ArgumentList.Add("--config");
        psi.ArgumentList.Add(viewerConfig);
        System.Diagnostics.Process.Start(psi);
    }
}
