using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CredRemediation.Store;
using CredRemediation.Tool.Components;
using Microsoft.AspNetCore.DataProtection;
using Serilog;

namespace CredRemediation.Tool;

/// <summary>
/// The Blazor findings viewer for 'credrem serve --gui web'. A separate web host from the intake: it listens on its own
/// address (127.0.0.1 by default) and port, and every request needs the access token printed at start-up (first as
/// ?token=..., then as an HttpOnly, SameSite=Strict cookie). Values from hosts are rendered as text by Razor, never as markup.
/// </summary>
internal static class WebUiHost
{
    private const string CookieName = "credrem_viewer";

    public static string NewToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static async Task<(WebApplication App, string Url)> StartAsync(FindingsViewer viewer, IPAddress bind, int port, X509Certificate2? httpsCertificate,
        string token, CancellationToken ct, GathererMaker? gatherer = null, Serilog.ILogger? log = null, Action<IWebHostBuilder>? listener = null)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            WebRootPath = Path.Combine(AppContext.BaseDirectory, "wwwroot"),
            EnvironmentName = Environments.Production,
            ApplicationName = typeof(WebUiHost).Assembly.GetName().Name,
        });
        builder.WebHost.UseStaticWebAssets(); // serves _framework files and wwwroot when run from the build folder too
        builder.Logging.ClearProviders();
        if (log is not null) builder.Logging.AddSerilog(log);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Listen(bind, port, l => { l.OnlyPrivateNetworks(); if (httpsCertificate is not null) l.UseHttps(httpsCertificate); });
        });
        listener?.Invoke(builder.WebHost); // tests: in memory instead of a port
        gatherer ??= new GathererMaker(null, null, null);
        builder.Services.AddSingleton(viewer);
        builder.Services.AddSingleton(gatherer);
        builder.Services.AddSingleton<DetailLinks>();
        // Keys only protect live viewer sessions in this process: keep them in memory (nothing written, works on a read-only container).
        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        var formCookie = $"credrem_form_{port}"; // browsers share cookies between the ports of a computer
        builder.Services.AddAntiforgery(o => o.Cookie.Name = formCookie);
        builder.Services.AddRazorComponents().AddInteractiveServerComponents();

        var app = builder.Build();
        var secure = httpsCertificate is not null;
        app.Use(async (ctx, next) =>
        {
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
                return;
            }

            if (ctx.Request.Query.TryGetValue("token", out var presented))
            {
                if (!Same(presented.ToString(), token)) { await Deny(ctx); return; }
                ctx.Response.Cookies.Append(CookieName, token, new CookieOptions
                {
                    HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = secure, Path = "/", IsEssential = true,
                });
                ctx.Response.Cookies.Delete(formCookie); // one from an earlier run can't be read with this run's keys
                ctx.Response.Redirect("/"); // drop the token from the address bar and history
                return;
            }
            if (!ctx.Request.Cookies.TryGetValue(CookieName, out var cookie) || !Same(cookie, token)) { await Deny(ctx); return; }
            ctx.Response.Headers.CacheControl = "no-store";
            await next();
        });
        app.MapGet("/report.md", async (HttpContext ctx) =>
        {
            var md = await MarkdownReport.FullAsync(viewer);
            ctx.Response.Headers.ContentDisposition = $"attachment; filename=\"credential-report-{DateTime.UtcNow:yyyyMMdd-HHmm}.md\"";
            return Results.Text(md, "text/markdown; charset=utf-8");
        });
        app.MapGet("/gatherer/{name}", (string name, string? runtime) => gatherer.FileFor(name, runtime) is { } file
            ? Results.File(file, "application/octet-stream", Path.GetFileName(file)) : Results.NotFound());
        app.UseAntiforgery();
        app.MapStaticAssets();
        app.MapRazorComponents<App>().AddInteractiveServerRenderMode(o => o.ContentSecurityFrameAncestorsPolicy = null); // our own CSP already says frame-ancestors none
        await app.StartAsync(ct);

        var host = IPAddress.Any.Equals(bind) || IPAddress.IPv6Any.Equals(bind) || IPAddress.IsLoopback(bind) ? "127.0.0.1" : bind.ToString();
        return (app, $"{(secure ? "https" : "http")}://{host}:{port}/?token={token}");
    }

    private static bool Same(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private static Task Deny(HttpContext ctx)
    {
        ctx.Response.StatusCode = 401;
        ctx.Response.ContentType = "text/plain; charset=utf-8";
        return ctx.Response.WriteAsync("Open the viewer with the link that 'credrem serve' printed. The link changes every time the intake starts.");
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

    /// <summary>Tells it which credrem to use for "Get gatherer": this one.</summary>
    public static void Start(string exe, string configPath)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(exe) { UseShellExecute = false };
        psi.ArgumentList.Add("--config");
        psi.ArgumentList.Add(configPath);
        if (Environment.ProcessPath is { } self && Path.GetFileNameWithoutExtension(self) == "credrem")
        {
            psi.ArgumentList.Add("--credrem");
            psi.ArgumentList.Add(self);
        }
        System.Diagnostics.Process.Start(psi);
    }
}
