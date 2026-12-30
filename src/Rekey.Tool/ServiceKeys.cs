using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Rekey.Core.Logging;

namespace Rekey.Tool;

/// <summary>
/// In Docker, the containers that work for others ('builder', 'analyzers', 'azure' and 'aws') each answer only who has their key, so being on their network isn't enough.
/// Setup makes the keys. Each has its own, and docker-compose.yml gives a container only those of the ones it asks: none of the four can use another.
/// </summary>
internal static class ServiceKeys
{
    public const string Builder = "builder", Analyzers = "analyzers", Azure = VaultLookup.Azure, Aws = VaultLookup.Aws;
    public static readonly IReadOnlyList<string> All = [Builder, Analyzers, Azure, Aws];

    /// <summary>In the deployment's 'secrets', a file for each.</summary>
    public const string Folder = "services";

    /// <summary>For Docker's health check. Says only that the program runs, so it needs no key.</summary>
    public const string ReadyPath = "/ready";

    private const string InContainer = "/run/secrets/" + Folder;

    /// <summary>The key of a service, from the file that docker-compose.yml puts in this container.</summary>
    public static string Read(string service, string folder = InContainer)
    {
        var file = Path.Combine(folder, service + ".txt");
        string key;
        try { key = Rekey.Store.LockedFile.Read(file); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { throw new InvalidOperationException($"The key of the '{service}' container can't be read from {file}. 'docker compose up -d' makes it when it is missing."); }
        return key.Length >= 32 ? key : throw new InvalidOperationException($"The key of the '{service}' container in {file} is too short.");
    }

    /// <summary>Sends the key along with every request.</summary>
    public static HttpClient With(this HttpClient http, string key)
    {
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", key);
        return http;
    }

    /// <summary>Refuses what comes without the key, before anything of the request is read. Goes before what the service answers.</summary>
    public static void RequireKey(this WebApplication app, string key, Serilog.ILogger log)
    {
        var expected = SHA256.HashData(Encoding.UTF8.GetBytes(key));
        app.Use(async (ctx, next) =>
        {
            if (ctx.Request.Path == ReadyPath) { await ctx.Response.WriteAsync("ready"); return; }
            var given = AuthenticationHeaderValue.TryParse(ctx.Request.Headers.Authorization.ToString(), out var h) && h.Scheme == "Bearer" ? h.Parameter ?? "" : "";
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(given)), expected))
            {
                log.Audit("Refuse").ForContext("Outcome", "Refused").Warning("a request from {Remote} without the right key was refused", ctx.Connection.RemoteIpAddress?.ToString());
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                return;
            }
            await next();
        });
    }
}
