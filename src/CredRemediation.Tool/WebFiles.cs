using System.Reflection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.StaticFiles;

namespace CredRemediation.Tool;

/// <summary>The web viewer's scripts and styles. They are inside the program: there is nothing beside it to lose, or for someone to change.</summary>
internal static class WebFiles
{
    private const string Root = "wwwroot/";

    public static void MapWebFiles(this WebApplication app)
    {
        var program = Assembly.GetExecutingAssembly();
        var types = new FileExtensionContentTypeProvider();
        foreach (var name in program.GetManifestResourceNames().Where(n => n.StartsWith(Root, StringComparison.Ordinal)))
        {
            using var from = program.GetManifestResourceStream(name)!;
            var content = new byte[from.Length];
            from.ReadExactly(content);
            var type = types.TryGetContentType(name, out var t) ? t : "application/octet-stream";
            if (type.StartsWith("text/", StringComparison.Ordinal)) type += "; charset=utf-8";
            var tag = new Microsoft.Net.Http.Headers.EntityTagHeaderValue($"\"{Convert.ToHexString(SHA256.HashData(content))[..32]}\"");
            app.MapGet("/" + name[Root.Length..], () => Results.Bytes(content, type, entityTag: tag));
        }
    }
}
