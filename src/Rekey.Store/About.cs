using System.Reflection;
using System.Runtime.InteropServices;

namespace Rekey.Store;

/// <summary>The About screen of both viewers: which program this is, who made it, and what it is for.</summary>
public static class About
{
    public const string Title = "About Rekey";
    public const string Creator = "Jay Asbury", CreatorUrl = "https://github.com/vbjay", With = "Claude", WithUrl = "https://claude.com/claude-code";

    public const string What = "Rekey finds the credentials that are lying around on your servers, shows which of them were exposed, and helps you replace them.";
    public const string Rules = "It is for servers that you are responsible for. It never shows, stores or sends the value of a secret, and never tries one out.";
    public const string Parts = "It is built with open-source packages. The SBOM beside each published program (*.cdx.json) lists them, with their versions and licenses.";
    public const string Marks = "Azure is a trademark of Microsoft, and AWS of Amazon. Neither company made or endorses Rekey. The cloud icons were drawn for Rekey and are not their logos.";

    private static readonly Assembly Program = typeof(About).Assembly;

    public static string Copyright => Program.GetCustomAttribute<AssemblyCopyrightAttribute>()?.Copyright ?? $"Copyright © {Creator}";

    /// <summary>With the start of the commit, when it was built from one.</summary>
    public static string Version => (Program.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown").Split('+') is [var version, { Length: > 0 } commit]
        ? $"{version} (build {commit[..Math.Min(8, commit.Length)]})"
        : (Program.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown").Split('+')[0];

    /// <param name="viewer">Which of the viewers, such as "Web viewer".</param>
    public static IReadOnlyList<(string Name, string Value)> Facts(string viewer) =>
        [("Program", $"{ViewerTitle.Name}, {viewer}"), ("Version", Version), ("Runs on", $"{RuntimeInformation.FrameworkDescription}, {RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()})")];
}
