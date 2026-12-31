namespace Rekey.Tool;

/// <summary>How commands for this deployment start. The demo's system and your own run side by side, and without this a command is about your own.</summary>
internal static class ComposeCommand
{
    public static bool Demo { get; } = Environment.GetEnvironmentVariable("REKEY_DEMO") == "1";
    public static string Start => For(Demo);
    public static string For(bool demo) => demo ? "docker compose --env-file .env.demo" : "docker compose";
    public static string GetViewer(bool demo) => $"{For(demo)} exec intake get-viewer";

    /// <summary>The first line of what get-viewer shows.</summary>
    public static string Whose(bool demo) => demo ? "These are for the DEMO, with made-up data." : "These are for your own system, not the demo's.";
    /// <summary>The last one.</summary>
    public static string Other(bool demo) => $"{(demo ? "For your own system" : "For the demo's system, if it runs")}, in the source folder:\n  {GetViewer(!demo)}";
}
