namespace CredRemediation.Tool;

/// <summary>Gets keys and passwords without putting them on the command line (where other users can see them in the process list).</summary>
internal static class Secrets
{
    public const string DbKeyEnv = "CREDREM_DB_KEY";
    public const string PrivateKeyPasswordEnv = "CREDREM_KEY_PASSWORD";

    /// <summary>Order: key file, environment variable, interactive prompt.</summary>
    public static string Get(string what, string envVar, string? file, bool confirm = false)
    {
        if (file is not null) return CredRemediation.Store.LockedFile.Read(file);
        var env = Environment.GetEnvironmentVariable(envVar);
        if (!string.IsNullOrEmpty(env)) return env;
        if (Console.IsInputRedirected)
            throw new InvalidOperationException($"No {what}: set {envVar} or pass a key file.");
        var first = Prompt($"{what}: ");
        if (confirm)
        {
            var second = Prompt($"Repeat {what.ToLowerInvariant()}: ");
            if (first != second) throw new InvalidOperationException("The two entries do not match.");
        }
        if (first.Length == 0) throw new InvalidOperationException($"Empty {what.ToLowerInvariant()}.");
        return first;
    }

    public static string? GetOptional(string envVar, string? file) =>
        file is not null ? CredRemediation.Store.LockedFile.Read(file) : Environment.GetEnvironmentVariable(envVar) is { Length: > 0 } v ? v : null;

    public static string Prompt(string label)
    {
        Console.Error.Write(label);
        var chars = new List<char>();
        while (true)
        {
            var k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter) break;
            if (k.Key == ConsoleKey.Backspace) { if (chars.Count > 0) chars.RemoveAt(chars.Count - 1); continue; }
            if (!char.IsControl(k.KeyChar)) chars.Add(k.KeyChar);
        }
        Console.Error.WriteLine();
        return new string(chars.ToArray());
    }
}
