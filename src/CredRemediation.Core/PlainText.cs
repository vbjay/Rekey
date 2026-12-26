namespace CredRemediation.Core;

/// <summary>Text from a bundle, a request or a server, made safe to show.</summary>
public static class PlainText
{
    /// <summary>One line for a log or terminal: no line breaks to fake another entry with, and no escape codes.</summary>
    public static string OneLine(string text) => string.Concat(text.Select(c => char.IsControl(c) ? ' ' : c));
}
