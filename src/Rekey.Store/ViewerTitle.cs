namespace Rekey.Store;

/// <summary>What both viewers call themselves: which project is open, and what is left to do in it.</summary>
public static class ViewerTitle
{
    public const string Name = "Rekey", Purpose = "Find exposed credentials and replace them";

    /// <summary>Across the top of a viewer that shows the demo's system (<see cref="IFindings.Demo"/>), so it isn't taken for the real one.</summary>
    public const string DemoBanner = "DEMO: these servers and credentials are made up. Your own findings are not here.";
    /// <summary>In front of the window's title.</summary>
    public static string Demo(IFindings viewer) => viewer.Demo ? "DEMO - " : "";

    /// <summary>For the title bar or browser tab. What differs between two windows comes first, because the end is cut off.</summary>
    public static string Window(SummaryView? s)
    {
        if (s is null) return $"{Name} - {Purpose}";
        var left = s.Credentials == 0 ? "nothing found yet" : s.NeedsRotation == 0 ? "nothing to rotate" : $"{s.NeedsRotation} to rotate";
        return s.Project.Length > 0 ? $"{Short(s.Project)}: {left} - {Name}" : $"{char.ToUpperInvariant(left[0])}{left[1..]} - {Name}";
    }

    /// <summary>For the top of the window.</summary>
    public static string Heading(SummaryView? s) => s is { Project.Length: > 0 } ? $"{Name}: {Short(s.Project)}" : Name;

    private static string Short(string project) => project.Length > 40 ? project[..39].TrimEnd() + "…" : project;
}
