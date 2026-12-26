using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace CredRemediation.Desktop;

/// <summary>The light blue look: the same colors as the web viewer's app.css.</summary>
internal static class Look
{
    public static readonly Color AccentColor = Color.Parse("#1a69c0");
    public static readonly IBrush Ink = Brush.Parse("#16324a"), Muted = Brush.Parse("#557086"), Title = Brush.Parse("#0f4c86"), Section = Brush.Parse("#2b6596");
    public static readonly IBrush Line = Brush.Parse("#cfe2f3"), StrongLine = Brush.Parse("#a9d0ef"), ControlLine = Brush.Parse("#b5d3ec"), Code = Brush.Parse("#eaf4fc"), Good = Brush.Parse("#15713f"), Link = Brush.Parse("#1a69c0");

    public static readonly IBrush Page = Down("#f3faff", "#e2f0fc"), Bar = Across("#e6f5ff", "#c3e3fc", "#a4d3f8"), Side = Down("#d8edfd", "#eef7ff", "#dcedfb");
    public static readonly IBrush Soft = Down("#ffffff", "#e8f4fe"), SoftHover = Down("#f4faff", "#d3e9fb"), SoftPressed = Down("#d3e9fb", "#c3e0f7"), Head = Down("#eff8ff", "#dceefc"), SectionHead = Down("#e9f6ff", "#cde7fb");
    public static readonly IBrush Strong = Down("#2f8be0", "#155fb3"), StrongHover = Down("#4399ea", "#1c6cc6"), StrongPressed = Down("#155fb3", "#0f4c91");
    public static readonly BoxShadows Shadow = BoxShadows.Parse("0 2 10 0 #1f2667a0");

    private static readonly IBrush WarnBack = Down("#fff8ec", "#ffe9c7"), GoodBack = Down("#f0fbf4", "#d3f0de"), InfoBack = Down("#eaf5ff", "#c9e4fb"), QuietBack = Down("#f5f8fa", "#e2e9ee");

    public static (IBrush Back, IBrush Text) Status(string status) => status switch
    {
        "rotated" or "current" => (GoodBack, Good),
        "in_progress" => (InfoBack, Brush.Parse("#145799")),
        "false_positive" or "accepted_risk" => (QuietBack, Brush.Parse("#4c6273")),
        _ => (WarnBack, Brush.Parse("#955800")),
    };

    public static readonly IBrush GoodPanel = GoodBack;

    public static Border Pill(string text, IBrush back, IBrush fore) => new()
    {
        Background = back, CornerRadius = new CornerRadius(11), Padding = new Thickness(10, 2), VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center,
        HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Left, Child = new TextBlock { Text = text, FontSize = 12, Foreground = fore },
    };

    /// <summary>Replaces the Fluent theme's gray control colors.</summary>
    public static void Apply(IResourceDictionary r)
    {
        void Set(object value, params string[] keys) { foreach (var k in keys) r[k] = value; }
        Set(Soft, "ButtonBackground"); Set(SoftHover, "ButtonBackgroundPointerOver"); Set(SoftPressed, "ButtonBackgroundPressed");
        Set(ControlLine, "ButtonBorderBrush", "ButtonBorderBrushPointerOver", "ButtonBorderBrushPressed", "TextControlBorderBrush", "ComboBoxBorderBrush");
        Set(Ink, "ButtonForeground", "ButtonForegroundPointerOver", "ButtonForegroundPressed");
        Set(Brush.Parse("#eaf2f9"), "ButtonBackgroundDisabled", "AccentButtonBackgroundDisabled"); Set(Brush.Parse("#8aa2b5"), "ButtonForegroundDisabled", "AccentButtonForegroundDisabled");
        Set(Line, "ButtonBorderBrushDisabled", "AccentButtonBorderBrushDisabled");
        Set(Strong, "AccentButtonBackground"); Set(StrongHover, "AccentButtonBackgroundPointerOver"); Set(StrongPressed, "AccentButtonBackgroundPressed");
        Set(Brushes.White, "AccentButtonForeground", "AccentButtonForegroundPointerOver", "AccentButtonForegroundPressed", "TextControlBackground", "ComboBoxBackground");
        Set(new Thickness(1), "ButtonBorderThemeThickness");
        Set(new CornerRadius(7), "ControlCornerRadius");
        Set(16.0, "TabItemHeaderFontSize");
        Set(Section, "TabItemHeaderForegroundUnselected"); Set(Title, "TabItemHeaderForegroundSelected", "TabItemHeaderForegroundUnselectedPointerOver", "TabItemHeaderForegroundSelectedPointerOver");
        Set(Head, "DataGridColumnHeaderBackgroundBrush", "DataGridRowGroupHeaderBackgroundBrush"); Set(Brush.Parse("#24587f"), "DataGridColumnHeaderForegroundBrush");
        Set(Line, "DataGridGridLinesBrush");
        Set(Brush.Parse("#cfe8fd"), "DataGridRowSelectedBackgroundBrush", "DataGridRowSelectedUnfocusedBackgroundBrush");
        Set(Brush.Parse("#bfdffb"), "DataGridRowSelectedHoveredBackgroundBrush", "DataGridRowSelectedHoveredUnfocusedBackgroundBrush");
        Set(1.0, "DataGridRowSelectedBackgroundOpacity", "DataGridRowSelectedUnfocusedBackgroundOpacity", "DataGridRowSelectedHoveredBackgroundOpacity", "DataGridRowSelectedHoveredUnfocusedBackgroundOpacity");
        Set(Color.Parse("#f1f8fe"), "DataGridRowHoveredBackgroundColor");
    }

    private static LinearGradientBrush Down(params string[] colors) => Gradient(new RelativePoint(0, 1, RelativeUnit.Relative), colors);
    private static LinearGradientBrush Across(params string[] colors) => Gradient(new RelativePoint(1, 1, RelativeUnit.Relative), colors);

    private static LinearGradientBrush Gradient(RelativePoint end, string[] colors)
    {
        var b = new LinearGradientBrush { StartPoint = RelativePoint.TopLeft, EndPoint = end };
        for (var i = 0; i < colors.Length; i++) b.GradientStops.Add(new GradientStop(Color.Parse(colors[i]), i / (double)(colors.Length - 1)));
        return b;
    }
}
