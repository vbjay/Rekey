using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Dock.Avalonia.Controls;

namespace Rekey.Desktop;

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
        "false_positive" or "accepted_risk" or "not_exposed" => (QuietBack, Brush.Parse("#4c6273")),
        _ => (WarnBack, Brush.Parse("#955800")),
    };

    /// <summary>For a host: red when it is compromised, green when it isn't, and as other text when nobody judged it.</summary>
    public static IBrush Host(string? verdict) => verdict switch { "compromised" => Brush.Parse("#b3261e"), "not_compromised" => Good, _ => Ink };

    public static readonly IBrush GoodPanel = GoodBack;

    public static Border Pill(string text, IBrush back, IBrush fore) => new()
    {
        Background = back, CornerRadius = new CornerRadius(11), Padding = new Thickness(10, 2), VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center,
        HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Left, Child = new TextBlock { Text = text, FontSize = 12, Foreground = fore },
    };

    /// <summary>The icon of each cloud something has to do with; takes no room for none.</summary>
    public static StackPanel Clouds(string? clouds, double size = 17)
    {
        var icons = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        foreach (var m in Rekey.Store.CloudMark.Each(clouds))
        {
            var icon = new Viewbox
            {
                Width = size, Height = size, Margin = new Thickness(0, 0, 6, 0),
                Child = new Canvas
                {
                    Width = Rekey.Store.CloudMark.Size, Height = Rekey.Store.CloudMark.Size,
                    Children =
                    {
                        // The edge is for dark backgrounds, and behind the cloud.
                        new Avalonia.Controls.Shapes.Path { Data = Geometry.Parse(Rekey.Store.CloudMark.Outline), Stroke = Brushes.White, StrokeThickness = 1.6 },
                        new Avalonia.Controls.Shapes.Path { Data = Geometry.Parse(Rekey.Store.CloudMark.Outline), Fill = Brush.Parse(m.Color) },
                        new Avalonia.Controls.Shapes.Path { Data = Geometry.Parse(m.Sign), Fill = Brushes.White },
                    },
                },
            };
            ToolTip.SetTip(icon, m.Name);
            Avalonia.Automation.AutomationProperties.SetName(icon, m.Name);
            icons.Children.Add(icon);
        }
        icons.IsVisible = icons.Children.Count > 0;
        return icons;
    }

    /// <summary>The panels of the clouds have an icon in their tab.</summary>
    private static readonly Avalonia.Controls.Templates.FuncDataTemplate<Dock.Model.Core.IDockable> TabTitle = new((d, _) => new StackPanel
    {
        Orientation = Orientation.Horizontal,
        Children = { Clouds(d?.Id switch { "Azure" => "azure", "AWS" => "aws", _ => null }), new TextBlock { [!TextBlock.TextProperty] = new Avalonia.Data.Binding("Title"), VerticalAlignment = VerticalAlignment.Center } },
    });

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
        Set(Head, "DataGridColumnHeaderBackgroundBrush", "DataGridRowGroupHeaderBackgroundBrush"); Set(Brush.Parse("#24587f"), "DataGridColumnHeaderForegroundBrush");
        Set(Line, "DataGridGridLinesBrush");
        Set(Brush.Parse("#cfe8fd"), "DataGridRowSelectedBackgroundBrush", "DataGridRowSelectedUnfocusedBackgroundBrush");
        Set(Brush.Parse("#bfdffb"), "DataGridRowSelectedHoveredBackgroundBrush", "DataGridRowSelectedHoveredUnfocusedBackgroundBrush");
        Set(1.0, "DataGridRowSelectedBackgroundOpacity", "DataGridRowSelectedUnfocusedBackgroundOpacity", "DataGridRowSelectedHoveredBackgroundOpacity", "DataGridRowSelectedHoveredUnfocusedBackgroundOpacity");
        Set(Color.Parse("#f1f8fe"), "DataGridRowHoveredBackgroundColor");
        // The docking library's own names.
        foreach (var at in new[] { "ToolChromeControl", "ToolTabStripItem", "ToolPinItemControl", "DocumentTabStripItem" })
        {
            Set("_Pop out", $"{at}FloatString"); Set("Pop out _all", $"{at}FloatAllString"); Set("Open as _tab", $"{at}DockAsDocumentString"); Set("Put _back", $"{at}DockString"); Set("_Hide at the edge", $"{at}AutoHideString");
        }
        var tabText = Brush.Parse("#2b5f8c");
        Set(Strong, "DockApplicationAccentBrushLow", "DockTabActiveBackgroundBrush", "DockTabActiveIndicatorBrush", "DockSurfaceHeaderActiveBrush", "DockTargetIndicatorBrush", "DockThemeAccentBrush");
        Set(StrongHover, "DockApplicationAccentBrushMed", "DockApplicationAccentBrushHigh", "DockSplitterDragBrush"); Set(Brush.Parse("#a9d0ef"), "DockSplitterHoverBrush");
        Set(Brushes.White, "DockApplicationAccentForegroundBrush", "DockTabActiveForegroundBrush", "DockDocumentTabSelectedForegroundBrush", "DockSurfacePanelBrush");
        Set(Brushes.Transparent, "DockThemeBackgroundBrush", "DockThemeControlBackgroundBrush", "DockSurfaceWorkbenchBrush", "DockSurfaceEditorBrush", "DockDocumentTabStripBackgroundBrush", "DockTabBackgroundBrush", "DockSplitterIdleBrush", "DockSurfaceSidebarBrush");
        Set(tabText, "DockTabForegroundBrush", "DockDocumentTabPointerOverForegroundBrush", "DockToolChromeIconBrush"); Set(Link, "DockTabSelectedForegroundBrush"); Set(Ink, "DockThemeForegroundBrush");
        Set(Brush.Parse("#b3ffffff"), "DockTabHoverBackgroundBrush"); Set(SectionHead, "DockSurfaceHeaderBrush");
        Set(Line, "DockThemeBorderLowBrush", "DockBorderSubtleBrush", "DockSeparatorBrush", "DockDocumentContentBorderBrush"); Set(StrongLine, "DockBorderStrongBrush", "DockWindowChromeBorderBrush");
    }

    /// <summary>View tabs as rounded buttons, the open one filled: the web viewer's ".tabs button".</summary>
    public static IEnumerable<Style> Tabs()
    {
        yield return new Style(x => x.OfType<DocumentControl>()) { Setters = { new Setter(DocumentControl.HeaderTemplateProperty, TabTitle) } };
        yield return new Style(x => x.OfType<ToolControl>()) { Setters = { new Setter(ToolControl.HeaderTemplateProperty, TabTitle) } };
        static Style Of(string? state, params SetterBase[] setters)
        {
            var s = new Style(x => state is null ? x.OfType<DocumentTabStripItem>() : x.OfType<DocumentTabStripItem>().Class(state));
            foreach (var x in setters) s.Setters.Add(x);
            return s;
        }
        yield return Of(null, new Setter(TemplatedControl.CornerRadiusProperty, new CornerRadius(18)), new Setter(TemplatedControl.PaddingProperty, new Thickness(16, 7)), new Setter(Layoutable.MarginProperty, new Thickness(0, 2, 6, 6)),
            new Setter(TemplatedControl.FontSizeProperty, 14.0), new Setter(TemplatedControl.BorderThicknessProperty, new Thickness(0)));
        yield return Of(":selected", new Setter(TemplatedControl.BackgroundProperty, Strong), new Setter(TemplatedControl.ForegroundProperty, Brushes.White), new Setter(TemplatedControl.FontWeightProperty, FontWeight.SemiBold));
    }

    private static IBrush Down(params string[] colors) => Gradient(new RelativePoint(0, 1, RelativeUnit.Relative), colors);
    private static IBrush Across(params string[] colors) => Gradient(new RelativePoint(1, 1, RelativeUnit.Relative), colors);

    // Immutable, so it doesn't matter which thread uses this class first.
    private static IBrush Gradient(RelativePoint end, string[] colors)
    {
        var b = new LinearGradientBrush { StartPoint = RelativePoint.TopLeft, EndPoint = end };
        for (var i = 0; i < colors.Length; i++) b.GradientStops.Add(new GradientStop(Color.Parse(colors[i]), i / (double)(colors.Length - 1)));
        return b.ToImmutable();
    }
}
