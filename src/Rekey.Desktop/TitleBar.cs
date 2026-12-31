using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Chrome;
using Avalonia.Input;
using Avalonia.VisualTree;
using Rekey.Core.Gathering;
using Role = Avalonia.Input.WindowDecorationsElementRole;

namespace Rekey.Desktop;

/// <summary>
/// The title bar that WSL gives a window looks dated and always has a blank icon, so the main window draws its own there, without one.
/// Windows and Linux desktops keep theirs, and popped-out panels always have the docking library's.
/// </summary>
internal static class TitleBar
{
    public static bool Own { get; } = OperatingSystem.IsLinux() && WslName.Current is not null;

    public static void Apply(Window w)
    {
        if (!Own) return;
        void Below() => w.Padding = new Thickness(0, w.WindowDecorationMargin.Top, 0, 0); // below the title bar, up to the other edges
        w.PropertyChanged += (_, e) => { if (e.Property == Window.WindowDecorationMarginProperty) Below(); };
        w.ExtendClientAreaToDecorationsHint = true;
        Below(); // it can have its height already, and then keeps it
        // The title bar is drawn beside the window's contents, under the same parent, and can be made anew.
        w.LayoutUpdated += (_, _) =>
        {
            foreach (var part in (w.GetVisualParent()?.GetVisualChildren() ?? []).Where(v => v != w).SelectMany(v => v.GetVisualDescendants()).OfType<InputElement>().ToList())
                switch (WindowDecorationProperties.GetElementRole(part))
                {
                    // WSL minimizes and maximizes windows but doesn't announce it, and Avalonia then turns these buttons off.
                    case Role.MinimizeButton: part.IsEnabled = part.IsVisible = w.CanMinimize; break;
                    case Role.MaximizeButton: part.IsEnabled = part.IsVisible = w.CanMaximize; break;
                    case Role.TitleBar: MoveOrMaximize(w, part); break;
                }
        };
    }

    /// <summary>Avalonia's own title bar only moves the window. This one also maximizes and restores it on a double-click.</summary>
    private static void MoveOrMaximize(Window w, InputElement bar)
    {
        WindowDecorationProperties.SetElementRole(bar, Role.User); // from now on the presses come here
        PointerPressedEventArgs? pressed = null;
        bar.PointerPressed += (_, e) =>
        {
            pressed = null;
            if (!e.GetCurrentPoint(bar).Properties.IsLeftButtonPressed) return;
            if (e.ClickCount == 2 && !w.CanMaximize) return;
            if (e.ClickCount == 2) w.WindowState = w.WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
            else pressed = e;
        };
        bar.PointerReleased += (_, _) => pressed = null;
        // The move starts with the first real movement: once it has started, the window manager keeps the second click of a double-click.
        bar.PointerMoved += (_, e) =>
        {
            if (pressed is not { } start) return;
            var d = e.GetPosition(w) - start.GetPosition(w);
            if (Math.Abs(d.X) + Math.Abs(d.Y) < 4) return;
            pressed = null;
            w.BeginMoveDrag(start);
        };
    }
}
