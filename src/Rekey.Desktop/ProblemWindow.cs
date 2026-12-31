using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>Shown instead of the main window when there is no API to ask: says why.</summary>
public sealed class ProblemWindow : Window
{
    public ProblemWindow(string problem)
    {
        Title = ViewerTitle.Window(null);
        Icon = new WindowIcon(Avalonia.Platform.AssetLoader.Open(new Uri("avares://rekey-desktop/rekey-desktop.ico")));
        (Width, Height, Background, Foreground) = (620, 220, Look.Page, Look.Ink);
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        TitleBar.Apply(this);
        Content = new ScrollViewer { Content = new SelectableTextBlock { Text = problem, TextWrapping = TextWrapping.Wrap, FontSize = 14 }, Padding = new Thickness(24) };
    }
}
