using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml.Styling;
using Avalonia.Styling;
using Avalonia.Themes.Fluent;
using CredRemediation.Store;

namespace CredRemediation.Desktop;

public sealed class App : Application
{
    public static FindingsViewer? Viewer { get; set; }
    public static string Title { get; set; } = "Credential Remediation";

    public override void Initialize()
    {
        RequestedThemeVariant = ThemeVariant.Light;
        Styles.Add(new FluentTheme { Palettes = { [ThemeVariant.Light] = new ColorPaletteResources { Accent = Look.AccentColor } } });
        Look.Apply(Resources);
        Styles.Add(new StyleInclude(new Uri("avares://credrem-desktop/")) { Source = new Uri("avares://Avalonia.Controls.DataGrid/Themes/Fluent.xaml") });
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop && Viewer is not null)
        {
            var w = new MainWindow(Viewer) { Title = Title };
            desktop.MainWindow = w;
            desktop.ShutdownRequested += (_, _) => Viewer.Dispose();
        }
        base.OnFrameworkInitializationCompleted();
    }
}
