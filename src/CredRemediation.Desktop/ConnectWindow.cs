using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using CredRemediation.Store;

namespace CredRemediation.Desktop;

/// <summary>Shown until the API answers for the first time, so the main window starts with something to show. Says what is wrong and goes on trying.</summary>
public sealed class ConnectWindow : Window
{
    private readonly SelectableTextBlock _text = new() { TextWrapping = TextWrapping.Wrap, FontSize = 14 };
    private bool _closed;

    public ConnectWindow(string problem)
    {
        Title = "Credential Remediation";
        Icon = new WindowIcon(Avalonia.Platform.AssetLoader.Open(new Uri("avares://credrem-desktop/credrem-desktop.ico")));
        (Width, Height, Background, Foreground) = (620, 220, Look.Page, Look.Ink);
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        _text.Text = problem;
        TitleBar.Apply(this);
        Content = new ScrollViewer { Content = _text, Padding = new Thickness(24) };
        Closed += (_, _) => _closed = true;
    }

    public ConnectWindow(IFindings viewer, Action connected) : this("Connecting to the API...") =>
        Opened += async (_, _) =>
        {
            while (!_closed)
            {
                try
                {
                    await viewer.SummaryAsync();
                    connected();
                    Close();
                    return;
                }
                catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or KeyNotFoundException or ArgumentException) { _text.Text = ex.Message; }
                await Task.Delay(TimeSpan.FromSeconds(3));
            }
        };
}
