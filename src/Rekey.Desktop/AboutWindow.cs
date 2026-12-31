using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>Which program this is, who made it, and what it is for.</summary>
public sealed class AboutWindow : Window
{
    public AboutWindow()
    {
        Title = About.Title;
        Icon = new WindowIcon(Avalonia.Platform.AssetLoader.Open(new Uri("avares://rekey-desktop/rekey-desktop.ico")));
        (Width, SizeToContent, MaxHeight, CanResize, Background, Foreground) = (560, SizeToContent.Height, 760, false, Look.Page, Look.Ink);
        (CanMinimize, CanMaximize) = (false, false);
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        TitleBar.Apply(this);

        using var icon = Avalonia.Platform.AssetLoader.Open(new Uri("avares://rekey-desktop/rekey-desktop.ico"));
        var top = new StackPanel
        {
            Orientation = Orientation.Horizontal, Spacing = 14,
            Children =
            {
                new Image { Source = new Avalonia.Media.Imaging.Bitmap(icon), Width = 56, Height = 56 },
                new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { new TextBlock { Text = About.Title, FontSize = 20, FontWeight = FontWeight.SemiBold, Foreground = Look.Title }, Text(ViewerTitle.Purpose, Look.Muted) } },
            },
        };
        var facts = new Grid { ColumnDefinitions = new ColumnDefinitions("100,*"), RowSpacing = 4 };
        foreach (var (name, value) in About.Facts("desktop viewer").Append(("Created by", $"{About.Creator} ({About.CreatorUrl.Replace("https://", "")}), with {About.With}")))
        {
            facts.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            Control label = Text(name, Look.Muted), text = new SelectableTextBlock { Text = value, TextWrapping = TextWrapping.Wrap };
            foreach (var c in new[] { label, text }) Grid.SetRow(c, facts.RowDefinitions.Count - 1);
            Grid.SetColumn(text, 1);
            facts.Children.AddRange([label, text]);
        }
        var copyright = Text(About.Copyright);
        copyright.FontWeight = FontWeight.SemiBold;
        var close = new Button { Content = "Close", IsCancel = true, IsDefault = true, HorizontalAlignment = HorizontalAlignment.Right };
        close.Classes.Add("accent");
        close.Click += (_, _) => Close();
        Content = new ScrollViewer { Content = new StackPanel { Margin = new Thickness(24), Spacing = 12, Children = { top, Text($"{About.What} {About.Rules}"), facts, copyright, Text(About.Parts, Look.Muted), Text(About.Marks, Look.Muted), close } } };
    }

    private static TextBlock Text(string text, IBrush? color = null) => new() { Text = text, TextWrapping = TextWrapping.Wrap, Foreground = color ?? Look.Ink };
}
