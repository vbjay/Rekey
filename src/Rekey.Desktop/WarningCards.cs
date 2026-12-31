using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>Draws the warnings. Every kind has its own card; all share the frame.</summary>
public sealed class WarningCards(Func<long, Task> openCredential, Func<string, Task>? openHost, Func<ViewerWarning, Task> close, Func<string, Task> allowHost, Func<string, Task> openVault)
{
    private static readonly IBrush Amber = Look.Status(CredentialStatus.NeedsRotation).Text, Red = Brush.Parse("#b3261e");

    /// <summary>What draws which kind of warning, and the color of its edge.</summary>
    private static readonly Dictionary<Type, (IBrush Edge, Func<WarningCards, ViewerWarning, Control[]> Body)> Kinds = new()
    {
        [typeof(HeldUploadWarning)] = (Amber, (c, w) => c.HeldUpload(((HeldUploadWarning)w).Upload)),
        [typeof(StillInUseWarning)] = (Red, (c, w) => c.StillInUse((StillInUseWarning)w)),
        [typeof(ScanErrorsWarning)] = (Amber, (c, w) => c.ScanErrors((ScanErrorsWarning)w)),
        [typeof(LimitedScanWarning)] = (Amber, (c, w) => c.LimitedScan((LimitedScanWarning)w)),
        [typeof(AddressWarning)] = (Amber, (c, w) => c.Address((AddressWarning)w)),
        [typeof(WithinReachWarning)] = (Red, (c, w) => c.WithinReach((WithinReachWarning)w)),
        [typeof(CloudAccessWarning)] = (Red, (c, w) => c.CloudAccess((CloudAccessWarning)w)),
        [typeof(VaultWarning)] = (Amber, (c, w) => c.Vault((VaultWarning)w)),
    };

    public static IReadOnlyCollection<Type> Supported => Kinds.Keys;

    /// <param name="fill">As wide as the panel it is in, instead of all the same width.</param>
    public Control Card(ViewerWarning w, bool fill = false)
    {
        var (edge, body) = Kinds[w.GetType()];
        var stack = new StackPanel { Spacing = 6 };
        stack.Children.AddRange(body(this, w));
        var inside = new Panel { Children = { stack } };
        if (w.CanClose)
        {
            ((Control)stack.Children[0]).Margin = new Thickness(0, 0, 26, 0);
            inside.Children.Add(CloseButton(w, stack));
        }
        return new Border
        {
            Width = fill ? double.NaN : 440, Margin = new Thickness(0, 0, 10, 10), Padding = new Thickness(14, 10), Background = Brushes.White, Child = inside,
            BorderBrush = edge, BorderThickness = new Thickness(4, 1, 1, 1), CornerRadius = new CornerRadius(10),
        };
    }

    private Button CloseButton(ViewerWarning w, StackPanel card)
    {
        var x = new Button
        {
            Content = "×", FontSize = 16, Padding = new Thickness(7, 0, 7, 2), Margin = new Thickness(0, -4, -8, 0), Background = Brushes.Transparent, BorderThickness = new Thickness(0),
            HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Right, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Top,
        };
        Avalonia.Automation.AutomationProperties.SetName(x, "Close this warning");
        ToolTip.SetTip(x, w.AskBeforeClosing is null ? "Close" : "Close and delete the bundle");
        x.Click += async (_, _) =>
        {
            if (w.AskBeforeClosing is not { } question) { await close(w); return; }
            x.IsEnabled = false; // asks once
            var keep = new Button { Content = "Keep it" };
            var ask = new Border
            {
                Background = Brush.Parse("#fdecea"), CornerRadius = new CornerRadius(8), Padding = new Thickness(10, 8),
                Child = new StackPanel
                {
                    Spacing = 8,
                    Children = { Text(question), new StackPanel { Orientation = Avalonia.Layout.Orientation.Horizontal, Spacing = 8, Children = { Open("Delete bundle", () => close(w)), keep } } },
                },
            };
            keep.Click += (_, _) => { card.Children.Remove(ask); x.IsEnabled = true; };
            card.Children.Add(ask);
        };
        return x;
    }

    private Control[] HeldUpload(HeldUpload h)
    {
        var parts = new List<Control> { Top(h.Host ?? "Unknown host", h.CheckIn ? "Wants to send" : "Not loaded", h.ArrivedUtc, Amber), Text(h.Reason) };
        if (h is { NotListed: true, Host: { } host })
        {
            parts.Add(Text(h.HowToAllow));
            parts.Add(Open("Add to allowed hosts", () => allowHost(host)));
        }
        else if (h.AcceptCommand is not null)
        {
            var command = Text(h.AcceptCommand, size: 12);
            command.FontFamily = new FontFamily("Cascadia Mono,Consolas,DejaVu Sans Mono,monospace");
            parts.Add(Text("If you know where it came from, accept it:"));
            parts.Add(new Border { Background = Look.Page, CornerRadius = new CornerRadius(6), Padding = new Thickness(8, 6), Child = command });
        }
        parts.Add(Text(h.File, Look.Muted, 11));
        return [.. parts];
    }

    private Control[] StillInUse(StillInUseWarning w) =>
        [Top(w.Name, "Still in use", w.AtUtc, Red), Text(w.Where), Open($"Open #{w.CredentialId}", () => openCredential(w.CredentialId))];

    private Control[] ScanErrors(ScanErrorsWarning w) =>
    [
        Top(w.Host, "Scan errors", w.AtUtc, Amber),
        Text($"Its latest scan had {(w.Count == 1 ? "1 error" : $"{w.Count} errors")}, so secrets may be missing:"),
        Text(string.Join("\n", w.First.Select(e => "• " + e)) + (w.Count > w.First.Count ? $"\n...and {w.Count - w.First.Count} more." : ""), size: 12),
        .. OpenHost(w.Host),
    ];

    private Control[] WithinReach(WithinReachWarning w) => [Top(w.Host, "Within reach", w.AtUtc, Red), Text(WithinReachWarning.Text), .. w.Ways.Select(x => Text("• " + x)), .. OpenHost(w.Host)];

    private Control[] Address(AddressWarning w) => [Top(w.Host, "Address doesn't fit", w.AtUtc, Amber), Text(w.Problem), Text(AddressWarning.Advice), .. OpenHost(w.Host)];

    private Control[] LimitedScan(LimitedScanWarning w) => [Top(w.Host, "Limited rights", w.AtUtc, Amber), Text(w.Text), .. OpenHost(w.Host)];

    private Control[] CloudAccess(CloudAccessWarning w) =>
        [Top(w.Title, "Access compromised", w.AtUtc, Red, w.Cloud), .. new[] { w.Text, CloudAccessWarning.Next, w.NoneFoundText }.Where(t => t.Length > 0).Select(t => Text(t)), Open("Open " + w.Title, () => openVault(w.Cloud))];

    private Control[] Vault(VaultWarning w) => [Top(w.Title, "In a vault", w.AtUtc, Amber, w.Cloud), Text(w.Text), Text(w.Next), Open("Open " + w.Title, () => openVault(w.Cloud))];

    // Not on the host's own details.
    private Control[] OpenHost(string host) => openHost is null ? [] : [Open("Open host", () => openHost(host))];

    private static Control Top(string title, string tag, DateTime atUtc, IBrush color, string? cloud = null)
    {
        var name = Text(title);
        name.FontWeight = FontWeight.SemiBold;
        var right = new TextBlock { Text = $"{tag}  ·  {atUtc.ToLocalTime():g}", FontSize = 12, Foreground = color, Margin = new Thickness(10, 1, 0, 0) };
        DockPanel.SetDock(right, Avalonia.Controls.Dock.Right);
        var icon = Look.Clouds(cloud);
        DockPanel.SetDock(icon, Avalonia.Controls.Dock.Left);
        return new DockPanel { Children = { right, icon, name } };
    }

    private static SelectableTextBlock Text(string text, IBrush? color = null, double size = 13) => new() { Text = text, FontSize = size, Foreground = color ?? Look.Ink, TextWrapping = TextWrapping.Wrap };

    private static Button Open(string text, Func<Task> open)
    {
        var b = new Button { Content = text };
        b.Click += async (_, _) => await open();
        return b;
    }
}
