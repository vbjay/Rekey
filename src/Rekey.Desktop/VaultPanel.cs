using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Rekey.Core.Vaults;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>The secrets of one cloud: which ones have to be changed there, and when each was last changed. Nothing here can show a secret.</summary>
internal sealed class VaultPanel : StackPanel
{
    private const int Most = 200, MostKeys = 20;
    private readonly StackPanel _accessBody = new() { Spacing = 8 };
    private readonly Control _accessCard, _notYet = Text(VaultAccess.NotYet, Look.Host("compromised"), weight: FontWeight.SemiBold);
    private VaultAccess? _access;
    private readonly IFindings _viewer;
    private readonly string _cloud;
    private readonly Func<Task> _changed;
    private readonly Func<long, Task> _open;
    private readonly List<string> _services;
    private readonly TextBlock _notice = new() { TextWrapping = TextWrapping.Wrap, Padding = new Thickness(12, 9), FontSize = 13, IsVisible = false };
    private readonly TextBlock _summary = Text("", Look.Muted), _found = Text("", Look.Muted);
    private readonly StackPanel _followed = new() { Spacing = 10 }, _list = new() { Spacing = 8 };
    private readonly Button _all = new() { HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Center };
    private readonly ComboBox _service;
    private readonly TextBlock _signInText = Text("");
    private readonly StackPanel _steps = new() { Spacing = 8 };
    private readonly Button _get, _checkSignIn = new() { Content = VaultChecks.CheckSignIn };
    private VaultSignIn? _signIn;
    private bool _asking;
    private readonly TextBox _where, _filter = new() { PlaceholderText = "Filter by name", IsVisible = false };
    private IReadOnlyList<VaultRow> _rows = [];
    private IReadOnlyList<VaultSecret>? _secrets;
    private string _listedService = "", _listed = "";
    private string? _listedAs; // another account sees other secrets
    private long? _selected;
    private int _generation = -1;

    public VaultPanel(IFindings viewer, string cloud, Func<Task> changed, Func<long, Task> open)
    {
        (_viewer, _cloud, _changed, _open) = (viewer, cloud, changed, open);
        (Margin, Spacing, MaxWidth) = (new Thickness(12), 12, 620);
        _services = [.. VaultServices.All.Where(s => VaultServices.CloudOf(s) == cloud)];
        _service = new ComboBox { ItemsSource = _services.Select(VaultServices.Text).ToList(), SelectedIndex = 0, IsVisible = _services.Count > 1, HorizontalAlignment = HorizontalAlignment.Stretch };
        _where = new TextBox { PlaceholderText = VaultChecks.WhereLabel(cloud) };
        var get = new Button { Content = "Get list", HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Center };
        foreach (var b in new[] { _all, get }) b.Classes.Add("accent");
        _checkSignIn.Click += async (_, _) => await SignInAsync(again: true);
        AttachedToVisualTree += async (_, _) => await SignInAsync(again: false); // the panel is opened
        _get = get;
        _all.Click += async (_, _) => await CheckAsync(VaultChecks.Open(_rows));
        get.Click += async (_, _) => await RunAsync(ListAsync);
        _service.SelectionChanged += (_, _) => { _secrets = null; DrawList(); };
        _where.TextChanged += (_, _) => DrawRows(); // a button names it
        _filter.TextChanged += (_, _) => DrawList();
        _accessCard = MainWindow.Card(VaultAccess.Title, _accessBody);
        Children.AddRange(
        [
            new StackPanel { Orientation = Orientation.Horizontal, Children = { Look.Clouds(cloud, 26), new TextBlock { Text = VaultServices.CloudText(cloud), FontSize = 17, FontWeight = FontWeight.SemiBold, Foreground = Look.Title, VerticalAlignment = VerticalAlignment.Center } } },
            _notice,
            _accessCard,
            MainWindow.Card(VaultChecks.SignInTitle, _signInText, _steps, _checkSignIn, Text(VaultView.Promise, Look.Muted)),
            MainWindow.Card(VaultChecks.FollowedTitle, _notYet, _summary, _all, _followed),
            MainWindow.Card(VaultChecks.ListTitle(cloud), _service, _where, get, _found, _filter, _list),
        ]);
        Draw();
    }

    private string Service => _services[Math.Max(0, _service.SelectedIndex)];
    private string Where => (_where.Text ?? "").Trim();

    public void Show(IReadOnlyList<VaultRow> rows, IReadOnlyList<VaultAccess> access)
    {
        if (IsEffectivelyVisible) _ = SignInAsync(again: false);
        var mine = rows.Where(r => VaultServices.CloudOf(r.Vault.Service) == _cloud).ToList();
        var other = _generation != _viewer.Generation;
        var gets = access.FirstOrDefault(a => a.Cloud == _cloud);
        if (!other && mine.SequenceEqual(_rows) && Equals(gets, _access)) return; // redrawing would take a button away under the pointer
        (_rows, _access) = (mine, gets);
        if (other) (_generation, _secrets, _notice.IsVisible) = (_viewer.Generation, null, false); // another project
        if (Where.Length == 0 && _rows.FirstOrDefault(r => r.Vault.Where.Length > 0) is { } first) SetPlace(first);
        Draw();
    }

    /// <summary>Asking takes seconds, so nothing waits for it.</summary>
    private async Task SignInAsync(bool again)
    {
        if (_asking) return;
        _asking = true;
        if (again) (_checkSignIn.IsEnabled, _checkSignIn.Content) = (false, "Checking...");
        VaultSignIn said;
        try { said = await _viewer.VaultSignInAsync(_cloud, again); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException) { said = new(VaultSignIn.Unknown, null, ex.Message); }
        (_asking, _checkSignIn.IsEnabled, _checkSignIn.Content) = (false, true, VaultChecks.CheckSignIn);
        if (said == _signIn) return;
        _signIn = said;
        if (said.IsOtherThan(_listedAs)) _secrets = null;
        if (Where.Length == 0) _where.Text = VaultChecks.Places(_rows, _signIn).FirstOrDefault();
        Draw();
    }

    // Nothing to press that can only fail.
    private bool CanLook => _signIn is { CanLook: true };

    private void DrawSignIn()
    {
        _signInText.Text = VaultChecks.SignInText(_cloud, _signIn);
        _signInText.Foreground = _signIn is { CanLook: false } ? Look.Status(CredentialStatus.NeedsRotation).Text : _signIn?.State == VaultSignIn.SignedIn ? Look.Good : Look.Muted;
        _steps.Children.Clear();
        var steps = VaultChecks.SignInSteps(_cloud, _viewer.Demo, _signIn);
        for (var i = 0; i < steps.Count; i++)
        {
            _steps.Children.Add(Text(steps.Count == 1 ? steps[i].Text : $"{i + 1}. {steps[i].Text}"));
            if (steps[i].Command is { } command)
                _steps.Children.Add(new Border { Background = Look.Code, CornerRadius = new CornerRadius(6), Padding = new Thickness(8, 5), Child = new SelectableTextBlock { Text = command, FontFamily = new FontFamily("Cascadia Mono,Consolas,DejaVu Sans Mono,monospace"), FontSize = 12, TextWrapping = TextWrapping.Wrap } });
        }
        (_get.IsEnabled, _all.IsEnabled) = (CanLook, CanLook);
    }

    /// <summary>The credential in the details, which can be linked to a secret in the list.</summary>
    public void Select(long? id)
    {
        if (_selected == id) return;
        _selected = id;
        Draw();
    }

    private void SetPlace(VaultRow r) => (_service.SelectedIndex, _where.Text) = (_services.IndexOf(r.Vault.Service), r.Vault.Where);

    private void Draw() { DrawSignIn(); DrawAccess(); DrawRows(); DrawList(); }

    private void DrawAccess()
    {
        _accessBody.Children.Clear();
        _notYet.IsVisible = _access is { Compromised.Count: > 0 };
        _accessCard.IsVisible = _access is { Any: true };
        if (_access is not { Any: true } a) return;
        var (todo, open) = (Look.Status(CredentialStatus.NeedsRotation).Text, a.Keys.Any(k => k.ToRotate));
        if (a.Compromised.Count > 0) _accessBody.Children.Add(Text(a.CompromisedText, Look.Host("compromised"), weight: FontWeight.SemiBold));
        if (a.Keys.Count > 0) _accessBody.Children.Add(Text(a.Text, open ? todo : Look.Good));
        foreach (var k in a.Keys.Take(MostKeys))
        {
            var status = Look.Status(k.Status);
            var pill = Look.Pill(k.Status, status.Back, status.Text);
            DockPanel.SetDock(pill, Avalonia.Controls.Dock.Right);
            pill.VerticalAlignment = VerticalAlignment.Top;
            var card = new StackPanel { Spacing = 4, Children = { new DockPanel { Children = { pill, Text(k.Name, weight: FontWeight.SemiBold) } }, Text($"found on {string.Join(", ", k.Hosts)}", Look.Muted, 12) } };
            if (k.Note.Length > 0) card.Children.Add(Text(k.Note, k.Compromised ? Look.Host("compromised") : Look.Muted));
            if (k.How.Length > 0) card.Children.Add(Text(k.How));
            card.Children.Add(Line(Do($"Open #{k.Id}", () => _open(k.Id))));
            _accessBody.Children.Add(new Border { Child = card, Padding = new Thickness(0, 8, 0, 0), BorderBrush = Look.Line, BorderThickness = new Thickness(0, 1, 0, 0) });
        }
        if (a.Keys.Count > MostKeys) _accessBody.Children.Add(Text($"And {a.Keys.Count - MostKeys} more.", Look.Muted));
        if (a.ShowsHow) _accessBody.Children.Add(Text(a.How));
        if (a.NoneFound.Count > 0) _accessBody.Children.Add(Text(a.NoneFoundText, todo));
        foreach (var hint in a.Reach) _accessBody.Children.Add(Text(hint, Look.Muted));
    }

    private void DrawRows()
    {
        var open = VaultChecks.Open(_rows);
        _summary.Text = VaultChecks.Summary(_rows, _cloud);
        (_all.IsVisible, _all.Content) = (open.Count > 0, open.Count > 0 ? VaultChecks.AllLabel(open) : null);
        _followed.Children.Clear();
        foreach (var r in _rows)
        {
            var status = Look.Status(r.Status);
            var pill = Look.Pill(r.Status, status.Back, status.Text);
            DockPanel.SetDock(pill, Avalonia.Controls.Dock.Right);
            pill.VerticalAlignment = VerticalAlignment.Top;
            var card = new StackPanel { Spacing = 4, Children = { new DockPanel { Children = { pill, Text(r.Vault.Item ?? r.Vault.Where, weight: FontWeight.SemiBold) } }, Text(r.Subtitle, Look.Muted, 12) } };
            if (r.Vault.CheckedAt is not null) card.Children.Add(Text(r.Vault.Text));
            card.Children.Add(Text(r.Next, r.Vault.Newer ? Look.Good : r.ToRotate ? Look.Status(CredentialStatus.NeedsRotation).Text : Look.Muted));
            var buttons = Line();
            if (r.CanCheck) buttons.Children.Add(Do(r.Unknown ? "Look it up" : "Check again", () => CheckAsync([r]), CanLook));
            else if (r.Vault.Item is { } item)
            {
                var look = Do($"Look it up in {(Where.Length == 0 ? "the region below" : Where)}", () => LinkAsync(r.Id, r.Vault.Service, Where, item));
                look.IsEnabled = CanLook && Where.Length > 0;
                buttons.Children.Add(look);
            }
            else buttons.Children.Add(Do("Get its list", async () => { SetPlace(r); await RunAsync(ListAsync); await _open(r.Id); }, CanLook));
            buttons.Children.Add(Do($"Open #{r.Id}", () => _open(r.Id)));
            if (r is { Reference: false, Vault.Linked: true }) buttons.Children.Add(Do("Take the link away", () => UnlinkAsync(r.Id)));
            card.Children.Add(buttons);
            _followed.Children.Add(new Border { Child = card, Padding = new Thickness(0, 8, 0, 0), BorderBrush = Look.Line, BorderThickness = new Thickness(0, 1, 0, 0) });
        }
    }

    private void DrawList()
    {
        _list.Children.Clear();
        (_found.IsVisible, _filter.IsVisible) = (_secrets is not null, _secrets?.Count > 15);
        if (_secrets is not { } secrets) return;
        var shown = secrets.Where(s => s.Name.Contains((_filter.Text ?? "").Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
        _found.Text = secrets.Count == 0 ? "There is nothing in it, or your sign-in may not see it."
            : $"{secrets.Count} in {_listed}{(_listedAs is null ? "" : $", as seen by {_listedAs}")}. ★ goes by the same name as a finding. Only you can tell whether it is the same secret."
              + (_selected is { } s ? $" To link #{s}, which is selected in the list, press 'Link #{s}' at its secret." : "")
              + (shown.Count > Most ? $" These are the first {Most} of {shown.Count}. Filter by name to see others." : "");
        foreach (var x in shown.Take(Most))
        {
            var lines = new StackPanel { Spacing = 3, Children = { Text(x.Name, weight: FontWeight.SemiBold), Text(x.Changed is null ? "no date" : "last changed " + VaultView.Day(x.Changed), Look.Muted, 12) } };
            foreach (var k in x.Known) lines.Children.Add(Line(Text("Kept here:"), Do($"Open #{k.Id}", () => _open(k.Id))));
            foreach (var m in x.Maybe) lines.Children.Add(Line(Text($"★ {m.Name}"), Do($"Open #{m.Id}", () => _open(m.Id)), Do($"Link #{m.Id}", () => LinkAsync(m.Id, _listedService, _listed, x.Name), CanLook)));
            if (_selected is { } id && x.Known.Concat(x.Maybe).All(k => k.Id != id)) lines.Children.Add(Line(Do($"Link #{id}", () => LinkAsync(id, _listedService, _listed, x.Name), CanLook)));
            _list.Children.Add(new Border { Child = lines, Padding = new Thickness(0, 6, 0, 0), BorderBrush = Look.Line, BorderThickness = new Thickness(0, 1, 0, 0) });
        }
    }

    private async Task<(string?, bool)> ListAsync()
    {
        var (service, where) = (Service, Where);
        _secrets = null;
        DrawList();
        var got = await _viewer.VaultSecretsAsync(service, where);
        (_listedService, _listed, _filter.Text, _secrets) = (service, where, "", got);
        _listedAs = _signIn?.Who;
        return (null, false);
    }

    private Task CheckAsync(IReadOnlyList<VaultRow> rows) => RunAsync(async () =>
    {
        var (text, failed) = await VaultChecks.RunAsync(_viewer, rows, says => Say(says, false));
        await _changed();
        return (text, failed);
    });

    private Task LinkAsync(long id, string service, string where, string item) => RunAsync(async () =>
    {
        var says = await _viewer.LinkVaultAsync(id, service, where, item, null);
        _secrets = _secrets?.Select(s => s with { Known = s.Name == item ? [.. s.Known, new(id, "")] : [.. s.Known.Where(k => k.Id != id)], Maybe = [.. s.Maybe.Where(m => m.Id != id)] }).ToList();
        await _changed();
        return ($"#{id}: {says}", false);
    });

    private Task UnlinkAsync(long id) => RunAsync(async () =>
    {
        await _viewer.UnlinkVaultAsync(id);
        _secrets = _secrets?.Select(s => s with { Known = [.. s.Known.Where(k => k.Id != id)] }).ToList();
        await _changed();
        return ("The link is gone. Nothing changed in the vault.", false);
    });

    private void Say(string? text, bool failed)
    {
        (_notice.Text, _notice.IsVisible) = (text, !string.IsNullOrEmpty(text));
        (_notice.Foreground, _notice.Background) = failed ? (Look.Host("compromised"), Brushes.White) : (Look.Good, Look.GoodPanel);
    }

    private async Task RunAsync(Func<Task<(string?, bool)>> work)
    {
        if (!IsEnabled) return;
        IsEnabled = false;
        Say("Looking...", false);
        var bad = true;
        try { (var text, bad) = await work(); Say(text, bad); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException or InvalidDataException or System.Data.Common.DbException) { Say(ex.Message, true); }
        finally { IsEnabled = true; }
        Draw();
        if (bad) await SignInAsync(again: false); // it may be over
    }

    private static Button Do(string text, Func<Task> go, bool on = true)
    {
        var b = new Button { Content = text, IsEnabled = on, Margin = new Thickness(0, 0, 8, 4) };
        b.Click += async (_, _) => await go();
        return b;
    }

    private static SelectableTextBlock Text(string text, IBrush? color = null, double size = 13, FontWeight weight = FontWeight.Normal) =>
        new() { Text = text, Foreground = color ?? Look.Ink, FontSize = size, FontWeight = weight, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center };

    private static WrapPanel Line(params Control[] controls)
    {
        var line = new WrapPanel { Orientation = Orientation.Horizontal, ItemSpacing = 4 };
        line.Children.AddRange(controls);
        return line;
    }
}
