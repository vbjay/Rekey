using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Rekey.Core.Vaults;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>In the details of a credential: where in a vault it is kept, and when that last changed. Nothing here can show what is in the vault.</summary>
internal sealed class VaultCard : StackPanel
{
    private readonly IFindings _viewer;
    private readonly Func<Task> _changed;
    private readonly SelectableTextBlock _place = new() { FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap }, _text = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _message = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Button _check = new(), _unlink = new() { Content = "Take the link away" }, _open = new(), _list = new() { Content = "List" }, _link = new() { Content = "Link" };
    private readonly ComboBox _service = new() { ItemsSource = VaultServices.All.Select(VaultServices.Text).ToList(), SelectedIndex = 0 }, _item = new() { MaxWidth = 420 };
    private readonly TextBox _where = new() { MinWidth = 170 };
    private readonly WrapPanel _pick, _choose;
    private long _id;
    private VaultView? _vault;

    public VaultCard(IFindings viewer, Func<Task> changed)
    {
        (_viewer, _changed, Spacing) = (viewer, changed, 6);
        _pick = Line(_service, _where, _list);
        _choose = Line(_item, _link, new TextBlock { Text = "★ has the same name as this setting. Only you can tell whether it is the same secret.", Foreground = Look.Muted, TextWrapping = TextWrapping.Wrap });
        (_pick.IsVisible, _choose.IsVisible) = (false, false);
        Children.AddRange([_message, _place, _text, Line(_check, _unlink, _open), _pick, _choose, new TextBlock { Text = VaultView.Promise, Foreground = Look.Muted, TextWrapping = TextWrapping.Wrap }]);
        _service.SelectionChanged += (_, _) => { _where.PlaceholderText = Service == VaultServices.AzureKeyVault ? "Vault name" : "AWS region"; _choose.IsVisible = false; };
        _where.PlaceholderText = "Vault name";
        _check.Click += async (_, _) => await RunAsync(async () => await _viewer.CheckVaultAsync(_id));
        _unlink.Click += async (_, _) => await RunAsync(async () => { await _viewer.UnlinkVaultAsync(_id); return "The link is gone. Nothing changed in the vault."; });
        _open.Click += (_, _) => { (_pick.IsVisible, _choose.IsVisible) = (!_pick.IsVisible, false); Draw(); };
        _list.Click += async (_, _) => await RunAsync(async () =>
        {
            var choices = await _viewer.VaultItemsAsync(_id, Service, _where.Text ?? "", Account);
            _item.ItemsSource = choices.Select(c => new Choice(c)).ToList();
            _item.SelectedIndex = 0;
            _choose.IsVisible = choices.Count > 0;
            return choices.Count == 0 ? "There is nothing in that vault, or the sign-in may not see it." : null;
        });
        _link.Click += async (_, _) => await RunAsync(async () =>
        {
            if (_item.SelectedItem is not Choice picked) return null;
            var says = await _viewer.LinkVaultAsync(_id, Service, _where.Text ?? "", picked.Item.Name, Account);
            (_pick.IsVisible, _choose.IsVisible) = (false, false);
            return says;
        });
    }

    private sealed record Choice(VaultChoice Item)
    {
        public override string ToString() => (Item.SameName ? "★ " : "") + Item.Name;
    }

    private string Service => VaultServices.All[Math.Max(0, _service.SelectedIndex)];
    private string? Account => _vault?.Service == Service ? _vault.Account : null;

    /// <summary>What someone is typing stays when the same credential is shown again.</summary>
    public void Show(long id, VaultView? vault)
    {
        _vault = vault;
        if (id != _id)
        {
            (_id, _message.Text, _pick.IsVisible, _choose.IsVisible) = (id, null, false, false);
            if (vault is not null) (_service.SelectedIndex, _where.Text) = (VaultServices.All.ToList().IndexOf(vault.Service), vault.Where);
        }
        Draw();
    }

    private void Draw()
    {
        (_place.Text, _text.Text) = (_vault?.Place, _vault?.Text);
        _place.IsVisible = _text.IsVisible = _vault is not null;
        _message.IsVisible = !string.IsNullOrEmpty(_message.Text);
        _check.IsVisible = _vault is { Item: not null, Where.Length: > 0 };
        _check.Content = _vault?.Linked == true ? "Check again" : "Look it up";
        _unlink.IsVisible = _vault?.Linked == true;
        _open.Content = _pick.IsVisible ? "Close" : _vault?.Item is null ? "Pick the secret in a vault..." : "Pick another...";
    }

    private async Task RunAsync(Func<Task<string?>> work)
    {
        var id = _id;
        (IsEnabled, _message.Text) = (false, "Looking...");
        Draw();
        string? says;
        var failed = false;
        try { says = await work(); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException or InvalidDataException or System.Data.Common.DbException) { (says, failed) = (ex.Message, true); }
        IsEnabled = true;
        if (id != _id) return; // another credential was picked meanwhile
        _message.Text = says;
        _message.Foreground = failed ? Look.Host("compromised") : Look.Muted;
        if (!failed) await _changed();
        Draw();
    }

    private static WrapPanel Line(params Control[] controls)
    {
        var line = new WrapPanel { Orientation = Orientation.Horizontal };
        foreach (var c in controls) { c.Margin = new(0, 0, 8, 4); c.VerticalAlignment = VerticalAlignment.Center; line.Children.Add(c); }
        return line;
    }
}
