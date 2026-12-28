using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>
/// The Remediation panel: scripts that put new secrets into the config files of each host, for every selected row.
/// One control for the life of the window, so what is being typed survives when the panel moves. It only reads while it can be seen.
/// </summary>
public sealed class RemediationCard : Decorator
{
    private static readonly IBrush Bad = Brush.Parse("#b3261e");
    private readonly IFindings _viewer;
    private readonly TextBlock _about = new() { FontSize = 16, FontWeight = FontWeight.SemiBold, Foreground = Look.Title, TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _error = new() { Foreground = Bad, TextWrapping = TextWrapping.Wrap, IsVisible = false };
    private readonly RadioButton _all = new() { GroupName = "remedy-scope", IsChecked = true }, _one = new() { GroupName = "remedy-scope" };
    private readonly StackPanel _pick = new() { Spacing = 2, IsVisible = false }, _covers = new() { Spacing = 2 }, _others = new() { Spacing = 4 }, _machineKeys = new() { Spacing = 8 };
    private readonly List<RemediationLeftOut> _included = []; // with another secret, but asked for
    private readonly StackPanel _body = new() { Spacing = 8, Margin = new Thickness(14) }, _inputs = new() { Spacing = 8 }, _places = new() { Spacing = 4 }, _results = new() { Spacing = 6 };
    private readonly CheckBox _group = new() { Content = "Also the credentials linked with them", IsChecked = true }, _ask = new() { Content = "Keep the new values out of the scripts; they ask when they run" }, _show = new() { Content = "Show what I type" };
    private readonly Button _generate = new(), _add = new() { Content = "Add to collection" };
    private readonly RemediationCollection _collected = new();
    private readonly StackPanel _collection = new() { Spacing = 4 };
    private readonly Dictionary<long, (TextBox New, TextBox Again)> _boxes = [];
    private readonly Dictionary<long, MachineKeyChoice> _algorithms = []; // by set of machine keys
    private readonly Dictionary<long, string> _generated = []; // not typed, so other algorithms can replace them
    private IReadOnlyCollection<long> _ids = [], _selected = [];
    private long? _open;
    private RemediationPlan _plan = RemediationPlan.None;
    private IReadOnlyList<RemediationScript> _scripts = [];
    private string _shown = "";
    private int _generation;

    public RemediationCard(IFindings viewer)
    {
        _viewer = viewer;
        var steps = new StackPanel { Spacing = 4, Children = { Text("⚠ " + RemediationAdvice.Title, 17, true, Bad), Text(RemediationAdvice.Text, bold: true) } };
        steps.Children.AddRange(RemediationAdvice.Steps.Select((s, i) => Text($"{i + 1}. {s}")));
        steps.Children.Add(Text(RemediationAdvice.Bound));
        _generate.Classes.Add("accent");
        _add.Click += async (_, _) => await AddAsync();
        _generate.Click += async (_, _) => await GenerateAsync();
        _group.IsCheckedChanged += async (_, _) => { if (_group.IsChecked != true) _included.Clear(); Forget(); await LoadAsync(); };
        _ask.IsCheckedChanged += (_, _) => { Forget(); Asked(); };
        _pick.Children.AddRange([Text("Remediate", bold: true), _all, _one]);
        _one.IsCheckedChanged += async (_, _) => await UseAsync();
        _show.IsCheckedChanged += (_, _) => { foreach (var (a, b) in _boxes.Values) a.PasswordChar = b.PasswordChar = Hidden; };
        _body.Children.AddRange([
            _about,
            new Border { Background = Brush.Parse("#fdecea"), BorderBrush = Bad, BorderThickness = new Thickness(2), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 12), Child = steps },
            _pick, _covers, _error, _group, _others, _ask, _machineKeys, _inputs, _show, _places, _add, _collection, _generate, _results,
        ]);
        Child = _body;
        AttachedToVisualTree += async (_, _) => await LoadAsync();
    }

    private char Hidden => _show.IsChecked == true ? default : '●';

    /// <summary>What it can be for: all the selected rows, or only the credential shown. The person picks when those differ.</summary>
    public Task ForAsync(IReadOnlyCollection<long> selected, long? open)
    {
        (_selected, _open) = (selected.ToList(), open);
        _pick.IsVisible = open is not null && selected.Count > 0 && !(selected.Count == 1 && selected.Contains(open.Value));
        if (!_pick.IsVisible) _all.IsChecked = true; // the next rows selected are meant to be used
        (_all.Content, _one.Content) = ("Only the " + SelectedText, "Only " + OpenText);
        return UseAsync();
    }

    private string SelectedText => _selected.Count == 1 ? $"selected row (#{_selected.First()})" : $"{_selected.Count} selected rows";
    private string OpenText => $"the one shown (#{_open})";

    private async Task UseAsync()
    {
        var all = _selected.Count > 0 && !(_pick.IsVisible && _one.IsChecked == true);
        IReadOnlyCollection<long> ids = all ? _selected : _open is { } o ? [o] : [];
        _about.Text = ids.Count == 0 ? "Select a row in the list" + (_collected.Entries.Count > 0 ? $" ({_collected.Entries.Count} collected)" : "") : "Remediation for " + (all ? SelectedText : OpenText) + (_collected.Entries.Count > 0 ? $", {_collected.Entries.Count} collected" : "");
        if (_generation != _viewer.Generation && _collected.Entries.Count > 0) { _collected.Clear(); DrawCollection(); } // it was for another project
        if (_generation == _viewer.Generation && ids.ToHashSet().SetEquals(_ids)) return;
        (_ids, _generation) = (ids.ToList(), _viewer.Generation);
        Clear(); // what was typed was for other credentials
        await LoadAsync();
    }

    /// <summary>Reads again where the secrets are, when it can be seen. Keeps what was typed.</summary>
    public async Task LoadAsync()
    {
        if (TopLevel.GetTopLevel(this) is null) return;
        await Try(async () =>
        {
            var ids = _ids;
            var plan = await _viewer.PlanRemediationAsync([.. ids, .. _included.Select(o => o.CredentialId)], _group.IsChecked == true);
            if (!ReferenceEquals(ids, _ids)) return; // other rows were selected meanwhile
            _plan = plan;
            var shown = System.Text.Json.JsonSerializer.Serialize(plan);
            if (shown == _shown) return;
            _shown = shown;
            Draw();
        });
    }

    private void Clear()
    {
        _boxes.Clear();
        _algorithms.Clear();
        _generated.Clear();
        _machineKeys.Children.Clear();
        _included.Clear();
        _others.Children.Clear();
        _inputs.Children.Clear();
        _places.Children.Clear();
        _covers.Children.Clear();
        (_plan, _shown, _show.IsChecked) = (RemediationPlan.None, "", false);
        Forget();
    }

    private void Forget()
    {
        _scripts = [];
        _results.Children.Clear();
        _error.IsVisible = false;
    }

    private void Draw()
    {
        Forget();
        var items = _plan.Items.Where(i => i.Places > 0).OrderBy(i => i.MachineKey?.Set ?? i.Key).ToList(); // the keys of one machineKey after each other
        _covers.Children.Clear();
        if (_ids.Count > 0) _covers.Children.Add(Text("To enter now:", bold: true));
        _covers.Children.AddRange(_plan.Items.Select(i => Text($"• {i.Label}  " + (i.Places == 0 ? "(by hand, see below)" : $"({i.Places} place(s))"))));
        _others.Children.Clear();
        if (_plan.LeftOut.Count + _included.Count > 0) _others.Children.Add(Text("⚠ " + RemediationAdvice.LeftOut, color: Bad));
        foreach (var o in _plan.LeftOut.Concat(_included).OrderBy(o => o.CredentialId))
        {
            var box = new CheckBox { Content = Text($"{o.Label} on {o.Hosts}"), IsChecked = _included.Contains(o) };
            Avalonia.Automation.AutomationProperties.SetName(box, $"Include {o.Label}");
            box.IsCheckedChanged += async (_, _) => { if (box.IsChecked == true) _included.Add(o); else _included.Remove(o); Forget(); await LoadAsync(); };
            _others.Children.Add(box);
        }
        foreach (var gone in _boxes.Keys.Except(items.Select(i => i.Key)).ToList()) _boxes.Remove(gone);
        foreach (var p in _inputs.Children.OfType<Grid>()) p.Children.Clear(); // the boxes that stay move to the new rows
        _inputs.Children.Clear();
        if (items.Count > 0) _inputs.Children.Add(Text("Enter the new value as it is, without quoting or escaping: the scripts do that for each file." + (items.Count > 1 ? " Leave one empty to skip it." : ""), color: Look.Muted));
        foreach (var i in items)
        {
            if (!_boxes.TryGetValue(i.Key, out var box)) _boxes[i.Key] = box = (Box("New value", i.Key), Box("Again", i.Key));
            _inputs.Children.Add(Text($"{i.Label}  ({i.Places} place(s))", bold: true));
            if (i.Warning is not null) _inputs.Children.Add(Text("⚠ " + i.Warning, color: Bad));
            var row = new Grid { ColumnDefinitions = new ColumnDefinitions("*,8,*"), Children = { box.New, box.Again } };
            Grid.SetColumn(box.Again, 2);
            _inputs.Children.Add(row);
        }
        DrawMachineKeys();
        _places.Children.Clear();
        if (_plan.Edits.Count > 0) _places.Children.Add(Text("What the scripts change (back up the files first)", bold: true));
        else if (_ids.Count > 0) _places.Children.Add(Text("There is no place here that a script can change.", color: Look.Muted));
        foreach (var h in _plan.Edits.GroupBy(e => e.Host))
        {
            _places.Children.Add(Text(h.Key, bold: true, color: Look.Title));
            foreach (var f in h.GroupBy(e => e.File))
            {
                _places.Children.Add(Text("• " + f.Key));
                _places.Children.Add(Text("   " + string.Join(", ", f.Select(e => e.Label).Distinct()), 12, color: Look.Muted));
            }
        }
        if (_plan.Manual.Count > 0) _places.Children.Add(Text("To change by hand", bold: true));
        foreach (var m in _plan.Manual) _places.Children.Add(Text($"• {m.Host}, #{m.CredentialId}: {m.Place}\n   {m.Step}"));
        if (_plan.HandItems.Count > 0) _places.Children.Add(Text("The script for a host lists these too, with commands to go to the folder and open the file.", color: Look.Muted));
        _ask.IsVisible = items.Count > 0;
        _add.IsVisible = items.Count + _plan.HandItems.Count > 0;
        Asked();
        DrawCollection();
    }

    private void Asked()
    {
        _inputs.IsVisible = _show.IsVisible = _boxes.Count > 0 && _ask.IsChecked != true;
        foreach (var b in _machineKeys.Children.OfType<Border>().Select(b => b.Child).OfType<StackPanel>().SelectMany(p => p.Children).OfType<Button>()) b.IsVisible = _ask.IsChecked != true; // there is nothing to fill in then
    }

    /// <summary>The keys that get the same new value: those of one site, or of a computer, on all hosts of its web farm.</summary>
    private long SetOf(RemediationItem i) => i.MachineKey!.Set;

    private List<RemediationItem> MachineKeys => [.. _plan.Items.Where(i => i.Places > 0 && i.MachineKey is not null).OrderBy(i => i.MachineKey!.Set)];

    /// <summary>Those whose key wasn't typed.</summary>
    private List<RemediationItem> Generated(IEnumerable<RemediationItem> keys) =>
        [.. keys.Where(k => _boxes.TryGetValue(k.Key, out var b) && _generated.GetValueOrDefault(k.Key) is { } g && b.New.Text == g && b.Again.Text == g)];

    private void DrawMachineKeys()
    {
        _machineKeys.Children.Clear();
        _machineKeys.Children.AddRange(MachineKeys.GroupBy(SetOf).Select(g => MachineKeyBox(g.Key, [.. g])));
        Asked();
    }

    private MachineKeyChoice ChoiceFor(long set) => _algorithms.GetValueOrDefault(set, MachineKeyChoice.Recommended);

    /// <summary>The algorithms for the keys of one machineKey, and the button that makes new ones.</summary>
    private Border MachineKeyBox(long set, List<RemediationItem> keys)
    {
        var make = new Button { Content = "Generate new keys" };
        make.Click += async (_, _) => await GenerateKeysAsync(set, keys);
        ComboBox Pick(string name, IReadOnlyList<(string Value, string Label)> from, string now, Func<string, MachineKeyChoice> with)
        {
            var box = new ComboBox { ItemsSource = from.Select(f => f.Label).ToList(), SelectedIndex = from.ToList().FindIndex(f => f.Value == now), HorizontalAlignment = HorizontalAlignment.Stretch };
            Avalonia.Automation.AutomationProperties.SetName(box, $"{name} for the machine key");
            box.SelectionChanged += async (_, _) =>
            {
                if (box.SelectedIndex < 0) return;
                _algorithms[set] = with(from[box.SelectedIndex].Value);
                Forget();
                // What a person typed stays.
                await GenerateKeysAsync(set, Generated(keys));
            };
            return box;
        }
        var choice = ChoiceFor(set);
        return new()
        {
            Background = Brush.Parse("#eaf4fd"), CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 10),
            Child = new StackPanel
            {
                Spacing = 6,
                Children =
                {
                    Text(MachineKeyChoice.Title(keys), bold: true), Text(MachineKeyChoice.Advice, 12, color: Look.Muted), Text(MachineKeyChoice.NowText(keys), 12, color: Look.Muted),
                    Text("Validation"), Pick("Validation", MachineKeyChoice.Validations, choice.Validation, v => ChoiceFor(set) with { Validation = v }),
                    Text("Decryption"), Pick("Decryption", MachineKeyChoice.Decryptions, choice.Decryption, v => ChoiceFor(set) with { Decryption = v }),
                    Text("Compatibility mode"), Pick("Compatibility mode", MachineKeyChoice.Compatibilities, choice.Compatibility, v => ChoiceFor(set) with { Compatibility = v }),
                    make,
                },
            },
        };
    }

    private Task GenerateKeysAsync(long set, List<RemediationItem> keys) => Try(() =>
    {
        foreach (var (item, key) in ChoiceFor(set).NewKeys(keys))
        {
            var (a, b) = _boxes[item];
            a.Text = b.Text = _generated[item] = key;
        }
        return Task.CompletedTask;
    });

    private TextBox Box(string hint, long key)
    {
        var b = new TextBox { PlaceholderText = hint, PasswordChar = Hidden };
        Avalonia.Automation.AutomationProperties.SetName(b, $"{hint} for #{key}");
        b.TextChanged += Typed;
        return b;
    }

    private void DrawCollection()
    {
        var entries = _collected.Entries;
        _collection.Children.Clear();
        _generate.Content = entries.Count > 0 ? "Generate scripts for the collection" : "Generate scripts";
        _generate.IsVisible = entries.Count > 0 || _plan.Edits.Count + _plan.HandItems.Count > 0;
        if (entries.Count == 0) return;
        _collection.Children.Add(Text($"Collected for the scripts ({entries.Count})", bold: true));
        foreach (var e in entries)
        {
            var remove = new Button { Content = "Remove", FontSize = 12, Padding = new Thickness(8, 3) };
            Avalonia.Automation.AutomationProperties.SetName(remove, $"Remove {e.Label}");
            remove.Click += async (_, _) => { _collected.Remove(e); await CollectionChangedAsync(); };
            var row = new DockPanel { Children = { remove, Text($"  {e.Label}  " + e.State) } };
            DockPanel.SetDock(remove, Avalonia.Controls.Dock.Left);
            _collection.Children.Add(row);
        }
        _collection.Children.Add(Text("Select other rows to add more. The new values are kept in memory only, until you remove them or close the viewer.", 12, color: Look.Muted));
        var clear = new Button { Content = "Clear collection" };
        clear.Click += async (_, _) => { _collected.Clear(); await CollectionChangedAsync(); };
        _collection.Children.Add(clear);
    }

    private Task CollectionChangedAsync()
    {
        Forget();
        DrawCollection();
        return UseAsync();
    }

    /// <summary>Moves what is entered into the collection. False when nothing was.</summary>
    private async Task<bool> CollectAsync()
    {
        var ask = _ask.IsChecked == true;
        var items = _plan.Items.Where(i => i.Places > 0 && _boxes.ContainsKey(i.Key)).ToList();
        if (!ask)
        {
            if (items.FirstOrDefault(i => (_boxes[i.Key].New.Text ?? "") != (_boxes[i.Key].Again.Text ?? "")) is { } wrong) throw new ArgumentException($"The two values for {wrong.Label} are not the same.");
            items.RemoveAll(i => string.IsNullOrEmpty(_boxes[i.Key].New.Text));
        }
        if (items.Count == 0 && (_plan.Edits.Count > 0 || _plan.HandItems.Count == 0)) return false;
        var entries = items.Select(i => new RemediationEntry(i.CredentialIds, i.Label, ask ? null : _boxes[i.Key].New.Text) { MachineKey = i.MachineKey is not null ? ChoiceFor(SetOf(i)) : null })
            .Concat(_plan.HandItems.Select(i => new RemediationEntry(i.CredentialIds, i.Label, null) { ByHand = true })).ToList();
        await _viewer.CheckRemediationAsync(entries);
        foreach (var e in entries) _collected.Add(e);
        _generated.Clear();
        foreach (var (a, b) in _boxes.Values)
        {
            // Without the change event, which comes later and would clear the scripts made now.
            a.TextChanged -= Typed;
            b.TextChanged -= Typed;
            a.Text = b.Text = "";
            Avalonia.Threading.Dispatcher.UIThread.Post(() => { a.TextChanged += Typed; b.TextChanged += Typed; }, Avalonia.Threading.DispatcherPriority.Background);
        }
        await CollectionChangedAsync();
        return true;
    }

    private void Typed(object? sender, TextChangedEventArgs e) => Forget();

    private Task AddAsync() => Try(async () =>
    {
        Forget();
        if (!await CollectAsync()) throw new ArgumentException("Enter at least one new value.");
    });

    private Task GenerateAsync() => Try(async () =>
    {
        Forget();
        // What is entered but not added yet belongs in as well. With a collection, "ask" alone adds nothing: it would add every row looked at.
        if (_ask.IsChecked != true || _collected.Entries.Count == 0) await CollectAsync();
        _scripts = await _viewer.MakeRemediationAsync(_collected.Entries.ToList());
        _results.Children.Add(Text("⚠ Back up first, then dry run, then apply. " + (_collected.Entries.Any(e => e.Value is not null) ? RemediationAdvice.Holds : ""), bold: true, color: Bad));
        _results.Children.AddRange(_scripts.Select(s => Text($"{s.FileName}  ({s.Host}, {s.Places} place(s))")));
        var save = new Button { Content = _scripts.Count == 1 ? "Save the script..." : $"Save the {_scripts.Count} scripts..." };
        save.Click += async (_, _) => await Try(async () =>
        {
            if (TopLevel.GetTopLevel(this)?.StorageProvider is not { } storage) return;
            var picked = await storage.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = "Folder for the remediation scripts", SuggestedStartLocation = await Folders.StartAsync(storage) });
            if (picked is [var folder] && folder.TryGetLocalPath() is { } path) await SaveToAsync(path);
        });
        _results.Children.Add(save);
    });

    /// <summary>Saves the generated scripts (also used by the headless render test).</summary>
    public async Task SaveToAsync(string folder)
    {
        foreach (var s in _scripts) await s.SaveAsync(folder);
        _results.Children.Add(Text($"Saved to {folder}. Do a dry run before you apply one.", color: Look.Good));
        var show = new Button { Content = "Open the folder" };
        show.Click += async (_, _) => await Try(async () => { if (await Folders.OpenAsync(TopLevel.GetTopLevel(this), folder) is { } problem) throw new InvalidOperationException(problem); });
        _results.Children.Add(show);
    }

    private async Task Try(Func<Task> f)
    {
        try { await f(); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException or IOException or UnauthorizedAccessException or System.Data.Common.DbException) { (_error.Text, _error.IsVisible) = (ex.Message, true); }
    }

    private static SelectableTextBlock Text(string text, double size = 13, bool bold = false, IBrush? color = null) =>
        new() { Text = text, FontSize = size, FontWeight = bold ? FontWeight.SemiBold : FontWeight.Normal, Foreground = color ?? Look.Ink, TextWrapping = TextWrapping.Wrap };
}
