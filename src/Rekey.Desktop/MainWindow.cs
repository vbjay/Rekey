using System.Text.Json;
using Avalonia;
using Avalonia.VisualTree;
using Avalonia.Collections;
using Avalonia.Controls;
using Avalonia.Controls.Templates;
using Avalonia.Data;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;
using Rekey.Core.Gathering;
using Rekey.Core.Logging;
using Rekey.Core.Models;
using Rekey.Core.Vaults;
using Rekey.Store;

namespace Rekey.Desktop;

/// <summary>
/// The desktop findings viewer: the same four views as the web viewer, with everything from the API.
/// Everything shown comes from gathered hosts, so it is only ever set as plain text (never parsed as markup).
/// </summary>
public sealed class MainWindow : Window
{
    private readonly IFindings _viewer;
    private readonly DispatcherTimer _refreshTimer;

    // header
    private readonly StackPanel _summary = new() { Orientation = Orientation.Horizontal, Spacing = 6, VerticalAlignment = VerticalAlignment.Center };
    private readonly TextBlock _refreshed = new() { VerticalAlignment = VerticalAlignment.Center, Foreground = Look.Muted };
    private readonly Border _demo = new()
    {
        IsVisible = false, Background = Brush.Parse("#ffb020"), BorderBrush = Brush.Parse("#c47a00"), BorderThickness = new Thickness(0, 0, 0, 2), Padding = new Thickness(16, 8),
        Child = new TextBlock { Text = ViewerTitle.DemoBanner, FontSize = 15, FontWeight = FontWeight.Bold, Foreground = Brush.Parse("#3d2500"), HorizontalAlignment = HorizontalAlignment.Center, TextWrapping = TextWrapping.Wrap },
    };
    private readonly CheckBox _auto = new() { Content = "Auto refresh", IsChecked = true };
    private readonly TextBlock _error = new() { Foreground = Brushes.Firebrick, TextWrapping = TextWrapping.Wrap, IsVisible = false };

    // credentials tab
    private readonly TextBox _search = new() { PlaceholderText = "Search name, server or login", Width = 260 };
    private readonly ComboBox _status = new() { Width = 150 }, _kind = new() { Width = 210 }, _host = new() { Width = 150 }, _confidence = new() { Width = 200 }, _groupBy = new() { Width = 230 };
    private readonly DataGrid _grid = Grid(true);
    private List<CredentialListRow> _rows = [];
    private CredentialGroupBy _rowsGroupedBy;
    private bool _reloading;
    private readonly TextBlock _picked = new() { FontWeight = FontWeight.SemiBold }, _notice = Muted(""), _groupsNotice = Muted("");
    private readonly TextBlock _linkNotice = new() { TextWrapping = TextWrapping.Wrap, Foreground = Look.Good, Background = Look.GoodPanel, Padding = new Thickness(12, 9), FontSize = 13, IsVisible = false };
    private readonly WrapPanel _checkBar = new() { ItemSpacing = 8, IsVisible = false };
    private readonly StackPanel _proposalsList = new() { Spacing = 6 };
    private readonly ListBox _resolutionsList = new() { MaxHeight = 260, Background = Brushes.White, BorderBrush = Look.ControlLine, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(7) };
    private readonly Button _link, _unlink, _clear, _undo, _undo2, _undo3, _merge, _apply;
    private readonly HashSet<long> _mergePick = [];
    private string? _groupsShown;
    private readonly StackPanel _detail = new() { Spacing = 6, Margin = new Thickness(14) };
    private CredentialDetail? _current;
    private readonly ComboBox _newStatus = new() { Width = 150 };
    private readonly TextBox _note = new() { PlaceholderText = "Note (ticket, who rotated it...)", Width = 170 };
    private readonly CheckBox _wholeGroup = new() { Content = "Whole linked group", IsChecked = true };

    // groups, hosts, dns
    private readonly StackPanel _groupsPanel = new() { Spacing = 10, Margin = new Thickness(12) };
    private readonly DataGrid _hostsGrid = Grid(false);
    private readonly ComboBox _bundlePick = new() { MinWidth = 380 };
    private readonly ScrollViewer _metadataScroll = new() { AllowAutoHide = false };
    private readonly TreeView _metadataTree = new() { Background = Brushes.Transparent };
    private readonly CheckBox _metadataAsText = new() { Content = "Plain text" };
    private readonly HashSet<string> _closedSections = [];
    private Button? _expandAll, _collapseAll;
    private readonly TextBox _metadata = new() { IsReadOnly = true, AcceptsReturn = true, FontFamily = new FontFamily("Cascadia Mono,Consolas,DejaVu Sans Mono,monospace"), FontSize = 12, TextWrapping = TextWrapping.Wrap };
    private IReadOnlyList<BundleView> _bundles = [];
    private readonly ListBox _suffixes = new() { MaxHeight = 130, Background = Brushes.White, BorderBrush = Look.ControlLine, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(7) };
    private readonly TextBox _newSuffix = new() { PlaceholderText = "corp.example.com" };
    private readonly TextBox _aliasName = new() { PlaceholderText = "Name (sql01.corp.example.com)" }, _aliasTarget = new() { PlaceholderText = "Is really: IP or other name" };
    private readonly CheckBox _live = new() { Content = "Also resolve from this machine" };

    private readonly TextBox _gathererName = new() { Text = "default", MaxLength = 40, PlaceholderText = "Name" };
    private readonly SelectableTextBlock _gathererResult = new() { TextWrapping = TextWrapping.Wrap, IsVisible = false };
    private Button? _buildGatherer, _openGatherer, _showGatherer, _showExport;
    private string? _gathererFolder, _exportFolder;
    private static readonly string[] Runtimes = [.. new[] { System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier, "win-x64", "linux-x64" }.Distinct()];
    private readonly ComboBox _gathererRuntime = new()
    {
        ItemsSource = Runtimes.Select(r => r switch { "win-x64" => "For Windows", "linux-x64" => "For Linux", _ => $"For {r}" }).ToList(), SelectedIndex = 0, HorizontalAlignment = HorizontalAlignment.Stretch,
    };
    private readonly TextBox _gathererHost = new() { MaxLength = 253, PlaceholderText = "Intake host name (optional)" };
    private (string? File, string Name, string Runtime)? _gathererMade;
    private string? _exported;
    private Button? _saveExport;
    private readonly Expander _warnings = new() { IsVisible = false, HorizontalAlignment = HorizontalAlignment.Stretch, Margin = new Thickness(12, 8, 12, 0) };
    private readonly TextBlock _queueText = new() { VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap };
    private readonly ProgressBar _queueBar = new() { Width = 220, MinWidth = 0, Height = 10, VerticalAlignment = VerticalAlignment.Center, IsVisible = false };
    private readonly Border _queueStrip = new() { IsVisible = false, BorderBrush = Look.Line, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(16, 6) };
    private readonly CancellationTokenSource _closed = new();
    private QueueStatus _queue = QueueStatus.Unknown;
    private DateTime _reloaded;
    private WarningList _warningsShown = WarningList.None;

    public MainWindow(IFindings viewer)
    {
        _viewer = viewer;
        _remediation = new RemediationCard(viewer);
        _azure = new VaultPanel(viewer, VaultServices.Azure, RefreshAsync, SelectCredentialAsync);
        _aws = new VaultPanel(viewer, VaultServices.Aws, RefreshAsync, SelectCredentialAsync);
        _connecting = new Border
        {
            Background = Brush.Parse("#66102a43"),
            Child = new Border
            {
                Background = Brushes.White, CornerRadius = new CornerRadius(10), Padding = new Thickness(24), Margin = new Thickness(24), MaxWidth = 560, MinWidth = 340,
                BoxShadow = BoxShadows.Parse("0 8 32 0 #40000000"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center,
                Child = new StackPanel { Spacing = 14, Children = { new TextBlock { Text = "Connecting", FontSize = 16, FontWeight = FontWeight.SemiBold }, _connectingText, new ProgressBar { IsIndeterminate = true } } },
            },
        };
        _link = Btn("Link selected", LinkSelectedAsync, accent: true);
        _unlink = Btn("Unlink selected", UnlinkSelectedAsync);
        _clear = Btn("Clear", () => { _grid.SelectedItems.Clear(); return Task.CompletedTask; });
        _undo = Btn("Undo linking", UndoAsync);
        _undo2 = Btn("Undo linking", UndoAsync);
        _undo3 = Btn("Undo linking", UndoAsync);
        _apply = Btn("Apply checked (0)", ApplyCheckedAsync, accent: true);
        _apply.IsEnabled = _apply.IsVisible = false;
        _checkBar.Children.Add(Btn("Check all", () => { CheckProposals(true); return Task.CompletedTask; }));
        _checkBar.Children.Add(Btn("Clear", () => { CheckProposals(false); return Task.CompletedTask; }));
        _merge = Btn("Merge checked groups", MergeAsync, accent: true);
        Width = 1400; Height = 860; MinWidth = 900; MinHeight = 560;
        SizeChanged += (_, _) => { if (_warnings.Content is ScrollViewer s) s.MaxHeight = WarningsHeight; };
        Title = ViewerTitle.Window(null);
        Icon = new WindowIcon(Avalonia.Platform.AssetLoader.Open(new Uri("avares://rekey-desktop/rekey-desktop.ico")));
        Background = Look.Page;
        Foreground = Look.Ink;
        TitleBar.Apply(this);

        _space = new Workspace([("Credentials", CredentialsTab()), ("Groups", GroupsTab()), ("Hosts", HostsTab())], 
            [
                new(ProjectSection, PanelOf(ProjectSection, ProjectCards(), Look.Side), Left: true), new(AllowedSection, PanelOf(AllowedSection, AllowedCards(), Look.Side), Left: true), new(DnsSection, PanelOf(DnsSection, DnsCards(), Look.Side), Left: true),
                new(AzureSection, PanelOf(AzureSection, _azure, Look.Side), Left: true), new(AwsSection, PanelOf(AwsSection, _aws, Look.Side), Left: true),
                new(Details, PanelOf(Details, new Panel { Children = { _detail, _hostDetail } }), Left: false), new(Remediation, PanelOf(Remediation, _remediation), Left: false),
                new(GettingStarted.Title, PanelOf(GettingStarted.Title, _guide, Look.Side), Left: false),
            ], WalkThrough, ["Credentials", Details], Icon) { Margin = new Thickness(12, 8, 12, 12) };
        Avalonia.Automation.AutomationProperties.SetName(_queueBar, "Bundles done");
        _queueStrip.Child = new WrapPanel { ItemSpacing = 14, LineSpacing = 4, Children = { new TextBlock { Text = "Bundle queue", FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center }, _queueBar, _queueText } };
        var main = new DockPanel
        {
            Children =
            {
                Dock(_demo, Avalonia.Controls.Dock.Top),
                Dock(Header(), Avalonia.Controls.Dock.Top),
                Dock(_queueStrip, Avalonia.Controls.Dock.Top),
                Dock(_error, Avalonia.Controls.Dock.Top),
                Dock(_warnings, Avalonia.Controls.Dock.Top),
                _space,
            },
        };
        Content = new Panel { Children = { main, _connecting } };
        KeyboardNavigation.SetTabNavigation(main, KeyboardNavigationMode.None); // nor the keyboard reaches what is covered
        _connecting.PropertyChanged += (_, e) => { if (e.Property == IsVisibleProperty) KeyboardNavigation.SetTabNavigation(main, KeyboardNavigationMode.Continue); };
        // A notice is about what was just done, so it doesn't wait for the panel to be shown again.
        _projectNotice.DetachedFromVisualTree += (_, _) => ProjectNotice("");
        _linkNotice.DetachedFromVisualTree += (_, _) => LinkNotice("");
        PanelsMoved();
        _space.Moved += PanelsMoved;
        _space.ViewsChanged += async () => { Notice(""); DetailsFollowViews(); await Guard(LoadTabAsync); };

        _refreshTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(10) };
        _refreshTimer.Tick += async (_, _) => { if (_auto.IsChecked == true) await RefreshAsync(); };
        Opened += async (_, _) => { if (!await ConnectedAsync()) return; await RefreshAsync(); _refreshTimer.Start(); _ = Task.Run(() => QueueStatus.FollowAsync(_viewer, QueueChangedAsync, _closed.Token)); };
        Closed += (_, _) => { _refreshTimer.Stop(); _closed.Cancel(); _space.CloseWindows(); };
    }

    private readonly SelectableTextBlock _connectingText = new() { Text = "Waiting for the API...", TextWrapping = TextWrapping.Wrap, FontSize = 14 };
    private readonly Border _connecting;

    /// <summary>
    /// Until the API answers, a box in front of everything says so, and why. That isn't a window of its own: in WSL, a window that opens while another one closes comes back
    /// to the front by itself at its next redraw, once someone has gone to another program.
    /// </summary>
    private async Task<bool> ConnectedAsync()
    {
        while (!_closed.IsCancellationRequested)
        {
            try
            {
                await _viewer.SummaryAsync();
                _connecting.IsVisible = false;
                return true;
            }
            catch (Exception ex) when (ex is InvalidOperationException or InvalidDataException or KeyNotFoundException or ArgumentException) { _connectingText.Text = ex.Message; }
            await Task.Delay(TimeSpan.FromSeconds(3));
        }
        return false;
    }

    /// <summary>Selects a tab by header and waits for it to load (also used by the headless render test).</summary>
    public async Task ShowTabAsync(string header)
    {
        _space.ShowView(header);
        await Guard(LoadTabAsync);
    }

    public async Task SelectCredentialAsync(long id)
    {
        await ShowTabAsync("Credentials");
        if (_space.PlaceOf(Details) != PanelPlace.Tab) _space.Show(Details);
        await PickAsync(_grid, _rows.FirstOrDefault(r => r.Credential.Id == id));
        DetailsFollowViews();
        ShowHost(false);
        await ShowDetailAsync(id);
    }

    /// <summary>Changes the credentials list's grouping (also used by the headless render test).</summary>
    public async Task GroupByAsync(CredentialGroupBy by)
    {
        _groupBy.SelectedIndex = CredentialGrouping.Options.ToList().FindIndex(o => o.Value == by);
        await LoadCredentialsAsync();
    }

    /// <summary>A grid whose tab has just come to the front ignores a selection until it is laid out.</summary>
    private static async Task PickAsync(DataGrid grid, object? item)
    {
        grid.UpdateLayout();
        grid.SelectedItem = item;
        if (Equals(grid.SelectedItem, item)) return;
        await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Background);
        grid.SelectedItem = item;
    }

    public async Task SelectHostAsync(string machine)
    {
        await ShowTabAsync("Hosts");
        if (_space.PlaceOf(Details) != PanelPlace.Tab) _space.Show(Details);
        HostRow? Row() => (_hostsGrid.ItemsSource as IEnumerable<HostRow>)?.FirstOrDefault(h => h.MachineName == machine);
        if (Row() is null) await RefreshAsync(); // it reported after the last refresh
        await PickAsync(_hostsGrid, Row());
        DetailsFollowViews();
        ShowHost(true);
        await LoadBundlesAsync(machine);
    }

    public Task PreviewDnsLinkingAsync() => Guard(() => PreviewAsync(_viewer.PreviewByDnsAsync(false)));

    /// <summary>Checks every row of the DNS and linking preview that can be linked and has no warning, or clears them all. <paramref name="warned"/>: also those with one (also used by the headless render test).</summary>
    public int CheckProposals(bool on, bool warned = false)
    {
        foreach (var p in _proposals) p.Checked = on && (p.Proposal.CanCheckAll || warned && p.Proposal.CanApply);
        ShowProposals(_proposals);
        return _proposals.Count(p => p.Checked);
    }

    private List<ProposalRow> _proposals = [];

    private async Task PreviewAsync(Task<IReadOnlyList<ProposalView>> preview)
    {
        ShowProposals((await preview).Select(p => new ProposalRow { Proposal = p }).ToList());
        LinkNotice(_proposals.Count == 0 ? "No matches found." : "");
    }

    private void ShowProposals(List<ProposalRow> rows)
    {
        _proposals = rows;
        _proposalsList.Children.Clear();
        _proposalsList.Children.AddRange(rows.Select(ProposalItem));
        _checkBar.IsVisible = _apply.IsVisible = rows.Count > 0;
        UpdateApply();
    }

    private void UpdateApply()
    {
        var n = _proposals.Count(p => p.Checked);
        _apply.Content = $"Apply checked ({n})";
        _apply.IsEnabled = n > 0;
    }

    private async Task ApplyCheckedAsync()
    {
        var n = await _viewer.ApplyProposalsAsync(_proposals.Where(p => p.Checked).Select(p => p.Proposal).ToList());
        ShowProposals(_proposals.Select(p => new ProposalRow { Proposal = p.Checked ? p.Proposal with { Result = "linked" } : p.Proposal }).ToList());
        await RefreshAsync();
        LinkNotice($"Applied {n} link(s).");
    }

    private Control ProposalItem(ProposalRow row)
    {
        var text = TwoLines(row.Proposal.Credentials, $"{row.Proposal.Result} · {row.Proposal.Method}: {row.Proposal.Reason}" + (row.Proposal.Warning is { } w ? $"\n⚠ {w}" : ""));
        if (!row.Proposal.CanApply) return text;
        var box = new CheckBox { IsChecked = row.Checked, MinWidth = 0, Content = text, HorizontalAlignment = HorizontalAlignment.Stretch };
        box.IsCheckedChanged += (_, _) => { row.Checked = box.IsChecked == true; UpdateApply(); };
        return box;
    }

    // ---------------------------------------------------------------- layout

    private Control Header()
    {
        var refresh = new Button { Content = "Refresh" };
        refresh.Click += async (_, _) => await RefreshAsync();
        var export = Btn("Export Markdown report", ExportReportAsync);
        return new Border
        {
            Background = Look.Bar, BorderBrush = Look.StrongLine, BorderThickness = new Thickness(0, 0, 0, 1), Padding = new Thickness(16, 11),
            Child = new TwoEnds(
                new WrapPanel { ItemSpacing = 16, LineSpacing = 8, Children = { new StackPanel { VerticalAlignment = VerticalAlignment.Center, Children = { _heading, new TextBlock { Text = ViewerTitle.Purpose, FontSize = 12, Foreground = Look.Muted } } }, _summary } },
                new WrapPanel { ItemSpacing = 10, LineSpacing = 8, Children = { LayoutMenu(), GathererMenu(), export, refresh, Btn("About", () => new AboutWindow().ShowDialog(this)), _auto, _refreshed } }),
        };
    }

    private Button LayoutMenu()
    {
        // _space is made after this menu.
        MenuItem Item(string text, Action go) { var m = new MenuItem { Header = text }; m.Click += (_, _) => go(); return m; }
        void Tabs(params string[] names) { foreach (var n in names) PlacePanel(n, PanelPlace.Tab); _space.Show(names[0]); }
        var close = Item("Close all popped-out windows", PutBackPanels);
        var menu = new MenuFlyout
        {
            Items =
            {
                Item("All panels as tabs", TabPanels), Item("All panels beside the list", ShowPanels), Item("Hide all panels at the edges", HidePanels),
                new Separator(), Item("Left panels as tabs", () => Tabs(AllowedSection, DnsSection, AzureSection, AwsSection, ProjectSection)), Item("Right panels as tabs", () => Tabs(Details, Remediation, GettingStarted.Title)),
                new Separator(), close, Item("Reset layout", ResetLayout),
            },
        };
        menu.Opening += (_, _) => close.IsEnabled = _space.AnyWindow;
        return new Button { Content = "Layout ▾", Flyout = menu };
    }

    /// <summary>Builds a rekey-scan that sends to this deployment's intake. The panel stays open until something outside it is clicked.</summary>
    private Button GathererMenu()
    {
        _buildGatherer = Wide(Btn("Build gatherer", BuildGathererAsync, accent: true));
        _openGatherer = Wide(Btn("Save it...", SaveGathererAsync, accent: true));
        _openGatherer.IsVisible = false;
        _showGatherer = Wide(Btn("Open its folder", async () => { if (_gathererFolder is { } f && await Folders.OpenAsync(this, f) is { } problem) _gathererResult.Text = problem; }));
        _showGatherer.IsVisible = false;
        var form = new StackPanel { Spacing = 8, Width = 340, Margin = new Thickness(6) };
        _folderList.ItemTemplate = new FuncDataTemplate<string>((f, _) => f is null ? null : new TextBlock { Text = ExtraFolders.Shown(f), TextWrapping = TextWrapping.Wrap });
        _removeFolder = Wide(Btn("Remove selected folder", () => ChangeFoldersAsync(async () => { if (_folderList.SelectedItem is string f) await _viewer.RemoveGathererFolderAsync(f); })));
        _removeFolder.IsVisible = false;
        _folderPart.Content = new StackPanel { Spacing = 8, Children = { _folderList, _removeFolder, _newFolders,
            Wide(Btn("Add folders", () => ChangeFoldersAsync(async () => { await _viewer.AddGathererFoldersAsync([_newFolders.Text ?? ""]); _newFolders.Text = ""; }))), _folderProblem,
            Muted("One per line. Every gatherer built from now on scans these besides the usual places. A computer that doesn't have one skips it.") } };
        _analyzerList.ItemTemplate = new FuncDataTemplate<ExtraAnalyzers>((a, _) =>
        {
            if (a is null) return null;
            var text = new TextBlock { Text = a.Text, TextWrapping = TextWrapping.Wrap };
            ToolTip.SetTip(text, a.Analyzers.Count > 0 ? string.Join("\n", a.Analyzers) : null);
            return text;
        });
        _addProject = Wide(Btn("Build and add selected", () => _analyzerList.SelectedItem is ExtraAnalyzers { CanAdd: true } a ? AddAnalyzersAsync(a.Project ?? a.Name, null) : Task.CompletedTask));
        _undoAnalyzers = Wide(Btn("Remove selected", () => ChangeAnalyzersAsync(async () => { if (_analyzerList.SelectedItem is ExtraAnalyzers a) await _viewer.RemoveGathererAnalyzersAsync(a.Name); })));
        _addPackage = Wide(Btn("Add package", () => AddAnalyzersAsync(_packageName.Text ?? "", _packageVersion.Text ?? "")));
        foreach (var box in new[] { _packageName, _packageVersion }) box.TextChanged += (_, _) => ShowAnalyzerButtons();
        _analyzerList.SelectionChanged += (_, _) => ShowAnalyzerButtons();
        _trustAnalyzers.IsCheckedChanged += (_, _) => ShowAnalyzerButtons();
        ShowAnalyzerButtons();
        _analyzerPart.Content = new StackPanel { Spacing = 8, Children = { _analyzerList, _undoAnalyzers, _trustAnalyzers, _addProject, _packageName, _packageVersion, _addPackage, _analyzerProblem,
            Muted(ExtraAnalyzers.From + " Every gatherer built from now on has what you add.") } };
        form.Children.AddRange([_gathererName, _gathererHost, _gathererRuntime, _folderPart, _analyzerPart, _buildGatherer, _gathererResult, _openGatherer, _showGatherer,
            new TextBlock { Text = "Builds a rekey-scan that sends to this setup's intake. Enter a host name if the scanned computers reach it under another one than now; it is then kept. An existing name keeps its upload token; a new name gets its own. The file holds that token, so keep it private.", Foreground = Look.Muted, TextWrapping = TextWrapping.Wrap }]);
        return new Button { Content = "Get gatherer ▾", Flyout = new Flyout { Content = new ScrollViewer { Content = form, MaxHeight = 560 }, Placement = PlacementMode.BottomEdgeAlignedLeft } };
    }

    private readonly ListBox _folderList = new() { MaxHeight = 160, Background = Brushes.Transparent, IsVisible = false };
    private readonly TextBox _newFolders = new() { AcceptsReturn = true, MinHeight = 52, MaxHeight = 120, PlaceholderText = "C:\\Windows\\SomeCompanyConfig\n/srv/config" };
    private readonly TextBlock _folderProblem = new() { TextWrapping = TextWrapping.Wrap, Foreground = Look.Status(CredentialStatus.NeedsRotation).Text, IsVisible = false };
    private readonly Expander _folderPart = new() { Header = "Folders of your own (0)", HorizontalAlignment = HorizontalAlignment.Stretch };
    private Button? _removeFolder;

    /// <summary>Says what is wrong here, in the menu: a message in the window would be behind it.</summary>
    private async Task ChangeFoldersAsync(Func<Task> change)
    {
        _folderProblem.IsVisible = false;
        try { await change(); ShowFolders(await _viewer.GathererFoldersAsync()); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { (_folderProblem.Text, _folderProblem.IsVisible) = (ex.Message, true); }
    }

    private void ShowFolders(IReadOnlyList<string> folders)
    {
        if (_folderList.ItemsSource is not IEnumerable<string> shown || !shown.SequenceEqual(folders)) _folderList.ItemsSource = folders; // an unchanged list keeps its selection
        _folderPart.Header = $"Folders of your own ({folders.Count})";
        _folderList.IsVisible = _removeFolder!.IsVisible = folders.Count > 0;
    }

    private readonly ListBox _analyzerList = new() { MaxHeight = 160, Background = Brushes.Transparent, IsVisible = false };
    private readonly CheckBox _trustAnalyzers = new() { Content = new TextBlock { Text = ExtraAnalyzers.Trust, TextWrapping = TextWrapping.Wrap } };
    private readonly TextBlock _analyzerProblem = new() { TextWrapping = TextWrapping.Wrap, Foreground = Look.Status(CredentialStatus.NeedsRotation).Text, IsVisible = false };
    private readonly Expander _analyzerPart = new() { Header = "Extra analyzers (0)", HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly TextBox _packageName = new() { PlaceholderText = "NuGet package", MaxLength = 100 }, _packageVersion = new() { PlaceholderText = "Exact version, such as 1.2.0", MaxLength = 100 };
    private Button? _addProject, _undoAnalyzers, _addPackage;
    private bool _addingAnalyzers;

    private async Task AddAnalyzersAsync(string name, string? version)
    {
        if (_addingAnalyzers || _trustAnalyzers.IsChecked != true) return;
        var button = version is null ? _addProject! : _addPackage!;
        var text = button.Content;
        (_addingAnalyzers, button.Content) = (true, "Building... This can take a minute.");
        ShowAnalyzerButtons();
        await ChangeAnalyzersAsync(async () =>
        {
            await _viewer.AddGathererAnalyzersAsync(name, version);
            if (version is not null) _packageName.Text = _packageVersion.Text = "";
        });
        (_addingAnalyzers, button.Content) = (false, text);
        ShowAnalyzerButtons();
    }

    private async Task ChangeAnalyzersAsync(Func<Task> change)
    {
        _analyzerProblem.IsVisible = false;
        try { await change(); ShowAnalyzers(await _viewer.GathererAnalyzersAsync()); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException or UnauthorizedAccessException) { (_analyzerProblem.Text, _analyzerProblem.IsVisible) = (ex.Message, true); }
    }

    private void ShowAnalyzers(IReadOnlyList<ExtraAnalyzers> analyzers)
    {
        if (_analyzerList.ItemsSource is not IEnumerable<ExtraAnalyzers> shown || !shown.Select(a => a.Text).SequenceEqual(analyzers.Select(a => a.Text)))
        {
            var selected = (_analyzerList.SelectedItem as ExtraAnalyzers)?.Name;
            _analyzerList.ItemsSource = analyzers;
            _analyzerList.SelectedItem = analyzers.FirstOrDefault(a => a.Name == selected);
        }
        _analyzerPart.Header = $"Extra analyzers ({analyzers.Count(a => a.State != ExtraAnalyzersState.Available)})";
        _analyzerList.IsVisible = analyzers.Count > 0;
        ShowAnalyzerButtons();
    }

    private void ShowAnalyzerButtons()
    {
        var (a, can) = (_analyzerList.SelectedItem as ExtraAnalyzers, _trustAnalyzers.IsChecked == true && !_addingAnalyzers);
        (_addProject!.IsVisible, _addProject.IsEnabled) = (a?.CanAdd == true, can);
        _addPackage!.IsEnabled = can && !string.IsNullOrWhiteSpace(_packageName.Text) && !string.IsNullOrWhiteSpace(_packageVersion.Text);
        _undoAnalyzers!.IsVisible = a is not null && a.State != ExtraAnalyzersState.Available;
        _undoAnalyzers.IsEnabled = !_addingAnalyzers;
        _undoAnalyzers.Content = a?.State == ExtraAnalyzersState.LeftOut ? "Put back selected" : "Remove selected";
    }

    /// <summary>It was built where the API runs, which can be a container.</summary>
    private async Task SaveGathererAsync()
    {
        if (_gathererMade is not { File: { } name } made) return;
        try { if (await SaveAsync("Save the gatherer (it holds an upload token)", name, () => _viewer.OpenGathererAsync(made.Name, made.Runtime)) is { } to) (_gathererResult.Text, _gathererFolder, _showGatherer!.IsVisible) = ($"Saved as {to}", Path.GetDirectoryName(to), true); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or KeyNotFoundException) { _gathererResult.Text = ex.Message; }
    }

    /// <summary>Asks where, and saves it so that only this user can open it. Null when cancelled.</summary>
    private async Task<string?> SaveAsync(string title, string name, Func<Task<Stream>> open)
    {
        var picked = await StorageProvider.SaveFilePickerAsync(new Avalonia.Platform.Storage.FilePickerSaveOptions { Title = title, SuggestedFileName = name, SuggestedStartLocation = await Folders.StartAsync(StorageProvider) });
        if (picked is null || Avalonia.Platform.Storage.StorageProviderExtensions.TryGetLocalPath(picked) is not { } to) return null;
        await using var from = await open();
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows()) { File.Delete(to); options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute; }
        await using var file = new FileStream(to, options);
        await from.CopyToAsync(file);
        return to;
    }

    private async Task BuildGathererAsync()
    {
        (_buildGatherer!.IsEnabled, _gathererName.IsEnabled, _gathererHost.IsEnabled, _gathererRuntime.IsEnabled, _openGatherer!.IsVisible, _showGatherer!.IsVisible) = (false, false, false, false, false, false);
        (_gathererResult.Text, _gathererResult.IsVisible) = ("Building. This can take a minute.", true);
        try
        {
            var (name, runtime) = ((_gathererName.Text ?? "").Trim(), Runtimes[Math.Max(0, _gathererRuntime.SelectedIndex)]);
            var made = await _viewer.MakeGathererAsync(name, runtime, _gathererHost.Text);
            _gathererMade = (made.File, name, runtime);
            _gathererResult.Text = made.File is null ? made.Message : $"{made.Message}\n{made.Path}";
            _openGatherer.IsVisible = made.File is not null;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException) { _gathererResult.Text = ex.Message; }
        finally { _buildGatherer.IsEnabled = _gathererName.IsEnabled = _gathererHost.IsEnabled = _gathererRuntime.IsEnabled = true; }
    }

    private Control CredentialsTab()
    {
        _status.ItemsSource = new[] { "Any status" }.Concat(FindingsViewer.Statuses).ToList();
        _kind.ItemsSource = new[] { "Any kind" }.Concat(Enum.GetNames<CredentialKind>()).ToList();
        _confidence.ItemsSource = FindingsViewer.ConfidenceFilters.Select(o => o.Label).ToList();
        _status.SelectedIndex = _kind.SelectedIndex = _confidence.SelectedIndex = 0;
        _host.ItemsSource = new[] { "Any host" };
        _host.SelectedIndex = 0;
        _groupBy.ItemsSource = CredentialGrouping.Options.Select(o => o.Label).ToList();
        _groupBy.SelectedIndex = 0;
        _newStatus.ItemsSource = FindingsViewer.SettableStatuses;
        _newStatus.SelectedItem = CredentialStatus.Rotated;
        _search.TextChanged += async (_, _) => await LoadCredentialsAsync();
        foreach (var c in new[] { _status, _kind, _confidence, _host, _groupBy }) c.SelectionChanged += async (_, _) => await LoadCredentialsAsync();

        _grid.SelectionMode = DataGridSelectionMode.Extended;
        _grid.LoadingRowGroup += (_, e) => { e.RowGroupHeader.IsPropertyNameVisible = false; e.RowGroupHeader.IsItemCountVisible = true; };
        AddColumns(_grid, ("ID", "Credential.Id"), ("Kind", "Credential.Kind"),
            ("Masked", "Credential.Masked"), ("Hosts", "Credential.Hosts"), ("Seen", "Credential.Occurrences"));
        _grid.Columns.Insert(1, new DataGridTemplateColumn { Header = "Group", SortMemberPath = "Credential.GroupId", CellTemplate = new FuncDataTemplate<CredentialListRow>((_, _) => GroupBadgeCell()) });
        _grid.Columns.Insert(2, new DataGridTemplateColumn { Header = "Status", SortMemberPath = "Credential.Status", CellTemplate = new FuncDataTemplate<CredentialListRow>((_, _) => StatusCell()) });
        _grid.Columns.Insert(4, new DataGridTemplateColumn { Header = "Credential", SortMemberPath = "Credential.DisplayName", CellTemplate = new FuncDataTemplate<CredentialListRow>((_, _) => NameCell()), Width = new DataGridLength(1, DataGridLengthUnitType.Star), MinWidth = 220 });
        _grid.SelectionChanged += async (_, _) =>
        {
            if (_reloading) return;
            ShowHost(false);
            if (_grid.SelectedItems.Count > 0) _space.Uncover(Details, GettingStarted.Title);
            if (SelectedIds() is [var id] && id != _current?.Credential.Id) await ShowDetailAsync(id);
            else UpdateDetailButtons();
        };

        var filters = Row(_search, _status, _kind, _confidence, _host, _groupBy, new TextBlock { Text = "Ctrl or Shift+click to pick several", Foreground = Look.Muted });
        filters.Margin = new Thickness(12, 8);
        var selection = Row(_picked, _link, _unlink, _clear, _undo, _notice);
        selection.Margin = new Thickness(12, 0, 12, 8);
        var list = Surface(_grid);
        list.Margin = new Thickness(12, 0, 12, 12);
        DrawDetail();
        // The first click of a double-click leaves only its row selected. When several were, they are selected again.
        List<CredentialListRow> beforeClick = [];
        _grid.AddHandler(PointerPressedEvent, (_, e) =>
        {
            if (e.ClickCount == 1) beforeClick = e.KeyModifiers == KeyModifiers.None ? _grid.SelectedItems.OfType<CredentialListRow>().ToList() : [];
        }, Avalonia.Interactivity.RoutingStrategies.Tunnel);
        _grid.DoubleTapped += async (_, e) =>
        {
            // A row, not a heading, the scroll bar or a group's button.
            var clicked = (e.Source as Visual)?.GetSelfAndVisualAncestors().TakeWhile(v => v != _grid).ToList() ?? [];
            if (clicked.OfType<Button>().Any() || clicked.OfType<DataGridRow>().FirstOrDefault()?.DataContext is not CredentialListRow row) return;
            if (beforeClick.Count > 1 && beforeClick.Contains(row))
            {
                _reloading = true;
                try { SelectRows([row, .. beforeClick.Where(r => r != row)]); }
                finally { _reloading = false; }
                UpdateDetailButtons();
            }
            if (_current?.Credential.Id != row.Credential.Id) await ShowDetailAsync(row.Credential.Id);
            PopOutDetails();
        };
        return new DockPanel { Children = { Dock(filters, Avalonia.Controls.Dock.Top), Dock(selection, Avalonia.Controls.Dock.Top), list } };
    }

    private const string Details = "Details", Remediation = "Remediation";
    private readonly Workspace _space;
    private readonly List<(string Panel, StackPanel Buttons, TextBlock Error)> _panelTops = [];

    /// <summary>The window the details panel is in; null while it is in this one.</summary>
    public Window? DetailsWindow => _space.WindowOf(Details);
    public Window? RemediationWindow => _space.WindowOf(Remediation);
    public Window? PanelWindow(string panel) => _space.WindowOf(panel);
    public PanelPlace PlaceOf(string panel) => _space.PlaceOf(panel);

    /// <summary>Moves the details panel to its own window, or brings that window to the front. It keeps following the list. Closing the window puts it back.</summary>
    public void PopOutDetails() => PlacePanel(Details, PanelPlace.Window);

    /// <summary>Puts a panel beside the tabs, among them, or in its own window (also used by the headless render test).</summary>
    public void PlacePanel(string panel, PanelPlace to) => _space.Place(panel, to);

    /// <summary>The order of the tabs: the steps of <see cref="GettingStarted"/>, from left to right. The web viewer's dock.js has the same.</summary>
    public static readonly string[] WalkThrough = [GettingStarted.Title, AllowedSection, "Hosts", "Credentials", Details, DnsSection, "Groups", AzureSection, AwsSection, Remediation, ProjectSection];

    public void ResetLayout()
    {
        _space.Reset();
        if (_guideFirst) _space.Show(GettingStarted.Title);
    }

    public void ShowPanels() => _space.ShowPanels();
    public void HidePanels() => _space.HidePanels();
    public void TabPanels()
    {
        _space.TabPanels();
        if (_guideFirst) _space.Show(GettingStarted.Title);
    }

    public void PutBackPanels() => _space.PutBackAll();
    public bool IsHidden(string panel) => _space.IsHidden(panel);

    /// <summary>A panel: its content scrolls below the button that puts it back, if it isn't beside the list.</summary>
    private DockPanel PanelOf(string name, Control content, IBrush? background = null)
    {
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8, Margin = new Thickness(14, 8, 14, 0), HorizontalAlignment = HorizontalAlignment.Right };
        // Errors show in the main window, which may be covered.
        var error = new TextBlock { Foreground = _error.Foreground, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(14, 10, 14, 0), IsVisible = false };
        _panelTops.Add((name, buttons, error));
        return new DockPanel { Background = background ?? Brushes.White, Children = { Dock(error, Avalonia.Controls.Dock.Top), Dock(buttons, Avalonia.Controls.Dock.Top), new ScrollViewer { Content = content, AllowAutoHide = false } } };
    }

    private void PanelsMoved()
    {
        ErrorsInWindows();
        foreach (var (panel, buttons, _) in _panelTops)
        {
            Button To(string text, Action go) => Btn(text, () => { go(); return Task.CompletedTask; });
            var place = _space.PlaceOf(panel);
            if (buttons.Tag is PanelPlace shown && shown == place) continue;
            buttons.Tag = place;
            buttons.Children.Clear();
            // Beside the list, the menu in its title bar has everything.
            if (place == PanelPlace.Window) buttons.Children.Add(To("Put back", () => _space.PutBack(panel)));
            if (place == PanelPlace.Tab) buttons.Children.Add(To("Put beside the list", () => _space.Place(panel, PanelPlace.Side)));
            buttons.IsVisible = buttons.Children.Count > 0;
        }
        UpdateDetailButtons();
    }

    /// <summary>Open warnings take at most a third of the window, so the panels below keep room to scroll.</summary>
    private double WarningsHeight => Math.Min(300, Math.Max(Bounds.Height, MinHeight) / 3);

    private Control GroupsTab()
    {
        var bar = Row(_merge, _undo2, _groupsNotice);
        bar.Margin = new Thickness(12, 8, 12, 0);
        return new DockPanel { Children = { Dock(bar, Avalonia.Controls.Dock.Top), new ScrollViewer { Content = _groupsPanel, AllowAutoHide = false } } };
    }

    // The same eight colors as .badge.g0 to .g7 in the web viewer's app.css.
    private static readonly IBrush[] BadgeColors = new[] { "#dbe7ff", "#d9f2e1", "#ffe8cc", "#f3dcf7", "#d5f1f4", "#ffdcdc", "#ece7b8", "#e2e0fb" }.Select(c => (IBrush)Brush.Parse(c)).ToArray();

    private static Button Badge(long groupId) => new()
    {
        Content = groupId.ToString(), Background = BadgeColors[groupId % BadgeColors.Length], Foreground = Brushes.Black, FontSize = 12, FontWeight = FontWeight.SemiBold,
        Padding = new Thickness(9, 1), MinHeight = 0, CornerRadius = new CornerRadius(10), VerticalAlignment = VerticalAlignment.Center,
    };

    /// <summary>The Group column: a colored button that selects every row in the linked group. Rows are recycled, so it follows its data context.</summary>
    private Decorator GroupBadgeCell()
    {
        var cell = new Decorator { Margin = new Thickness(8, 0) };
        cell.DataContextChanged += (_, _) =>
        {
            cell.Child = null;
            if (cell.DataContext is not CredentialListRow { Credential.GroupId: { } id } row) return;
            var badge = Badge(id);
            ToolTip.SetTip(badge, $"{row.LinkName}: select every row in this linked group");
            badge.Click += async (_, _) => await SelectGroupAsync(id);
            cell.Child = badge;
        };
        return cell;
    }

    private Control HostsTab()
    {
        AddColumns(_hostsGrid, ("Machine", "MachineName"), ("Compromised", "VerdictText"), ("FQDN", "Fqdn"), ("Web farm", "Farm"), ("OS", "Os"), ("Credentials", "Credentials"), ("Bundles", "Bundles"), ("Last gathered", "LastSeen"));
        foreach (var (at, path) in new[] { (0, "MachineName"), (1, "VerdictText") }) // in color
        {
            var header = _hostsGrid.Columns[at].Header;
            _hostsGrid.Columns[at] = new DataGridTemplateColumn { Header = header, SortMemberPath = path, CellTemplate = new FuncDataTemplate<HostRow>((_, _) => HostCell(path)) };
        }
        _hostsGrid.SelectionMode = DataGridSelectionMode.Extended;
        _hostsGrid.SelectionChanged += async (_, _) =>
        {
            UpdateFarmButtons();
            if (_reloading) return;
            if (_hostsGrid.SelectedItem is not HostRow h) return;
            if (h.MachineName != _hostShown) ShowHost(true); // not just a refresh
            _space.Uncover(Details, GettingStarted.Title);
            await LoadBundlesAsync(h.MachineName);
        };
        // The one already selected, after looking at something else.
        _hostsGrid.Tapped += (_, e) => { if (RowUnder(e, _hostsGrid) is not HostRow) return; ShowHost(true); _space.Uncover(Details, GettingStarted.Title); };
        _grid.Tapped += (_, e) => { if (RowUnder(e, _grid) is not CredentialListRow) return; ShowHost(false); _space.Uncover(Details, GettingStarted.Title); };
        _hostsGrid.DoubleTapped += (_, e) => { if (RowUnder(e, _hostsGrid) is HostRow) PopOutDetails(); };
        _bundlePick.SelectionChanged += (_, _) => ShowMetadata();
        _expandAll = Btn("Expand all", () => { _closedSections.Clear(); ShowMetadata(); return Task.CompletedTask; });
        _collapseAll = Btn("Collapse all", () => { _closedSections.UnionWith(JsonDisplay.Sections(PickedMetadata)); ShowMetadata(); return Task.CompletedTask; });
        _metadataAsText.IsCheckedChanged += (_, _) => ShowMetadata();
        _metadataScroll.Content = _metadata;
        _hostDetail.Children.AddRange([_hostTitle, _hostFacts, _hostWarnings, _affectedPart, _farmPart, _bundlePick, _portsPart, _metadataPart]);
        foreach (var part in new[] { _portsPart, _metadataPart, _affectedPart }) part.Resources["ExpanderContentBackground"] = Brushes.White;
        _portsPart.Content = _ports;
        _metadataPart.Content = new StackPanel { Spacing = 8, Children = { Row(_expandAll, _collapseAll, _metadataAsText), _metadataTree, _metadataScroll } };
        ShowMetadata();
        var list = Surface(_hostsGrid);
        _linkHosts = Btn("Link as web farm", async () =>
        {
            var name = await _viewer.LinkHostsAsync(PickedHosts(), _farmName.Text);
            _farmName.Text = "";
            await RefreshAsync();
            _farmNotice.Text = $"{name} saved: {string.Join(", ", _farms.FirstOrDefault(f => f.Name == name)?.Hosts ?? [])}.";
        }, accent: true);
        ToolTip.SetTip(_linkHosts, "These hosts should have the same settings. Secrets that differ between them are shown.");
        _unlinkHosts = Btn("Take out of web farm", async () =>
        {
            var n = await _viewer.UnlinkHostsAsync(PickedHosts());
            await RefreshAsync();
            _farmNotice.Text = $"{n} {(n == 1 ? "host" : "hosts")} taken out.";
        });
        Button Judge(string text, string? verdict, string tip)
        {
            var b = Btn(text, async () =>
            {
                var r = await _viewer.JudgeHostsAsync(PickedHosts(), verdict);
                await RefreshAsync();
                _verdictNotice.Text = r.Text;
            });
            ToolTip.SetTip(b, tip);
            return b;
        }
        _judge = [Judge("Yes", HostVerdict.Compromised, "What was on it needs rotation, also where else it is used."),
            Judge("No", HostVerdict.NotCompromised, "Only when you know it never was. After cleaning a host up, rotate its credentials first."),
            Judge("Not judged", null, "Its credentials count as needing rotation until you know.")];
        UpdateFarmButtons();
        var farmBar = Row(_farmName, _linkHosts, _unlinkHosts, _farmNotice);
        var verdictBar = Row([new TextBlock { Text = "Compromised?", FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center }, .. _judge, _verdictNotice]);
        return new DockPanel { Margin = new Thickness(12), VerticalSpacing = 8, Children = { Dock(_allowedLine, Avalonia.Controls.Dock.Top), Dock(farmBar, Avalonia.Controls.Dock.Top), Dock(verdictBar, Avalonia.Controls.Dock.Top), Dock(_farmList, Avalonia.Controls.Dock.Top), list } };
    }

    // ---------------------------------------------------------------- web farms

    private IReadOnlyList<FarmView> _farms = [];
    private readonly TextBox _farmName = new() { Width = 220, MaxLength = 80, PlaceholderText = "Web farm name (optional)" };
    private readonly TextBlock _farmNotice = Muted("Ctrl or Shift+click to pick several hosts");
    private readonly StackPanel _farmList = new() { Spacing = 6 };
    private readonly StackPanel _farmPart = new() { Spacing = 8 };
    private Button? _linkHosts, _unlinkHosts;
    private Button[] _judge = [];
    private readonly TextBlock _verdictNotice = Muted("");
    private string? _farmDrawn, _farmsShown;

    /// <summary>The other hosts that this one's compromise changes something for.</summary>
    private readonly Expander _affectedPart = new() { IsExpanded = true, IsVisible = false, HorizontalAlignment = HorizontalAlignment.Stretch };
    private string? _affectedDrawn;

    private async Task LoadAffectedAsync(string machine, string? verdict)
    {
        var affected = await _viewer.AffectedHostsAsync(machine);
        if (_hostShown != machine) return;
        var state = System.Text.Json.JsonSerializer.Serialize((machine, verdict, affected), new System.Text.Json.JsonSerializerOptions { IncludeFields = true });
        if (state == _affectedDrawn) return; // keeps the selected text
        _affectedDrawn = state;
        _affectedPart.IsVisible = affected.Count > 0;
        _affectedPart.Header = new TextBlock { Text = HostVerdict.AffectedHeading(verdict, affected.Count), FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap };
        var list = new StackPanel { Spacing = 8 };
        foreach (var a in affected)
            list.Children.Add(new StackPanel { Spacing = 2, Children = {
                new SelectableTextBlock { Text = a.Host, FontWeight = FontWeight.SemiBold, Foreground = Look.Host(a.Verdict) },
                new SelectableTextBlock { TextWrapping = TextWrapping.Wrap, Text = string.Join("\n", a.Reasons.Select(r => $"{r.Text}: {string.Join(", ", r.Credentials.Take(20).Select(c => "#" + c))}{(r.Credentials.Count > 20 ? ", ..." : "")}")) } } });
        _affectedPart.Content = list;
    }

    private static Border HostCell(string path)
    {
        var text = new TextBlock { VerticalAlignment = VerticalAlignment.Center, FontWeight = FontWeight.SemiBold };
        var cell = new Border { Padding = new Thickness(12, 0), Child = text };
        cell.DataContextChanged += (_, _) =>
        {
            if (cell.DataContext is HostRow h) (text.Text, text.Foreground) = (path == "MachineName" ? h.MachineName : h.VerdictText, Look.Host(h.Verdict));
        };
        return cell;
    }

    private List<string> PickedHosts() => _hostsGrid.SelectedItems.OfType<HostRow>().Select(h => h.MachineName).ToList();

    private void UpdateFarmButtons()
    {
        if (_linkHosts is null || _unlinkHosts is null) return;
        _linkHosts.IsEnabled = _hostsGrid.SelectedItems.Count > 0;
        foreach (var b in _judge) b.IsEnabled = _hostsGrid.SelectedItems.Count > 0;
        _unlinkHosts.IsEnabled = _hostsGrid.SelectedItems.OfType<HostRow>().Any(h => h.Farm is not null);
    }

    private void ShowFarms(IReadOnlyList<FarmView> farms)
    {
        _farms = farms;
        ShowHostFarm();
        var shown = JsonSerializer.Serialize(farms);
        if (shown == _farmsShown) return; // keeps a name that is being typed
        _farmsShown = shown;
        _farmList.IsVisible = farms.Count > 0;
        _farmList.Children.Clear();
        _farmList.Children.AddRange(farms.Select(FarmRow));
    }

    private StackPanel FarmRow(FarmView f)
    {
        var name = new TextBox { Text = f.Name, Width = 220, MaxLength = 80, PlaceholderText = "Web farm name" };
        var row = new StackPanel { Spacing = 3, Children = { Row(new TextBlock { Text = "Web farm", FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center }, name,
            Btn("Save farm name", async () =>
            {
                var saved = await _viewer.RenameFarmAsync(f.Name, name.Text);
                await RefreshAsync();
                _farmNotice.Text = $"The web farm is now called {saved}.";
            }), Muted(string.Join(", ", f.Hosts))) } };
        if (f.Differences.Count > 0) row.Children.Add(new TextBlock
        {
            Text = $"⚠ {FarmDifference.Heading(f.Differences.Count)}. Select one of these hosts to see them.",
            TextWrapping = TextWrapping.Wrap, FontSize = 13, Foreground = Look.Status(CredentialStatus.NeedsRotation).Text,
        });
        return row;
    }

    /// <summary>The part of the host's details about its farm.</summary>
    private void ShowHostFarm()
    {
        var farm = _hostShown is null ? null : _farms.FirstOrDefault(f => f.Hosts.Contains(_hostShown, StringComparer.OrdinalIgnoreCase));
        var state = JsonSerializer.Serialize(new { _hostShown, farm });
        if (state == _farmDrawn) return; // keeps the scroll position and selected text
        _farmDrawn = state;
        _farmPart.Children.Clear();
        if (farm is null) return;
        _farmPart.Children.Add(new SelectableTextBlock { Text = $"Web farm {farm.Name}: {string.Join(", ", farm.Hosts)}", TextWrapping = TextWrapping.Wrap });
        var differ = farm.Differences.Where(d => d.Values.Any(v => v.Host == _hostShown)).ToList();
        if (differ.Count > 0) _farmPart.Children.Add(Differences(differ));
    }

    private bool _differencesOpen = true;

    /// <summary>A warning about the settings whose secret isn't the same on all hosts of a farm, with a card for each setting.</summary>
    /// <param name="current">The credential the panel is about, if it is about one.</param>
    private Expander Differences(IReadOnlyCollection<FarmDifference> differences, long? current = null)
    {
        var amber = Look.Status(CredentialStatus.NeedsRotation);
        var cards = new StackPanel { Spacing = 10 };
        cards.Children.AddRange(differences.Select(d => DifferenceCard(d, current)));
        var section = new Expander
        {
            Header = new TextBlock { Text = $"⚠ {FarmDifference.Heading(differences.Count)}", FontWeight = FontWeight.SemiBold, Foreground = amber.Text, TextWrapping = TextWrapping.Wrap },
            Content = cards, IsExpanded = _differencesOpen, HorizontalAlignment = HorizontalAlignment.Stretch, Margin = new Thickness(0, 6),
        };
        section.Resources["ExpanderContentBackground"] = section.Resources["ExpanderHeaderBackground"] = amber.Back;
        section.PropertyChanged += (_, e) => { if (e.Property == Expander.IsExpandedProperty) _differencesOpen = section.IsExpanded; };
        return section;
    }

    private Border DifferenceCard(FarmDifference d, long? current)
    {
        SelectableTextBlock Text(string text, IBrush? color = null, double size = 13, FontWeight weight = FontWeight.Normal) => new() { Text = text, FontSize = size, FontWeight = weight, Foreground = color ?? Look.Ink, TextWrapping = TextWrapping.Wrap };
        var amber = Look.Status(CredentialStatus.NeedsRotation).Text;
        var card = new StackPanel { Spacing = 5, Children = { Text(d.Name, weight: FontWeight.SemiBold), Text($"Web farm {d.Farm}", amber, 12) } };
        if (d.Location != d.Name) card.Children.Add(Text(d.Location, Look.Muted, 12));
        if (d.Advice is not null) card.Children.Add(Text(d.Advice));
        foreach (var (title, found) in d.ByValue())
        {
            card.Children.Add(Text(title, weight: FontWeight.SemiBold));
            foreach (var v in found)
            {
                var status = Look.Status(v.Status);
                card.Children.Add(new StackPanel
                {
                    Spacing = 2, Margin = new Thickness(12, 0, 0, 0),
                    Children =
                    {
                        !v.HasCredential ? Text($"{v.Host}, {v.Setting}: {v.Masked}") : Row(Text(v.Setting is null ? v.Host : $"{v.Host}, {v.Setting}"), v.CredentialId == current ? Text($"#{v.CredentialId} (this one)") : Btn($"Open #{v.CredentialId}", () => SelectCredentialAsync(v.CredentialId)),
                            Text(v.Masked), Look.Pill(v.Status, status.Back, status.Text)),
                        Text(v.FilePath, Look.Muted, 12),
                    },
                });
            }
        }
        return new Border { Padding = new Thickness(14, 10), Background = Brushes.White, Child = card, BorderBrush = amber, BorderThickness = new Thickness(4, 1, 1, 1), CornerRadius = new CornerRadius(10) };
    }

    private readonly TextBlock _allowedLine = new() { TextWrapping = TextWrapping.Wrap, FontSize = 13, IsVisible = false };
    private readonly TextBlock _allowedText = Muted("");
    private readonly TextBox _allow = new() { AcceptsReturn = true, MinHeight = 70, MaxHeight = 160, PlaceholderText = "web01\nsql02.corp.example.com" };
    private readonly ListBox _allowedList = new() { MaxHeight = 220, Background = Brushes.Transparent };
    private Button? _allowReported, _disallow;
    private AllowedHosts _allowed = AllowedHosts.None;

    private readonly TextBlock _allowedNotice = new() { TextWrapping = TextWrapping.Wrap, Foreground = Look.Good, Background = Look.GoodPanel, Padding = new Thickness(12, 9), FontSize = 13, IsVisible = false };
    private void AllowedNotice(string text) => (_allowedNotice.Text, _allowedNotice.IsVisible) = (text, text.Length > 0);

    private StackPanel AllowedCards()
    {
        _allowedList.ItemTemplate = new Avalonia.Controls.Templates.FuncDataTemplate<AllowedHost>((h, _) => h is null ? null : TwoLines(h.Name, h.Machine is null ? "waiting" : "reported"));
        async Task Add(IReadOnlyCollection<string> names) { var again = await _viewer.AddAllowedHostsAsync(names); await RefreshAsync(); AllowedNotice("Allowed hosts saved." + AllowedHosts.Retried(again)); }
        _allowReported = Wide(Btn("Add those that already reported", () => Add(_allowed.NotListed)));
        _disallow = Wide(Btn("Remove selected host", async () =>
        {
            if (_allowedList.SelectedItem is not AllowedHost h) return;
            await _viewer.RemoveAllowedHostAsync(h.Name);
            await RefreshAsync();
            AllowedNotice($"{h.Name} removed. Its next bundle is held.");
        }));
        return new StackPanel
        {
            Margin = new Thickness(12), Spacing = 12, MaxWidth = 620,
            Children =
            {
                _allowedNotice,
                Card("Add hosts", _allow, Wide(Btn("Add hosts", async () => { await Add([_allow.Text ?? ""]); _allow.Text = ""; }, accent: true)), _allowReported,
                    Muted("One per line. A short name fits that computer in any domain, a full name only that one. Bundles from computers that are not on the list are held.")),
                Card("Allowed hosts", _allowedText, _allowedList, _disallow),
            },
        };
    }

    private void ShowAllowed(AllowedHosts e)
    {
        if (!e.Hosts.SequenceEqual(_allowed.Hosts)) _allowedList.ItemsSource = e.Hosts; // an unchanged list keeps its selection
        _allowed = e;
        _allowedLine.Text = _allowedText.Text = e.Text;
        _allowedLine.Foreground = e.NotListed.Count > 0 || e.Hosts.Count == 0 ? Look.Status(CredentialStatus.NeedsRotation).Text : Look.Ink;
        _allowedLine.IsVisible = true;
        _allowedList.IsVisible = e.Hosts.Count > 0;
        if (_allowReported is not null) _allowReported.IsVisible = e.NotListed.Count > 0;
        if (_disallow is not null) _disallow.IsVisible = e.Hosts.Count > 0;
    }

    // The Details panel is about a credential or a host, whichever was picked last.
    private readonly StackPanel _hostDetail = new() { Spacing = 8, Margin = new Thickness(14), IsVisible = false };
    private readonly SelectableTextBlock _hostTitle = new() { FontSize = 16, FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap }, _hostFacts = new() { TextWrapping = TextWrapping.Wrap };
    private readonly Expander _portsPart = new() { Header = "Open ports", IsExpanded = true, HorizontalAlignment = HorizontalAlignment.Stretch }, _metadataPart = new() { Header = "Metadata", IsExpanded = true, HorizontalAlignment = HorizontalAlignment.Stretch };
    private readonly StackPanel _ports = new() { Spacing = 8 };
    private string? _hostShown;
    private bool _hostsWereOpen, _credentialsWereOpen = true;

    private void ShowHost(bool host) => (_hostDetail.IsVisible, _detail.IsVisible) = (host, !host);

    private static object? RowUnder(Avalonia.Interactivity.RoutedEventArgs e, DataGrid grid) =>
        (e.Source as Visual)?.GetSelfAndVisualAncestors().TakeWhile(v => v != grid).OfType<DataGridRow>().FirstOrDefault()?.DataContext;

    /// <summary>The details follow the list that came to the front.</summary>
    private void DetailsFollowViews()
    {
        var (hosts, credentials) = (_space.IsOpen("Hosts"), _space.IsOpen("Credentials"));
        if (hosts && !_hostsWereOpen) ShowHost(true);
        else if (credentials && !_credentialsWereOpen) ShowHost(false);
        (_hostsWereOpen, _credentialsWereOpen) = (hosts, credentials);
    }

    private Control DnsCards()
    {
        var addSuffix = Btn("Add", async () => { await _viewer.AddSuffixAsync(_newSuffix.Text ?? ""); _newSuffix.Text = ""; await LoadDnsAsync(); });
        var removeSuffix = Wide(Btn("Remove selected suffix", async () => { if (_suffixes.SelectedItem is string s) { await _viewer.RemoveSuffixAsync(s); await LoadDnsAsync(); } }));
        var addAlias = Wide(Btn("Add alias", async () => { await _viewer.AddAliasAsync(_aliasName.Text ?? "", _aliasTarget.Text ?? ""); _aliasName.Text = _aliasTarget.Text = ""; await LoadDnsAsync(); }));
        var removeAlias = Wide(Btn("Remove aliases for name", async () => { await _viewer.RemoveAliasAsync(_aliasName.Text ?? ""); await LoadDnsAsync(); }));
        _resolutionsList.ItemTemplate = new FuncDataTemplate<ResolutionView>((r, _) => r is null ? null : TwoLines($"{r.Name} → {r.Address ?? r.Error}",
            r.Source + (r.Host is null ? "" : $" on {r.Host}") + (r.Address is not null && r.Error is not null ? $": {r.Error}" : "")));
        foreach (var c in new Control[] { _resolutionsList, _suffixes, _metadataTree }) ScrollViewer.SetAllowAutoHide(c, false); // a bar that hides looks like there is no more
        ScrollViewer.SetHorizontalScrollBarVisibility(_resolutionsList, Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled);
        Wide(_apply);
        Wide(_undo3);

        return new StackPanel
        {
            Margin = new Thickness(12), Spacing = 12, MaxWidth = 620,
            Children =
            {
                _linkNotice,
                Card("Linking",
                    Wide(Btn("Preview link by DNS", () => PreviewAsync(_viewer.PreviewByDnsAsync(_live.IsChecked == true)))),
                    _live,
                    Wide(Btn("Preview link by same secret", () => PreviewAsync(_viewer.PreviewBySecretAsync()))),
                    Wide(Btn("Preview link by same setting", () => PreviewAsync(_viewer.PreviewBySettingAsync()))),
                    _checkBar, _proposalsList, _apply, _undo3),
                Card("DNS suffixes", Muted("Short names like somesql are also tried with each suffix."), _suffixes, removeSuffix,
                    new DockPanel { HorizontalSpacing = 8, Children = { Dock(addSuffix, Avalonia.Controls.Dock.Right), _newSuffix } }),
                Card("Name lookups", _aliasName, _aliasTarget, addAlias, removeAlias, _resolutionsList),
            },
        };
    }

    /// <summary>As wide as its card. In a narrow panel its text takes more lines.</summary>
    private static Button Wide(Button b)
    {
        b.HorizontalAlignment = HorizontalAlignment.Stretch;
        b.HorizontalContentAlignment = HorizontalAlignment.Center;
        b.ContentTemplate = new FuncDataTemplate<string>((text, _) => new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, TextAlignment = TextAlignment.Center });
        return b;
    }

    private static StackPanel TwoLines(string text, string small) => new()
    {
        Children = { new TextBlock { Text = text, FontSize = 13, TextWrapping = TextWrapping.Wrap }, new TextBlock { Text = small, FontSize = 12, Foreground = Look.Muted, TextWrapping = TextWrapping.Wrap } },
    };

    private async Task LoadDnsAsync()
    {
        UpdateUndo();
        var suffixes = await _viewer.SuffixesAsync();
        if (!(_suffixes.ItemsSource as IEnumerable<string> ?? []).SequenceEqual(suffixes)) _suffixes.ItemsSource = suffixes; // unchanged lists keep their selection and scroll position
        _suffixes.IsVisible = suffixes.Count > 0;
        var resolutions = await _viewer.ResolutionsAsync();
        if (!(_resolutionsList.ItemsSource as IEnumerable<ResolutionView> ?? []).SequenceEqual(resolutions)) _resolutionsList.ItemsSource = resolutions;
        _resolutionsList.IsVisible = resolutions.Count > 0;
    }

    private readonly TextBox _projectName = new() { PlaceholderText = "Name this project", MaxLength = 80 }, _newProject = new() { PlaceholderText = "Name (optional)", MaxLength = 80 };
    private readonly TextBox _exportPassword = Secret("Password (optional)"), _exportRepeat = Secret("Repeat password"), _importPassword = Secret("Password, if it has one");
    private readonly TextBox _discardWord = new() { PlaceholderText = $"Type {CredentialStore.DiscardWord} to go on" };
    private readonly CheckBox _saveCurrent = new() { Content = "Export the current project first", IsChecked = true }, _keepDns = new() { Content = "Keep DNS suffixes and aliases", IsChecked = true };
    private readonly ComboBox _projectFiles = new() { PlaceholderText = "Choose a project...", DisplayMemberBinding = new Avalonia.Data.Binding("Name") };
    private readonly SelectableTextBlock _projectNotice = new() { TextWrapping = TextWrapping.Wrap, Foreground = Look.Good, Background = Look.GoodPanel, Padding = new Thickness(12, 9), FontSize = 13, IsVisible = false };
    private StackPanel? _discardRow;
    private Button? _startNew, _import;
    private bool _hasData;
    private string? _shownName;
    private int _generation;

    private static TextBox Secret(string hint) => new() { PlaceholderText = hint, PasswordChar = '•' };

    private readonly TextBlock _heading = new() { Text = ViewerTitle.Name, FontSize = 19, FontWeight = FontWeight.SemiBold, Foreground = Look.Title };
    private readonly StackPanel _guide = new() { Margin = new Thickness(12), Spacing = 10, MaxWidth = 620 };
    private GettingStarted _guideShown = GettingStarted.None;
    private bool _guideFirst;
    private bool? _guideOpened;

    /// <summary>For the title bar: which API this is, when there can be several.</summary>
    public string? Address { get; init; }

    private void ShowGuide(GettingStarted guide, bool first)
    {
        _guideFirst = first;
        if (_guideOpened is null && first) _space.Show(GettingStarted.Title); // once: after that it is where the user left it
        _guideOpened = true;
        if (guide.Steps.SequenceEqual(_guideShown.Steps)) return;
        _guideShown = guide;
        _guide.Children.Clear();
        _guide.Children.Add(new TextBlock { Text = $"{GettingStarted.Intro} {guide.Progress}", TextWrapping = TextWrapping.Wrap });
        for (var i = 0; i < guide.Steps.Count; i++) _guide.Children.Add(StepCard(guide.Steps[i], i + 1, guide.Steps[i] == guide.Next));
        _guide.Children.Add(Muted(GettingStarted.Help));
    }

    private Border StepCard(GuideStep step, int number, bool next)
    {
        var done = step.Done == true;
        var badge = new Border
        {
            Width = 26, Height = 26, CornerRadius = new CornerRadius(13), VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 0, 12, 0), Background = done ? Look.GoodPanel : next ? Look.Strong : Look.Head,
            Child = new TextBlock { Text = done ? "✓" : $"{number}", FontSize = 13, FontWeight = FontWeight.SemiBold, Foreground = done ? Look.Good : next ? Brushes.White : Look.Title, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center },
        };
        var body = new StackPanel { Spacing = 6, Children = { new TextBlock { Text = step.Title + (done ? " (done)" : ""), FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap }, new TextBlock { Text = step.Text, TextWrapping = TextWrapping.Wrap, Foreground = done ? Look.Muted : Look.Ink } } };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var (target, button) in step.Buttons)
        {
            var open = Btn(button, () => OpenGuideAsync(target));
            if (target is GuideTarget.Azure or GuideTarget.Aws) open.Content = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 6, Children = { Look.Clouds(target == GuideTarget.Aws ? VaultServices.Aws : VaultServices.Azure), new TextBlock { Text = button } } };
            buttons.Children.Add(open);
        }
        if (buttons.Children.Count > 0) body.Children.Add(buttons);
        return new Border { BorderBrush = next ? Look.Link : Look.Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12), Padding = new Thickness(14, 12), Background = Brushes.White, BoxShadow = Look.Shadow, Child = new DockPanel { Children = { Dock(badge, Avalonia.Controls.Dock.Left), body } } };
    }

    private async Task OpenGuideAsync(GuideTarget target)
    {
        if (target == GuideTarget.Allowed) await ShowSideAsync(AllowedSection);
        else if (target is GuideTarget.Azure or GuideTarget.Aws) await ShowSideAsync(target == GuideTarget.Aws ? AwsSection : AzureSection);
        else if (target == GuideTarget.Remediation) _space.Show(Remediation);
        else await ShowTabAsync(target.ToString()); // the views have the same names
        if (PanelWindow(GettingStarted.Title) is not null) Activate(); // what was opened is in this window
    }

    private const string ProjectSection = "Project", AllowedSection = "Allowed hosts", DnsSection = "DNS and linking", AzureSection = "Azure", AwsSection = "AWS";

    /// <summary>Shows a panel, "Project", "Allowed hosts" or "DNS and linking"; null hides all panels at the edges (also used by the headless render test).</summary>
    public async Task ShowSideAsync(string? section)
    {
        if (section is null) { _space.HidePanels(); return; }
        _space.Show(section);
        await Guard(LoadDnsAsync);
    }

    private Control ProjectCards()
    {
        _startNew = Wide(Btn("Start new project", NewProjectAsync, accent: true));
        _import = Wide(Btn("Import", () => _projectFiles.SelectedItem is ProjectFile f ? ImportProjectAsync(f.Name) : Task.CompletedTask, accent: true));
        _discardRow = new StackPanel { Spacing = 6, Children = { new TextBlock { Text = CredentialStore.DiscardWarning, Foreground = Brushes.Firebrick }, _discardWord } };
        _saveCurrent.IsCheckedChanged += (_, _) => UpdateProjectButtons();
        _discardWord.TextChanged += (_, _) => UpdateProjectButtons();
        _projectFiles.SelectionChanged += (_, _) => UpdateProjectButtons();
        _projectFiles.HorizontalAlignment = HorizontalAlignment.Stretch;

        _saveExport = Wide(Btn("Save a copy of it...", async () => { if (_exported is { } name && await SaveAsync("Save the exported project", name, () => _viewer.OpenProjectFileAsync(name)) is { } to) { (_exportFolder, _showExport!.IsVisible) = (Path.GetDirectoryName(to), true); ProjectNotice($"Saved as {to}"); } }));
        _saveExport.IsVisible = false;
        _showExport = Wide(Btn("Open its folder", async () => { if (_exportFolder is { } f && await Folders.OpenAsync(this, f) is { } problem) ProjectNotice(problem); }));
        _showExport.IsVisible = false;

        var replace = new List<Control> { _saveCurrent, _discardRow, Section("Start new"), _newProject, _keepDns, _startNew };
        replace.AddRange([Section("Import"), _projectFiles, _importPassword, _import, Wide(Btn("Browse for a file...", BrowseProjectAsync))]);

        return new StackPanel
        {
            Margin = new Thickness(12), Spacing = 12, MaxWidth = 620,
            Children =
            {
                _projectNotice,
                Card("Name", _projectName, Wide(Btn("Save name", async () => { await _viewer.RenameProjectAsync(_projectName.Text); await RefreshAsync(); ProjectNotice("Project name saved."); }))),
                Card("Switch project", [.. replace]),
                Card("Export", _exportPassword, _exportRepeat, Wide(Btn("Export project", () => ExportProjectAsync(_exportPassword.Text, _exportRepeat.Text))), _saveExport, _showExport,
                        Muted("Saves the whole project as one encrypted file, with the hashes of the secrets, not the secrets. Add a password if you'll open it on another computer or send it to someone. Without one, it can only be opened from this database."),
                        new SelectableTextBlock { Text = _viewer.ProjectsFolder, FontSize = 11, Foreground = Look.Muted, TextWrapping = TextWrapping.Wrap }),
                ScriptCard(),
            },
        };
    }

    private readonly TextBox _scriptProject = new() { MaxLength = 80 }, _scriptFolders = Lines(), _scriptHosts = Lines(), _scriptGatherers = Lines();
    private SetupChoices? _script;

    private static TextBox Lines() => new() { AcceptsReturn = true, MinHeight = 52, MaxHeight = 120 };

    /// <summary>What is typed here changes only the script, not this deployment.</summary>
    private Control ScriptCard()
    {
        var form = new StackPanel { Spacing = 8, IsVisible = false };
        var make = Wide(Btn("Make a setup script", async () =>
        {
            _script = await _viewer.SetupChoicesAsync();
            (_scriptProject.Text, _scriptFolders.Text, _scriptHosts.Text, _scriptGatherers.Text) = (_script.Project, string.Join('\n', _script.Folders), string.Join('\n', _script.AllowedHosts), string.Join('\n', _script.Gatherers.Select(g => g.Name)));
            form.IsVisible = true;
        }));
        form.Children.AddRange([Muted("Project name"), _scriptProject, Muted("Folders of your own, one per line"), _scriptFolders, Muted("Allowed hosts, one per line"), _scriptHosts,
            Muted("Gatherers to build, one name per line. Each is built for Windows and Linux."), _scriptGatherers,
            Wide(Btn("Save the setup script...", async () =>
            {
                var choices = ScriptChoices();
                var bytes = SetupScript.Bytes(choices, DateTime.Now);
                if (await SaveAsync("Save the setup script", SetupScript.FileNameFor(choices), () => Task.FromResult<Stream>(new MemoryStream(bytes))) is { } to) ProjectNotice($"Saved as {to}. How to run it is at its top.");
            }, accent: true)), Muted("DNS suffixes, aliases and the time server are in the script as they are now.")]);
        return Card("Setup script", Muted("Sets up an empty deployment like this one again, for example after you delete it. It holds no keys or findings."), make, form);
    }

    /// <summary>The script with what is typed (also used by the headless render test).</summary>
    public string ScriptText() => SetupScript.Write(ScriptChoices(), DateTime.Now);

    private SetupChoices ScriptChoices() => _script!.With(_scriptProject.Text, _scriptFolders.Text, _scriptHosts.Text, _scriptGatherers.Text);

    private bool CanReplace => !_hasData || _saveCurrent.IsChecked == true || CredentialStore.IsDiscard(_discardWord.Text);

    private void UpdateProjectButtons()
    {
        if (_startNew is null || _import is null || _discardRow is null) return;
        _saveCurrent.IsVisible = _hasData;
        _discardRow.IsVisible = _hasData && _saveCurrent.IsChecked != true;
        _startNew.IsEnabled = CanReplace;
        _import.IsEnabled = CanReplace && _projectFiles.SelectedItem is ProjectFile;
    }

    private async Task LoadProjectAsync(SummaryView s)
    {
        var name = s.Project.Length > 0 ? s.Project : "(unnamed)";
        _space.SetTitle(ProjectSection, "Project: " + (name.Length > 28 ? name[..27] + "…" : name));
        _hasData = await _viewer.ProjectHasDataAsync();
        if (_shownName != s.Project) _projectName.Text = _shownName = s.Project; // don't overwrite a name being typed
        var files = await _viewer.ProjectFilesAsync();
        if (!files.SequenceEqual(_projectFiles.ItemsSource as IEnumerable<ProjectFile> ?? []))
        {
            var picked = (_projectFiles.SelectedItem as ProjectFile)?.Path;
            _projectFiles.ItemsSource = files;
            _projectFiles.SelectedItem = files.FirstOrDefault(f => f.Path == picked);
        }
        UpdateProjectButtons();
    }

    private void ProjectNotice(string text) => (_projectNotice.Text, _projectNotice.IsVisible) = (text, text.Length > 0);

    public async Task ExportProjectAsync(string? password, string? repeat)
    {
        var path = await _viewer.ExportProjectAsync(password, repeat);
        _exportPassword.Text = _exportRepeat.Text = "";
        await RefreshAsync();
        _exported = path.Split('/', '\\')[^1];
        (_saveExport!.IsVisible, _showExport!.IsVisible) = (true, false);
        ProjectNotice($"Exported to {path}");
    }

    private ProjectOptions ReplaceOptions() => new() { SaveCurrent = _saveCurrent.IsChecked == true, KeepDnsSettings = _keepDns.IsChecked == true };

    public async Task NewProjectAsync() => await ReplacedAsync("Started", await _viewer.NewProjectAsync(_newProject.Text, ReplaceOptions(), _discardWord.Text));

    public async Task ImportProjectAsync(string file) =>
        await ReplacedAsync("Imported", await _viewer.ImportProjectAsync(file, _importPassword.Text, ReplaceOptions(), _discardWord.Text));

    private async Task BrowseProjectAsync()
    {
        if (!CanReplace) throw new InvalidOperationException($"Type {CredentialStore.DiscardWord} first, or export the current project.");
        var picked = await StorageProvider.OpenFilePickerAsync(new Avalonia.Platform.Storage.FilePickerOpenOptions
        {
            Title = "Import a project",
            FileTypeFilter = [new Avalonia.Platform.Storage.FilePickerFileType("rekey project") { Patterns = ["*" + CredentialStore.ProjectExtension, "*.db"] }],
        });
        if (picked.Count > 0 && Avalonia.Platform.Storage.StorageProviderExtensions.TryGetLocalPath(picked[0]) is { } path)
        {
            await using var file = File.OpenRead(path);
            await ImportProjectAsync(await _viewer.AddProjectFileAsync(Path.GetFileName(path), file)); // the API can't read this computer's files
        }
    }

    private async Task ReplacedAsync(string verb, ProjectChange r)
    {
        _discardWord.Text = _newProject.Text = _importPassword.Text = "";
        _saveCurrent.IsChecked = true;
        await RefreshAsync();
        ProjectNotice($"{verb} {(r.Project.Length == 0 ? "an unnamed project" : r.Project)}{(r.Credentials > 0 ? $": {r.Credentials} credentials on {r.Hosts} hosts" : "")}." + (r.SavedTo is null ? "" : $" The previous project was saved to {r.SavedTo}"));
    }

    /// <summary>Another project took over (here or in another window): its numbers mean different credentials, so nothing stays selected.</summary>
    private void DropSelections()
    {
        _current = null;
        PickForVaults(null);
        DrawDetail();
        _reloading = true;
        try { _grid.SelectedItem = null; }
        finally { _reloading = false; }
        ShowProposals([]);
        _mergePick.Clear();
        _bundles = [];
        _bundlePick.ItemsSource = null;
        (_hostShown, _hostTitle.Text, _hostFacts.Text) = (null, "", "");
        (_farmName.Text, _farmNotice.Text) = ("", "");
        ShowHostFarm();
        ShowMetadata();
    }

    // ---------------------------------------------------------------- loading

    private async Task RefreshAsync() => await Guard(async () =>
    {
        var s = await _viewer.SummaryAsync();
        if (_generation != _viewer.Generation) { _generation = _viewer.Generation; DropSelections(); }
        _demo.IsVisible = _viewer.Demo;
        Title = ViewerTitle.Demo(_viewer) + ViewerTitle.Window(s) + (Address is null ? "" : $" ({Address})");
        _heading.Text = ViewerTitle.Heading(s);
        _summary.Children.Clear();
        var chip = Brush.Parse("#c8ffffff");
        foreach (var (text, status) in new[] { ($"{s.Credentials} credentials", ""), ($"{s.NeedsRotation} to rotate", CredentialStatus.NeedsRotation), ($"{s.Rotated} rotated", CredentialStatus.Rotated), ($"{s.Hosts} hosts", ""), ($"{s.Groups} linked groups", ""), (s.Provider, "") })
            _summary.Children.Add(status.Length == 0 ? Look.Pill(text, chip, Look.Ink) : Look.Pill(text, Look.Status(status).Back, Look.Status(status).Text));
        if (_viewer.Wrapper is { } reader)
        {
            var pill = Look.Pill($"read along by {reader}", chip, Look.Ink);
            ToolTip.SetTip(pill, FindingsClient.WrapperText(reader));
            _summary.Children.Add(pill);
        }
        var vaults = await _viewer.VaultsAsync();
        var access = await _viewer.VaultAccessAsync();
        _clouds = CloudMark.ByCredential(vaults, access);
        var hosts = await _viewer.HostsAsync();
        var selectedHost = _host.SelectedItem as string;
        var names = new[] { "Any host" }.Concat(hosts.Select(h => h.MachineName)).ToList();
        if (!(_host.ItemsSource as IEnumerable<string> ?? []).SequenceEqual(names))
        {
            _host.ItemsSource = names;
            _host.SelectedItem = names.Contains(selectedHost ?? "") ? selectedHost : "Any host";
        }
        var openHost = (_hostsGrid.SelectedItem as HostRow)?.MachineName;
        var pickedHosts = PickedHosts();
        _reloading = true;
        try
        {
            _hostsGrid.ItemsSource = hosts;
            _hostsGrid.SelectedItem = hosts.FirstOrDefault(h => h.MachineName == openHost);
            foreach (var h in hosts.Where(h => h.MachineName != openHost && pickedHosts.Contains(h.MachineName))) _hostsGrid.SelectedItems.Add(h);
        }
        finally { _reloading = false; }
        UpdateFarmButtons();
        ShowFarms(await _viewer.FarmsAsync());
        ShowQueue(await _viewer.QueueAsync());
        ShowWarnings(await _viewer.WarningsAsync());
        var allowed = await _viewer.AllowedHostsAsync();
        ShowAllowed(allowed);
        _azure.Show(vaults, access);
        _aws.Show(vaults, access);
        ShowGuide(await GettingStarted.LoadAsync(_viewer, s, hosts, allowed, access), GettingStarted.ShowFirst(s));
        ShowFolders(await _viewer.GathererFoldersAsync());
        ShowAnalyzers(await _viewer.GathererAnalyzersAsync());
        await LoadProjectAsync(s);
        await LoadDnsAsync();
        await LoadTabAsync();
        _reloaded = DateTime.UtcNow;
        _refreshed.Text = $"refreshed {DateTime.Now:T}";
    });

    /// <summary>The API says when the queue changes. When a bundle is done, its findings are shown.</summary>
    private Task QueueChangedAsync(QueueStatus q) => Dispatcher.UIThread.InvokeAsync(async () =>
    {
        var done = q.ShouldReload(_queue, DateTime.UtcNow - _reloaded);
        ShowQueue(q);
        if (done && _auto.IsChecked == true) await RefreshAsync();
    });

    private void ShowQueue(QueueStatus q)
    {
        _queue = q;
        (_queueStrip.IsVisible, _queueBar.IsVisible) = (q.Known, q.Busy);
        (_queueBar.Maximum, _queueBar.Value) = (Math.Max(1, q.Total), q.Finished);
        _queueText.Text = q.Text + (q.Current is { } id ? $"   Loading {id}" : "");
        (_queueStrip.Background, _queueText.Foreground) = q.Stalled ? Look.Status(CredentialStatus.NeedsRotation) : (Look.Soft, Look.Ink);
    }

    private void ShowWarnings(WarningList list)
    {
        if (list.Same(_warningsShown)) return; // keeps the scroll position and selected text
        _warningsShown = list;
        _warnings.IsVisible = list.Total > 0;
        _warnings.Header = new TextBlock { Text = $"{(list.Total == 1 ? "1 warning" : $"{list.Total} warnings")}: {list.Heading}", FontWeight = FontWeight.SemiBold, Foreground = Look.Status(CredentialStatus.NeedsRotation).Text };
        var make = Cards(async machine => { await ShowTabAsync("Hosts"); await SelectHostAsync(machine); });
        var cards = new WrapPanel();
        cards.Children.AddRange(list.Newest.Select(w => make.Card(w)));
        var rows = new StackPanel { Children = { cards } };
        if (list.Total > list.Newest.Count) rows.Children.Add(new TextBlock { Text = $"Only the newest {list.Newest.Count} are shown.", Foreground = Look.Muted });
        _warnings.Content = new ScrollViewer { MaxHeight = WarningsHeight, Content = rows, AllowAutoHide = false };
    }

    private WarningCards Cards(Func<string, Task>? openHost) => new(SelectCredentialAsync, openHost,
        w => Guard(async () =>
        {
            try { await _viewer.CloseWarningAsync(w); }
            finally
            {
                ShowWarnings(await _viewer.WarningsAsync());
                await LoadHostWarningsAsync();
            }
        }), host => Guard(async () => { await _viewer.AddAllowedHostsAsync([host]); await RefreshAsync(); }), OpenVaultAsync);

    /// <summary>The selected host's own warnings, on its details.</summary>
    private readonly Expander _hostWarnings = new() { IsVisible = false, IsExpanded = true, HorizontalAlignment = HorizontalAlignment.Stretch };
    private (string? Host, WarningList List) _hostWarningsShown = (null, WarningList.None);

    private async Task LoadHostWarningsAsync()
    {
        if (_hostShown is not { } machine) return;
        var list = await _viewer.HostWarningsAsync(machine);
        if (_hostShown != machine || _hostWarningsShown.Host == machine && _hostWarningsShown.List.Same(list)) return;
        _hostWarningsShown = (machine, list);
        _hostWarnings.IsVisible = list.Total > 0;
        _hostWarnings.Header = new TextBlock { Text = $"⚠ {(list.Total == 1 ? "1 warning" : $"{list.Total} warnings")}: {list.Heading}", TextWrapping = TextWrapping.Wrap, FontWeight = FontWeight.SemiBold, Foreground = Look.Status(CredentialStatus.NeedsRotation).Text };
        var make = Cards(null);
        var cards = new StackPanel();
        cards.Children.AddRange(list.Newest.Select(w => make.Card(w, fill: true)));
        _hostWarnings.Content = cards;
    }

    private async Task LoadTabAsync()
    {
        // Several can be open side by side.
        if (_space.IsOpen("Credentials")) await LoadCredentialsAsync();
        if (_space.IsOpen("Groups")) ShowGroups(await _viewer.GroupsAsync());
        if (_hostsGrid.SelectedItem is HostRow h) await LoadBundlesAsync(h.MachineName);
        await _remediation.LoadAsync();
        if (_current is null) return;
        try { await _viewer.DetailAsync(_current.Credential.Id); }
        catch (KeyNotFoundException) { _current = null; DrawDetail(); return; } // the data was reset elsewhere
        await ShowDetailAsync(_current.Credential.Id);
    }

    private Task LoadCredentialsAsync() => Guard(async () =>
    {
        var rows = await _viewer.CredentialsAsync(new CredentialFilter
        {
            Search = string.IsNullOrWhiteSpace(_search.Text) ? null : _search.Text.Trim(),
            Status = _status.SelectedIndex > 0 ? _status.SelectedItem as string : null,
            Kind = _kind.SelectedIndex > 0 ? _kind.SelectedItem as string : null,
            Host = _host.SelectedIndex > 0 ? _host.SelectedItem as string : null,
            Confidence = _confidence.SelectedIndex > 0 ? FindingsViewer.ConfidenceFilters[_confidence.SelectedIndex].Value : null,
        });
        _groupNames = await _viewer.GroupNamesAsync();
        ShowRows(rows, CredentialGrouping.Options[Math.Max(0, _groupBy.SelectedIndex)].Value, _host.SelectedIndex > 0 ? _host.SelectedItem as string : null);
    });

    private IReadOnlyDictionary<long, string> _groupNames = new Dictionary<long, string>();
    private IReadOnlyDictionary<long, string> _clouds = new Dictionary<long, string>();

    private void ShowRows(IReadOnlyList<CredentialView> credentials, CredentialGroupBy by, string? host)
    {
        var groups = CredentialGrouping.Group(credentials, by, host);
        var rows = groups.SelectMany(g => g.Credentials.Select(c => new CredentialListRow(g.Label, c, c.GroupId is { } id ? _groupNames.GetValueOrDefault(id) : null, _clouds.GetValueOrDefault(c.Id)))).ToList();
        if (_grid.ItemsSource is not null && by == _rowsGroupedBy && rows.SequenceEqual(_rows)) return; // an auto refresh with no news keeps collapsed groups and scroll position

        var selected = _grid.SelectedItems.OfType<CredentialListRow>().Select(r => (r.Group, r.Credential.Id)).ToHashSet();
        var view = new DataGridCollectionView(rows);
        if (by != CredentialGroupBy.None)
        {
            var description = new DataGridPathGroupDescription(nameof(CredentialListRow.Group));
            foreach (var g in groups) description.GroupKeys.Add(g.Label); // keeps the headings in order when a column is sorted
            view.GroupDescriptions.Add(description);
        }
        if (_grid.ItemsSource is DataGridCollectionView old) foreach (var s in old.SortDescriptions) view.SortDescriptions.Add(s);

        _reloading = true;
        try
        {
            _rows = rows;
            _rowsGroupedBy = by;
            _grid.ItemsSource = view;
            var pick = new List<CredentialListRow>();
            foreach (var same in rows.GroupBy(r => r.Credential.Id).Where(g => selected.Any(s => s.Id == g.Key)))
            {
                // By host, one credential can have several rows: reselect the ones that were selected, or the first after a regroup.
                var exact = same.Where(r => selected.Contains((r.Group, r.Credential.Id))).ToList();
                pick.AddRange(exact.Count > 0 ? exact : [same.First()]);
            }
            SelectRows(pick);
        }
        finally { _reloading = false; }
        UpdateDetailButtons();
    }

    private void SelectRows(IReadOnlyList<CredentialListRow> rows)
    {
        _grid.SelectedItem = null;
        _grid.SelectedItem = rows.FirstOrDefault(); // also makes it the current row; adding the current row to SelectedItems alone doesn't stick
        foreach (var r in rows.Skip(1)) _grid.SelectedItems.Add(r);
    }

    /// <summary>Selects exactly the rows of one linked group.</summary>
    public Task SelectGroupAsync(long groupId) => Guard(async () =>
    {
        var members = (await _viewer.CredentialsAsync(new CredentialFilter { GroupId = groupId })).Count;
        _reloading = true;
        try { SelectRows(_rows.Where(r => r.Credential.GroupId == groupId).ToList()); }
        finally { _reloading = false; }
        UpdateDetailButtons();
        var hidden = members - SelectedIds().Count;
        Notice($"Group {groupId}: {SelectedIds().Count} selected{(hidden > 0 ? $", {hidden} more hidden by the filters" : "")}.");
    });

    private async Task ShowGroupRowsAsync(long groupId)
    {
        _search.Text = "";
        _status.SelectedIndex = _kind.SelectedIndex = _host.SelectedIndex = _confidence.SelectedIndex = 0;
        await ShowTabAsync("Credentials");
        await SelectGroupAsync(groupId);
    }

    private void Notice(string text) => _notice.Text = _groupsNotice.Text = text;

    private void LinkNotice(string text) => (_linkNotice.Text, _linkNotice.IsVisible) = (text, text.Length > 0);

    private List<long> SelectedIds() => _grid.SelectedItems.OfType<CredentialListRow>().Select(r => r.Credential.Id).Distinct().ToList();

    private Task ShowDetailAsync(long id) => Guard(async () =>
    {
        if (_current?.Credential.Id != id) _status2.Text = "";
        _current = await _viewer.DetailAsync(id);
        PickForVaults(id);
        DrawDetail();
    });

    private void PickForVaults(long? id) { _azure.Select(id); _aws.Select(id); }

    private void DrawDetail(bool force = false)
    {
        // An auto refresh with no news keeps the text selection, and the cursor where someone is typing.
        var state = JsonSerializer.Serialize(new { _current, _showMarkdown, _rawMarkdown, _status2.Text, Group = _current?.Credential.GroupId is { } linked ? _groupNames.GetValueOrDefault(linked) : null });
        if (state == _drawn && !force) { UpdateDetailButtons(); return; }
        _drawn = state;
        var markdown = _showMarkdown && _current is not null ? MarkdownReport.Credential(_current) : null;
        _detail.Children.Clear();
        if (_current is null) { _detail.Children.Add(Muted("Select a credential.")); return; }
        var c = _current.Credential;
        var title = new SelectableTextBlock { Text = $"#{c.Id} {c.DisplayName}", FontSize = 16, FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 10, 0) };
        var copy = Btn("Copy as Markdown", CopyMarkdownAsync);
        _detail.Children.Add(new DockPanel { Children = { Dock(Row(copy, Btn(_showMarkdown ? "Hide Markdown" : "Show Markdown", () => { ShowMarkdown(!_showMarkdown); return Task.CompletedTask; })), Avalonia.Controls.Dock.Top), Dock(Look.Clouds(_clouds.GetValueOrDefault(c.Id), 20), Avalonia.Controls.Dock.Left), title } });
        if (_status2.Parent is Panel sp) sp.Children.Remove(_status2);
        if (_status2.Text is { Length: > 0 }) _detail.Children.Add(_status2);

        if (markdown is not null)
        {
            var formatted = new RadioButton { Content = "Formatted", IsChecked = !_rawMarkdown, GroupName = "markdown" };
            var raw = new RadioButton { Content = "Markdown text", IsChecked = _rawMarkdown, GroupName = "markdown" };
            raw.IsCheckedChanged += (_, _) => { if (raw.IsChecked == !_rawMarkdown) ShowMarkdown(true, raw.IsChecked == true); };
            _detail.Children.Add(Row(formatted, raw));
            _detail.Children.Add(_rawMarkdown
                ? new TextBox { Text = markdown, IsReadOnly = true, AcceptsReturn = true, FontFamily = _metadata.FontFamily, FontSize = 12, TextWrapping = TextWrapping.Wrap }
                : MarkdownPanel.Render(markdown));
            return;
        }

        var facts = new Grid { ColumnDefinitions = new ColumnDefinitions("110,*"), RowSpacing = 4 };
        var secretRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        secretRow.Children.Add(new TextBlock { Text = c.Masked, FontFamily = _metadata.FontFamily, VerticalAlignment = VerticalAlignment.Center });
        if (_current.NoSecret is { } none) secretRow.Children.Add(Muted(none));
        AddFact(facts, "Kind", new TextBlock { Text = $"{c.Kind} ({c.Confidence} confidence)" });
        AddFact(facts, "Status", new TextBlock { Text = $"{c.Status}  {c.StatusNote}{(c.RotatedAt is null ? "" : $" (rotated {c.RotatedAt})")}" });
        AddFact(facts, "Endpoint", new SelectableTextBlock { Text = c.Endpoint.Length == 0 ? "(none)" : c.Endpoint, TextWrapping = TextWrapping.Wrap });
        AddFact(facts, "Secret", secretRow);
        AddFact(facts, "Seen", new TextBlock { Text = $"{c.FirstSeen} to {c.LastSeen} on {c.Hosts} ({c.Occurrences} place(s))", TextWrapping = TextWrapping.Wrap });
        AddFact(facts, "Link group", new TextBlock { Text = c.GroupId is { } g ? $"{g}: {_groupNames.GetValueOrDefault(g)}" : "(not linked)" });
        if (_current.Exposure is { } exposure) AddFact(facts, "Exposure", new SelectableTextBlock { Text = exposure, TextWrapping = TextWrapping.Wrap });
        if (_current.MachineKey is { } use) AddFact(facts, "Used", new SelectableTextBlock { Text = use.Text, TextWrapping = TextWrapping.Wrap });
        if (_current.SshKey is { } key)
        {
            AddFact(facts, "Public key", new SelectableTextBlock { Text = key.Fingerprint, TextWrapping = TextWrapping.Wrap });
            AddFact(facts, "Gets in", new SelectableTextBlock { Text = key.Text, TextWrapping = TextWrapping.Wrap });
        }
        if (_current.SameValue.Count > 0)
            AddFact(facts, "Possible reuse", new SelectableTextBlock { Text = "Same value, not linked: " + string.Join("; ", _current.SameValue.Select(o => $"#{o.Id} {o.DisplayName}")), TextWrapping = TextWrapping.Wrap });
        _detail.Children.Add(facts);

        _detail.Children.Add(Row(_newStatus, _note, _wholeGroup, Btn(SetStatusLabel(), SetStatusAsync, accent: true)));
        _detail.Children.Add(_appliesTo);
        _detail.Children.Add(Row(Btn("Remediation...", () => { _space.Show(Remediation); return Task.CompletedTask; }), Btn("Unlink this one", () => UnlinkAsync([c.Id]))));
        UpdateDetailButtons();

        if (_current.Differences.Count > 0) _detail.Children.Add(Differences(_current.Differences, c.Id));
        if (_current.Vault is { } vault)
        {
            _detail.Children.Add(Section("In a vault"));
            _detail.Children.Add(new SelectableTextBlock { Text = $"{vault.Place}. {vault.Text}", TextWrapping = TextWrapping.Wrap });
            var cloud = VaultServices.CloudOf(vault.Service);
            _detail.Children.Add(Row(Btn("Open " + VaultServices.CloudText(cloud), () => OpenVaultAsync(cloud))));
        }
        _detail.Children.Add(Section("Where it was found"));
        _detail.Children.Add(SmallGrid(_current.Findings, ("Host", "Host"), ("File", "FilePath"), ("Location", "Location"), ("File changed", "FileChanged"), ("Linked from", "LinkedFrom"), ("Note", "Note")));
        if (_current.Members.Count > 0)
        {
            _detail.Children.Add(Section("Linked with"));
            var members = SmallGrid(_current.Members.Select(m => new { m.Credential.Id, m.Credential.DisplayName, m.Credential.Status, m.LinkedBy }).ToList(),
                ("ID", "Id"), ("Credential", "DisplayName"), ("Status", "Status"), ("Linked by", "LinkedBy"));
            members.DoubleTapped += async (_, _) => { if (members.SelectedItem?.GetType().GetProperty("Id")?.GetValue(members.SelectedItem) is long id) await SelectCredentialAsync(id); };
            _detail.Children.Add(members);
        }
        if (_current.Changes.Count > 0)
        {
            _detail.Children.Add(Section("Value changes"));
            var changes = SmallGrid(_current.Changes, ("Found (UTC)", "GatheredAt"), ("Old", "OldCredentialId"), ("New", "NewCredentialId"), ("Host", "Host"), ("File", "FilePath"), ("Location", "Location"));
            changes.DoubleTapped += async (_, _) => { if (changes.SelectedItem is ValueChange v) await SelectCredentialAsync(v.OldCredentialId == c.Id ? v.NewCredentialId : v.OldCredentialId); };
            _detail.Children.Add(changes);
        }
        _detail.Children.Add(Section("Status history"));
        _detail.Children.Add(SmallGrid(_current.History, ("When (UTC)", "ChangedAt"), ("From", "OldStatus"), ("To", "NewStatus"), ("Note", "Note")));
    }

    private readonly TextBlock _appliesTo = Muted("");
    private readonly RemediationCard _remediation;
    private readonly VaultPanel _azure, _aws;
    private Task OpenVaultAsync(string cloud) => ShowSideAsync(cloud == VaultServices.Azure ? AzureSection : AwsSection);
    private string? _drawn;
    private bool _showMarkdown, _rawMarkdown;

    /// <summary>Switches the details panel between its fields and the Markdown, formatted or as text (also used by the headless render test).</summary>
    public void ShowMarkdown(bool on, bool raw = false)
    {
        (_showMarkdown, _rawMarkdown) = (on, raw);
        DrawDetail();
    }

    private readonly TextBlock _status2 = new() { Foreground = Look.Muted };

    private async Task CopyMarkdownAsync()
    {
        if (_current is null || Clipboard is null) return;
        await Clipboard.SetTextAsync(MarkdownReport.Credential(_current));
        _status2.Text = "Copied as Markdown (secret masked).";
        DrawDetail();
    }

    private async Task ExportReportAsync()
    {
        var file = await StorageProvider.SaveFilePickerAsync(new Avalonia.Platform.Storage.FilePickerSaveOptions
        {
            Title = "Export Markdown report", SuggestedStartLocation = await Folders.StartAsync(StorageProvider),
            SuggestedFileName = $"credential-report-{DateTime.UtcNow:yyyyMMdd-HHmm}.md",
            DefaultExtension = "md",
            FileTypeChoices = [new Avalonia.Platform.Storage.FilePickerFileType("Markdown") { Patterns = ["*.md"] }],
        });
        if (file is null) return;
        var md = await MarkdownReport.FullAsync(_viewer);
        await using var stream = await file.OpenWriteAsync();
        await using var w = new StreamWriter(stream);
        await w.WriteAsync(md);
        App.Log?.Audit("Report").Information("report of all findings saved from the desktop viewer to {File}", file.Name);
        _refreshed.Text = $"report saved: {file.Name}";
    }

    private string SetStatusLabel() => SelectedIds() is { Count: > 1 } ids ? $"Set on {ids.Count} selected" : "Set status";

    private void UpdateDetailButtons()
    {
        var ids = SelectedIds();
        _picked.Text = $"{ids.Count} selected";
        _link.IsEnabled = ids.Count >= 2;
        _unlink.IsEnabled = SelectedLinkedIds().Count > 0;
        _clear.IsEnabled = ids.Count > 0;
        _ = _remediation.ForAsync(ids, _current?.Credential.Id);
        _appliesTo.IsVisible = _space?.PlaceOf(Details) is PanelPlace.Window or PanelPlace.Tab && _current is not null && ids.Count > 1; // the list may be out of sight
        _appliesTo.Text = $"{ids.Count} rows are selected in the list, so a new status goes to all of them. Remediation says which rows it is for. Everything else here is about #{_current?.Credential.Id}.";
        UpdateUndo();
        foreach (var b in _detail.GetVisualDescendantsOfType<Button>())
        {
            if (b.Content is string s && s.StartsWith("Set ", StringComparison.Ordinal)) b.Content = SetStatusLabel();
            if (b.Content as string == "Unlink this one") b.IsEnabled = _current?.Credential.GroupId is not null;
        }
    }

    private async Task SetStatusAsync()
    {
        var ids = SelectedIds();
        if (ids.Count == 0 && _current is not null) ids.Add(_current.Credential.Id);
        if (ids.Count == 0) return;
        await _viewer.SetStatusAsync(ids, _newStatus.SelectedItem as string ?? CredentialStatus.Rotated, _note.Text, _wholeGroup.IsChecked == true);
        _note.Text = "";
        await RefreshAsync();
    }

    private async Task LinkSelectedAsync()
    {
        var ids = SelectedIds();
        var g = await _viewer.LinkAsync(ids, string.IsNullOrWhiteSpace(_note.Text) ? null : _note.Text);
        await RefreshAsync();
        Notice($"Linked {ids.Count} credentials as group {g}.");
    }

    private List<long> SelectedLinkedIds() => _grid.SelectedItems.OfType<CredentialListRow>().Where(r => r.Credential.GroupId is not null).Select(r => r.Credential.Id).Distinct().ToList();

    private Task UnlinkSelectedAsync() => UnlinkAsync(SelectedLinkedIds());

    private async Task UnlinkAsync(IReadOnlyCollection<long> ids)
    {
        await _viewer.UnlinkAsync(ids);
        await RefreshAsync();
        Notice(ids.Count == 1 ? $"Unlinked #{ids.First()}." : $"Unlinked {ids.Count} credentials.");
    }

    private async Task UndoAsync()
    {
        try
        {
            var what = await _viewer.UndoLinkingAsync();
            ShowProposals([]); // the preview may no longer match
            await RefreshAsync();
            Notice(what is null ? "Nothing to undo." : $"Undone: {what}.");
            LinkNotice(_notice.Text ?? "");
        }
        finally { UpdateUndo(); }
    }

    private void UpdateUndo()
    {
        foreach (var b in new[] { _undo, _undo2, _undo3 })
        {
            b.Content = _viewer.NextUndo is { } what ? $"Undo: {what}" : "Undo linking";
            b.IsEnabled = _viewer.NextUndo is not null;
        }
    }

    private async Task MergeAsync()
    {
        var g = await _viewer.MergeGroupsAsync(_mergePick.ToList());
        _mergePick.Clear();
        await RefreshAsync();
        Notice($"Merged into group {g}.");
    }

    private void ShowGroups(IReadOnlyList<GroupView> groups)
    {
        UpdateUndo();
        var shown = JsonSerializer.Serialize(groups);
        if (shown == _groupsShown) return; // an auto refresh with no news keeps a name that is being typed
        _groupsShown = shown;
        _mergePick.IntersectWith(groups.Select(g => g.GroupId));
        _merge.IsEnabled = _mergePick.Count >= 2;
        _groupsPanel.Children.Clear();
        if (groups.Count == 0) _groupsPanel.Children.Add(Muted("No linked groups yet. Select two or more rows on the Credentials tab, then Link selected."));
        foreach (var g in groups)
        {
            var list = new StackPanel { Spacing = 2 };
            foreach (var m in g.Members)
            {
                var link = new Button { Content = new TextBlock { Text = $"#{m.Id} {m.DisplayName}   [{m.Status}]" }, Background = Brushes.Transparent, BorderThickness = new Thickness(0), Padding = new Thickness(2), Foreground = Look.Link };
                var id = m.Id;
                link.Click += async (_, _) => await SelectCredentialAsync(id);
                list.Children.Add(Row(Look.Clouds(_clouds.GetValueOrDefault(id)), link, Btn("Remove from group", () => UnlinkAsync([id]))));
            }
            foreach (var r in g.Reasons) list.Children.Add(Muted("why: " + r));
            _groupsPanel.Children.Add(Card($"Group {g.GroupId}  [{g.Statuses}]", GroupBar(g), list));
        }
    }

    private WrapPanel GroupBar(GroupView g)
    {
        var pick = new CheckBox { IsChecked = _mergePick.Contains(g.GroupId), MinWidth = 0 };
        ToolTip.SetTip(pick, "Pick to merge");
        pick.IsCheckedChanged += (_, _) =>
        {
            if (pick.IsChecked == true) _mergePick.Add(g.GroupId); else _mergePick.Remove(g.GroupId);
            _merge.IsEnabled = _mergePick.Count >= 2;
        };
        var badge = Badge(g.GroupId);
        ToolTip.SetTip(badge, "Show these rows on the Credentials tab");
        badge.Click += async (_, _) => await ShowGroupRowsAsync(g.GroupId);
        var name = new TextBox { Text = g.Label, Width = 340, MaxLength = CredentialStore.MaxGroupNameLength, PlaceholderText = "Group name" };
        var status = new ComboBox { Width = 150, ItemsSource = FindingsViewer.SettableStatuses, SelectedItem = CredentialStatus.Rotated };
        return Row(pick, badge, name,
            Btn("Save name", async () => { await _viewer.RenameGroupAsync(g.GroupId, name.Text); await RefreshAsync(); Notice($"Group {g.GroupId} renamed."); }),
            status,
            Btn($"Set on all {g.Members.Count}", async () =>
            {
                var s = (string)status.SelectedItem!;
                var changed = await _viewer.SetGroupStatusAsync(g.GroupId, s);
                await RefreshAsync();
                Notice($"{s} set on {changed.Count} credentials in group {g.GroupId}.");
            }),
            Btn("Dissolve group", async () =>
            {
                var ids = await _viewer.DissolveGroupAsync(g.GroupId);
                await RefreshAsync();
                Notice($"Group {g.GroupId} dissolved: {ids.Count} credentials unlinked.");
            }));
    }

    private Task LoadBundlesAsync(string machine) => Guard(async () =>
    {
        _hostShown = machine;
        ShowHostFarm();
        await LoadHostWarningsAsync();
        var bundles = await _viewer.BundlesAsync(machine);
        if (_hostShown != machine) return; // another host was picked meanwhile
        if (_hostsGrid.SelectedItem is HostRow h && h.MachineName == machine)
            (_hostTitle.Text, _hostFacts.Text) = (machine, string.Join("\n", new[] { ("Compromised", h.VerdictText), ("FQDN", h.Fqdn), ("OS", h.Os), ("Credentials", $"{h.Credentials}"), ("Last gathered", $"{h.LastSeen}") }.Where(f => !string.IsNullOrEmpty(f.Item2)).Select(f => $"{f.Item1}: {f.Item2}")));
        var verdict = (_hostsGrid.ItemsSource as IEnumerable<HostRow>)?.FirstOrDefault(x => x.MachineName == machine)?.Verdict;
        _hostTitle.Foreground = Look.Host(verdict);
        await LoadAffectedAsync(machine, verdict);
        if (_hostShown != machine) return;
        if (_bundles.Count > 0 && bundles.Select(b => b.BundleId).SequenceEqual(_bundles.Select(b => b.BundleId))) return; // a refresh: keep the chosen bundle and the scroll position
        _bundles = bundles;
        _bundlePick.ItemsSource = _bundles.Select(b => $"{b.GatheredAt}  ({b.BundleId})").ToList();
        _bundlePick.SelectedIndex = _bundles.Count > 0 ? 0 : -1;
        ShowMetadata();
    });

    private void ShowMetadata()
    {
        ShowPorts(HostPorts.From(PickedBundle?.Metadata));
        var metadata = PickedMetadata;
        var tree = metadata is not null && _metadataAsText.IsChecked != true;
        _metadataTree.IsVisible = tree;
        _metadataScroll.IsVisible = !tree; // all of it: an empty scroll area on top would take the tree's clicks
        _metadataAsText.IsEnabled = metadata is not null;
        _expandAll!.IsEnabled = _collapseAll!.IsEnabled = tree;
        _metadata.Text = metadata is not null ? JsonDisplay.Text(metadata)
            : PickedBundle is null ? "Select a host to see what the gatherer recorded." : "This bundle has no metadata.";
        _metadataTree.ItemsSource = tree ? JsonItems(metadata, "") : null;
    }

    private void ShowPorts(IReadOnlyList<OpenPort>? ports)
    {
        _portsPart.Header = ports is null ? "Open ports" : $"Open ports ({ports.Count})";
        _ports.Children.Clear();
        TextBlock Note(string text) => new() { Text = text, Foreground = Look.Muted, FontSize = 12, TextWrapping = TextWrapping.Wrap };
        if (ports is not { Count: > 0 })
        {
            _ports.Children.Add(Note(ports is not null ? "None were open." : PickedBundle is null ? "Select a host to see its open ports." : "This bundle doesn't have them. Gather again with a newer gatherer."));
            return;
        }
        _ports.Children.Add(Note("TCP ports that were open when the bundle was gathered. The name is what a port is usually for, and pointing at it shows more; the program is what was really there. A firewall can still block them."));
        var table = new Grid { ColumnDefinitions = new("Auto,Auto,*") };
        void Cell(int row, int column, string text, string? tip, bool head = false)
        {
            var cell = new SelectableTextBlock { Text = text, FontSize = 12, Margin = new Thickness(0, 2, 16, 2), FontWeight = head ? FontWeight.SemiBold : FontWeight.Normal, TextTrimming = TextTrimming.CharacterEllipsis };
            if (!string.IsNullOrEmpty(tip)) ToolTip.SetTip(cell, tip);
            Avalonia.Controls.Grid.SetRow(cell, row);
            Avalonia.Controls.Grid.SetColumn(cell, column);
            table.Children.Add(cell);
        }
        table.RowDefinitions.AddRange(Enumerable.Range(0, ports.Count + 1).Select(_ => new RowDefinition(GridLength.Auto)));
        foreach (var (i, title) in new[] { "Port", "Reached from", "Program" }.Index()) Cell(0, i, title, null, head: true);
        foreach (var (i, p) in ports.Index())
        {
            Cell(i + 1, 0, p.Label, p.Services);
            Cell(i + 1, 1, p.From, p.Addresses);
            Cell(i + 1, 2, p.By, p.Program);
        }
        _ports.Children.Add(table);
    }

    private BundleView? PickedBundle => _bundlePick.SelectedIndex >= 0 && _bundlePick.SelectedIndex < _bundles.Count ? _bundles[_bundlePick.SelectedIndex] : null;
    private System.Text.Json.Nodes.JsonNode? PickedMetadata => HostPorts.Rest(PickedBundle?.Metadata);

    /// <summary>One tree item per JSON value. Closed sections are remembered by path, so they stay closed after a refresh and for the next host.</summary>
    private List<TreeViewItem> JsonItems(System.Text.Json.Nodes.JsonNode? parent, string parentPath)
    {
        var items = new List<TreeViewItem>();
        foreach (var (name, node, path) in JsonDisplay.Children(parent, parentPath) ?? [])
        {
            var section = JsonDisplay.Children(node, path) is { Count: > 0 };
            TextBlock text = section ? new TextBlock() : new SelectableTextBlock();
            text.FontFamily = _metadata.FontFamily;
            text.FontSize = 12;
            text.Inlines = [];
            if (name is not null)
            {
                text.Inlines.Add(new Avalonia.Controls.Documents.Run($"\"{name}\"") { Foreground = JsonKey, FontWeight = FontWeight.SemiBold });
                text.Inlines.Add(new Avalonia.Controls.Documents.Run(": "));
            }
            var item = new TreeViewItem { Header = text, MinHeight = 0, Padding = new Thickness(2, 1) };
            if (section)
            {
                var end = new Avalonia.Controls.Documents.Run { Foreground = Look.Muted };
                text.Inlines.Add(end);
                text.Background = Brushes.Transparent; // the whole line can be clicked, not just the letters
                void Closed(bool closed) => end.Text = closed ? JsonDisplay.Closed(node) : node is System.Text.Json.Nodes.JsonArray ? "[" : "{";
                item.ItemsSource = JsonItems(node, path);
                item.IsExpanded = !_closedSections.Contains(path);
                Closed(!item.IsExpanded);
                item.PropertyChanged += (_, e) =>
                {
                    if (e.Property != TreeViewItem.IsExpandedProperty) return;
                    if (item.IsExpanded) _closedSections.Remove(path); else _closedSections.Add(path);
                    Closed(!item.IsExpanded);
                };
                text.Tapped += (_, _) => item.IsExpanded = !item.IsExpanded;
                text.DoubleTapped += (_, e) => { item.IsExpanded = !item.IsExpanded; e.Handled = true; }; // a quick second click comes as this instead of Tapped
            }
            else text.Inlines.Add(new Avalonia.Controls.Documents.Run(JsonDisplay.Value(node)) { Foreground = JsonColors[JsonDisplay.Kind(node)] });
            items.Add(item);
        }
        return items;
    }

    private static readonly IBrush JsonKey = Brush.Parse("#0b4f94");
    private static readonly Dictionary<string, IBrush> JsonColors = new()
    {
        ["string"] = Brush.Parse("#15713f"), ["number"] = Brush.Parse("#955800"), ["bool"] = Brush.Parse("#6b3fa0"), ["null"] = Brush.Parse("#6b3fa0"),
    };

    private void ErrorsInWindows()
    {
        foreach (var (panel, _, error) in _panelTops) (error.Text, error.IsVisible) = (_error.Text, _error.IsVisible && _space.PlaceOf(panel) == PanelPlace.Window);
    }

    private async Task Guard(Func<Task> f)
    {
        try
        {
            await f();
            _error.IsVisible = false;
            ErrorsInWindows();
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
        {
            _error.Text = ex.Message;
            _error.IsVisible = true;
            ErrorsInWindows();
        }
    }

    // ---------------------------------------------------------------- helpers

    private static DataGrid Grid(bool main) => new()
    {
        AutoGenerateColumns = false, IsReadOnly = true, CanUserResizeColumns = true, CanUserSortColumns = true,
        GridLinesVisibility = DataGridGridLinesVisibility.Horizontal, HeadersVisibility = DataGridHeadersVisibility.Column,
        SelectionMode = DataGridSelectionMode.Single, FontSize = main ? 13 : 12, Background = Brushes.White,
    };

    private static void AddColumns(DataGrid g, params (string Header, string Path)[] cols) => AddColumns(g, true, cols);

    private static void AddColumns(DataGrid g, bool stars, params (string Header, string Path)[] cols)
    {
        foreach (var (h, p) in cols)
            g.Columns.Add(new DataGridTextColumn { Header = h, Binding = new Binding(p) { Mode = BindingMode.OneWay }, Width = stars && h is "Credential" or "File" or "Location" or "Why" or "Note" ? new DataGridLength(1, DataGridLengthUnitType.Star) : DataGridLength.Auto, MinWidth = h is "Credential" ? 220 : h is "Why" ? 160 : 0 });
    }

    private static DataGrid SmallGrid(System.Collections.IEnumerable items, params (string Header, string Path)[] cols)
    {
        var g = Grid(false);
        AddColumns(g, false, cols); // natural widths; the grid scrolls sideways for long paths
        g.ItemsSource = items;
        g.MaxHeight = 220;
        return g;
    }

    private Button Btn(string text, Func<Task> onClick, bool accent = false)
    {
        var b = new Button { Content = text };
        if (accent) b.Classes.Add("accent");
        b.Click += async (_, _) => await Guard(onClick);
        return b;
    }

    private static T Dock<T>(T c, Avalonia.Controls.Dock d) where T : Control { DockPanel.SetDock(c, d); return c; }
    private static T Col<T>(T c, int col) where T : Control { Avalonia.Controls.Grid.SetColumn(c, col); return c; }
    private static Border Surface(Control child) => new()
    {
        Background = Brushes.White, BorderBrush = Look.Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12), ClipToBounds = true, Child = child,
    };

    /// <summary>The Status column: a colored pill. Rows are recycled, so it follows its data context.</summary>
    private static Decorator NameCell()
    {
        var cell = new Decorator { Margin = new Thickness(12, 0) };
        cell.DataContextChanged += (_, _) =>
        {
            cell.Child = null;
            if (cell.DataContext is not CredentialListRow row) return;
            cell.Child = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Children = { Look.Clouds(row.Clouds), new TextBlock { Text = row.Credential.DisplayName, VerticalAlignment = VerticalAlignment.Center } } };
        };
        return cell;
    }

    private static Decorator StatusCell()
    {
        var cell = new Decorator { Margin = new Thickness(8, 0) };
        cell.DataContextChanged += (_, _) =>
        {
            cell.Child = null;
            if (cell.DataContext is not CredentialListRow row) return;
            var (back, text) = Look.Status(row.Credential.Status);
            cell.Child = Look.Pill(row.Credential.Status, back, text);
        };
        return cell;
    }

    private static TextBlock Muted(string t) => new() { Text = t, Foreground = Look.Muted, TextWrapping = TextWrapping.Wrap };
    private static TextBlock Section(string t) => new() { Text = t.ToUpperInvariant(), Foreground = Look.Section, FontSize = 12, FontWeight = FontWeight.SemiBold, Margin = new Thickness(0, 12, 0, 0) };
    private static WrapPanel Row(params Control[] items)
    {
        var p = new WrapPanel { ItemSpacing = 8, LineSpacing = 6 }; // wraps when the window or the space beside the project panel is narrow
        foreach (var i in items)
        {
            if (i.Parent is Panel old) old.Children.Remove(i); // shared inputs move to the redrawn panel
            i.VerticalAlignment = VerticalAlignment.Center;
            p.Children.Add(i);
        }
        return p;
    }
    internal static Border Card(string title, params Control[] body)
    {
        var p = new StackPanel { Spacing = 8 };
        p.Children.Add(new TextBlock { Text = title.ToUpperInvariant(), Foreground = Look.Section, FontSize = 12, FontWeight = FontWeight.SemiBold });
        foreach (var b in body) p.Children.Add(b);
        return new Border { BorderBrush = Look.Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12), Padding = new Thickness(14, 12), Background = Brushes.White, BoxShadow = Look.Shadow, Child = p };
    }
    private static void AddFact(Grid g, string label, Control value)
    {
        var row = g.RowDefinitions.Count;
        g.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
        var l = new TextBlock { Text = label, Foreground = Look.Muted };
        Avalonia.Controls.Grid.SetRow(l, row);
        Avalonia.Controls.Grid.SetRow(value, row);
        Avalonia.Controls.Grid.SetColumn(value, 1);
        g.Children.Add(l);
        g.Children.Add(value);
    }
}

/// <summary>One line in the credentials list. By host, a credential found on several hosts has a line under each.</summary>
public sealed record CredentialListRow(string Group, CredentialView Credential, string? LinkName, string? Clouds = null);

/// <summary>A proposed link with its checkbox.</summary>
public sealed class ProposalRow
{
    public required ProposalView Proposal { get; init; }
    public bool Checked { get; set; }
}

internal static class VisualExtensions
{
    public static IEnumerable<T> GetVisualDescendantsOfType<T>(this Control root) where T : Control
    {
        foreach (var child in root.GetLogicalChildren())
        {
            if (child is T t) yield return t;
            if (child is Control c) foreach (var d in c.GetVisualDescendantsOfType<T>()) yield return d;
        }
    }

    private static IEnumerable<Avalonia.LogicalTree.ILogical> GetLogicalChildren(this Control c) => ((Avalonia.LogicalTree.ILogical)c).LogicalChildren;
}
