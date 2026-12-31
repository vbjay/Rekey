using Avalonia;
using Avalonia.Media;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Controls.Templates;
using Avalonia.Threading;
using Dock.Avalonia.Controls;
using Dock.Model.Avalonia;
using Dock.Model.Avalonia.Controls;
using Dock.Model.Core;

namespace Rekey.Desktop;

public enum PanelPlace { Side, Tab, Window }

/// <param name="Left">Whether its side of the tabs is the left one.</param>
public sealed record PanelContent(string Name, Control Content, bool Left);

/// <summary>
/// The main area as in Visual Studio: views as tabs, and panels that can be beside them, a tab among them, hidden at the edge, or in a window of their own.
/// Each stays one and the same control wherever it goes, so it keeps what was typed and follows the list.
/// </summary>
public sealed class Workspace : Decorator
{
    private readonly Factory _factory = new();
    private readonly DockControl _dock;
    private readonly List<Document> _views;
    private readonly List<Tool> _panels = [];
    private readonly HashSet<Tool> _left = [];
    private readonly Dictionary<Tool, PanelPlace> _before = [];
    private readonly HashSet<Tool> _hidden = []; // at the edge, or were before they got a window
    private readonly IReadOnlyList<string> _order;
    private readonly IReadOnlyCollection<string> _front;
    private RootDock _root = null!;
    private DocumentDock _tabs = null!;
    private string _open = "";
    private bool _closing, _moving;

    /// <summary>Other views are open than before.</summary>
    public event Action? ViewsChanged;
    /// <summary>A panel may be somewhere else now.</summary>
    public event Action? Moved;

    /// <param name="order">All names, as someone goes through them from left to right.</param>
    /// <param name="front">Those that are in front at the start, of the views and of each side. For a side without one it is the first.</param>
    public Workspace(IEnumerable<(string Name, Control Content)> views, IEnumerable<PanelContent> panels, IReadOnlyList<string> order, IReadOnlyCollection<string> front, WindowIcon? icon)
    {
        (_order, _front) = (order, front);
        _views = views.OrderBy(v => At(v.Name)).Select(v => new Document { Id = v.Name, Title = v.Name, CanClose = false, CanFloat = false, Content = Same(v.Content) }).ToList();
        foreach (var p in panels.OrderBy(p => At(p.Name)))
        {
            var t = new Tool { Id = p.Name, Title = p.Name, CanClose = false, Content = Same(p.Content) };
            _panels.Add(t);
            if (p.Left) _left.Add(t);
        }
        IHostWindow Host() => new HostWindow { Icon = icon, MinWidth = 420, MinHeight = 300, Background = Look.Page, Foreground = Look.Ink, FontFamily = FontFamily.Parse("fonts:Inter#Inter, $Default") };
        _factory.HostWindowLocator = new Dictionary<string, Func<IHostWindow?>> { [nameof(IDockWindow)] = Host };
        _factory.DefaultHostWindowLocator = Host;
        _dock = new DockControl { Factory = _factory, InitializeLayout = true, InitializeFactory = false };
        _factory.ActiveDockableChanged += (_, _) => Later();
        _factory.DockableAdded += (_, _) => Later();
        _factory.DockableRemoved += (_, _) => Later();
        _factory.DockableMoved += (_, _) => Later();
        _factory.WindowClosed += (_, _) => Later();
        Build(_left);
        Child = _dock;
    }

    private int At(string? name) => _order.ToList().IndexOf(name ?? "");
    private T Front<T>(IEnumerable<T> of) where T : IDockable => of.OrderByDescending(d => _front.Contains(d.Id)).First();

    /// <summary>Adds it where it belongs among those that are there.</summary>
    private void AddInOrder(IDock dock, Tool t)
    {
        var next = dock.VisibleDockables?.ToList().FindIndex(d => At(d.Id) > At(t.Id)) ?? -1;
        if (next < 0) _factory.AddDockable(dock, t); else _factory.InsertDockable(dock, t, next);
    }

    /// <summary>The same control every time it is shown, taken from where it was.</summary>
    private static object Same(Control c) => new Func<IServiceProvider, object>(_ =>
    {
        if (c.Parent is ContentControl cc) cc.Content = null;
        else if (c.Parent is ContentPresenter cp) cp.Content = null;
        return new TemplateResult<Control>(c, new NameScope());
    });

    private void Build(IReadOnlyCollection<Tool> hide)
    {
        _tabs = new DocumentDock { Id = "views", IsCollapsable = false, CanCreateDocument = false, Proportion = 0.43, VisibleDockables = _factory.CreateList<IDockable>([.. _views]), ActiveDockable = Front(_views) };
        _root = (RootDock)_factory.CreateRootDock();
        _root.VisibleDockables = _factory.CreateList<IDockable>(new ProportionalDock
        {
            Orientation = Orientation.Horizontal,
            VisibleDockables = _factory.CreateList<IDockable>(SideOf([.. _panels.Where(_left.Contains)]), new ProportionalDockSplitter(), _tabs, new ProportionalDockSplitter(), SideOf([.. _panels.Where(p => !_left.Contains(p))])),
        });
        _root.DefaultDockable = _root.ActiveDockable = _root.VisibleDockables[0];
        _factory.InitLayout(_root);
        _dock.Layout = _root;
        foreach (var t in _panels.Where(hide.Contains)) Hide(t);
    }

    private ToolDock SideOf(params Tool[] panels) =>
        new() { Alignment = _left.Contains(panels[0]) ? Alignment.Left : Alignment.Right, Proportion = _left.Contains(panels[0]) ? 0.24 : 0.33, VisibleDockables = _factory.CreateList<IDockable>(panels), ActiveDockable = Front(panels) };

    /// <summary>Everything where it was at the start: on the right one panel is open with the others behind it, and the left ones are a click away at the edge.</summary>
    public void Reset() => Arrange(_left);

    private void Arrange(IReadOnlyCollection<Tool> hide)
    {
        var active = OpenView();
        foreach (var p in _panels) if (PlaceOf(p) == PanelPlace.Window) Place(p.Id, PanelPlace.Side);
        foreach (var d in _views.Concat<IDockable>(_panels)) if (_factory.IsDockablePinned(d, _root)) _factory.UnpinDockable(d);
        Build(hide);
        _factory.SetActiveDockable(active);
        Later();
    }

    private Tool Panel(string name) => _panels.First(p => p.Id == name);

    public bool IsOpen(string view) => _views.First(v => v.Id == view) is var v && (v.Owner as IDock)?.ActiveDockable == v;

    public void ShowView(string view) => _factory.SetActiveDockable(_views.First(v => v.Id == view));

    public PanelPlace PlaceOf(string panel) => PlaceOf(Panel(panel));
    private PanelPlace PlaceOf(Tool t) => _factory.FindRoot(t, _ => true) != _root ? PanelPlace.Window : t.Owner is DocumentDock ? PanelPlace.Tab : PanelPlace.Side;

    /// <summary>The window a panel is in; null while it is in the main one.</summary>
    public Window? WindowOf(string panel) => PlaceOf(panel) == PanelPlace.Window ? _factory.FindRoot(Panel(panel), _ => true)?.Window?.Host as Window : null;

    /// <summary>Brings a panel to the front, wherever it is.</summary>
    public void Show(string panel)
    {
        var t = Panel(panel);
        if (_factory.IsDockablePinned(t, _root)) _factory.UnpinDockable(t); // it was hidden at the edge
        _factory.SetActiveDockable(t);
        if (WindowOf(panel) is not { } w) return;
        if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
        w.Activate();
    }

    /// <summary>Brings a panel to the front if the other one covers it; otherwise nothing moves.</summary>
    public void Uncover(string panel, string by)
    {
        var (t, over) = (Panel(panel), Panel(by));
        if (t.Owner is ToolDock d && d == over.Owner && d.ActiveDockable == over) _factory.SetActiveDockable(t);
    }

    private void Hide(Tool t)
    {
        _factory.PinDockable(t);
        // How wide it slides out. The library takes the width it had beside the list, which is none if it was never there.
        t.GetPinnedBounds(out _, out _, out var width, out _);
        if (!(width >= 200)) t.SetPinnedBounds(0, 0, _left.Contains(t) ? 360 : 560, 600);
    }

    private bool Hidden(Tool t) => _factory.IsDockablePinned(t, _root);
    public bool IsHidden(string panel) => Hidden(Panel(panel));

    /// <summary>All panels beside the list, none hidden.</summary>
    public void ShowPanels() => Arrange([]);

    /// <summary>All panels at the edges, where their names stay to bring them back.</summary>
    public void HidePanels() => Arrange(_panels);

    /// <summary>All panels as tabs, behind the view that is open.</summary>
    public void TabPanels()
    {
        var active = OpenView();
        foreach (var p in _panels) Place(p.Id, PanelPlace.Tab);
        _factory.SetActiveDockable(active);
    }

    public bool AnyWindow => _panels.Any(p => PlaceOf(p) == PanelPlace.Window);

    /// <summary>Puts every panel that has a window back where it was.</summary>
    public void PutBackAll()
    {
        var active = OpenView();
        var back = _panels.Where(p => PlaceOf(p) == PanelPlace.Window).ToList();
        foreach (var p in back) PutBack(p.Id);
        foreach (var side in back.Where(p => PlaceOf(p) == PanelPlace.Side && !Hidden(p)).GroupBy(_left.Contains)) _factory.SetActiveDockable(Front(side));
        _factory.SetActiveDockable(active);
    }

    private Document OpenView() => _views.FirstOrDefault(v => IsOpen(v.Id)) ?? Front(_views);

    public void SetTitle(string panel, string title) => Panel(panel).Title = title;

    public void PutBack(string panel)
    {
        var t = Panel(panel);
        var (to, hide) = (_before.GetValueOrDefault(t), _hidden.Contains(t));
        Place(panel, to);
        if (hide && to == PanelPlace.Side && !Hidden(t)) Hide(t);
    }

    public void Place(string panel, PanelPlace to)
    {
        var t = Panel(panel);
        var from = PlaceOf(t);
        if (from == to && !Lost(t)) { Show(panel); return; }
        _moving = true;
        try
        {
            if (_factory.IsDockablePinned(t, _root)) _factory.UnpinDockable(t);
            if (to == PanelPlace.Window)
            {
                _factory.FloatDockable(t);
                if (WindowOf(panel) is { } w) (w.Width, w.Height) = (820, 760);
            }
            else
            {
                if (t.Owner is IDock { VisibleDockables: { } among } && among.Contains(t)) _factory.RemoveDockable(t, collapse: true);
                var beside = to == PanelPlace.Side ? _panels.Where(p => p != t && _left.Contains(p) == _left.Contains(t) && !Lost(p) && PlaceOf(p) == PanelPlace.Side && !_factory.IsDockablePinned(p, _root)).Select(p => p.Owner).OfType<ToolDock>().FirstOrDefault() : null;
                if (to == PanelPlace.Tab) AddInOrder(_tabs, t);
                else if (beside is not null) AddInOrder(beside, t);
                else _factory.SplitToDock(_tabs, SideOf(t), _left.Contains(t) ? DockOperation.Left : DockOperation.Right);
            }
            _factory.SetActiveDockable(t);
        }
        finally { _moving = false; }
        Later();
    }

    /// <summary>In no window any more: the one it was in has been closed.</summary>
    private bool Lost(Tool t)
    {
        if (_factory.IsDockablePinned(t, _root)) return false;
        for (IDockable at = t; ; at = at.Owner!)
        {
            if (at == _root || _root.Windows?.Any(w => w.Layout == at) == true) return false;
            if (at.Owner is not IDock { VisibleDockables: { } among } || !among.Contains(at)) return true;
        }
    }

    private bool _asked;

    /// <summary>After the current change is complete: Dock reports the steps of a move one by one.</summary>
    private void Later()
    {
        if (_asked || _closing || _moving) return;
        _asked = true;
        Dispatcher.UIThread.Post(() =>
        {
            _asked = false;
            if (_closing) return;
            foreach (var p in _panels.Where(Lost).ToList()) PutBack(p.Id);
            foreach (var p in _panels)
            {
                var at = PlaceOf(p);
                p.CanClose = at == PanelPlace.Window; // closing puts it back, so only there
                if (at == PanelPlace.Window) continue;
                _before[p] = at;
                if (Hidden(p)) _hidden.Add(p); else _hidden.Remove(p);
            }
            Moved?.Invoke();
            var open = string.Join('|', _views.Where(v => IsOpen(v.Id)).Select(v => v.Id));
            if (open == _open) return;
            _open = open;
            ViewsChanged?.Invoke();
        });
    }

    /// <summary>With the main window.</summary>
    public void CloseWindows()
    {
        _closing = true;
        foreach (var w in _factory.HostWindows.OfType<Window>().ToList()) w.Close();
    }
}
