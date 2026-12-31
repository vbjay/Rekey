using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Media.Imaging;
using Avalonia.VisualTree;
using Xunit;
using Rekey.Analyzers;
using Rekey.Core.Analyzers;
using Rekey.Core.Gathering;
using Rekey.Desktop;
using Rekey.Core.Models;
using Rekey.Store;
using Rekey.Tests;

[assembly: AvaloniaTestApplication(typeof(Rekey.Desktop.Tests.HeadlessApp))]

namespace Rekey.Desktop.Tests;

public static class HeadlessApp
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>()
        .UseSkia()
        .WithInterFont()
        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}

public class DesktopViewerTests
{
    /// <summary>Building takes as long as the test wants.</summary>
    private sealed class SlowGatherers : IGatherers
    {
        public System.Collections.Concurrent.ConcurrentQueue<string> Asked { get; } = new();
        public TaskCompletionSource<GathererMade> Answer { get; } = new();
        public GathererInfo Info => new(null, "https://intake.example.test:8443");
        public GathererMade Make(string name, string? runtime, string? host, IReadOnlyList<string> folders) { Asked.Enqueue(name); return Answer.Task.GetAwaiter().GetResult(); }
        public string? FileFor(string name, string? runtime) => null;
        public IReadOnlyList<ExtraAnalyzers> Analyzers { get; private set; } = [new("Acme.Analyzers", null, [], [], ExtraAnalyzersState.Available, "Acme.Analyzers")];
        public IReadOnlyList<string> AddAnalyzers(string name, string? version) { Analyzers = [new(name, version, [], [], ExtraAnalyzersState.Added)]; return [name]; }
        public bool RemoveAnalyzers(string name) { Analyzers = []; return true; }
    }

    /// <summary>The API isn't running yet: the window says so and goes on trying. It is the same window that then shows the findings: in WSL a second one takes the focus.</summary>
    [AvaloniaFact]
    public async Task Waits_for_the_API_and_then_opens()
    {
        var file = Path.Combine(Path.GetTempPath(), "rekey-connect-" + Guid.NewGuid().ToString("N") + ".db");
        using var store = CredentialStore.Open(file, "test-db-key-not-real");
        using var real = new FindingsViewer(store);
        using var nobody = new ApiConnection(new ViewerConfig { Name = "t", ApiUrl = "https://127.0.0.1:9", CertificateSha256 = new string('a', 64), Token = "cra_x" }, new Down());
        static bool Covered(MainWindow w) => w.GetVisualDescendants().OfType<SelectableTextBlock>().Any(t => t.IsEffectivelyVisible && t.Text is { } s && (s.Contains("isn't answering", StringComparison.Ordinal) || s.StartsWith("Waiting", StringComparison.Ordinal)));
        var waiting = new MainWindow(FindingsClient.Create(nobody));
        waiting.Show();
        await Task.Delay(200);
        Assert.Contains(waiting.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.IsEffectivelyVisible && t.Text?.Contains("isn't answering", StringComparison.Ordinal) == true);
        Assert.True(Covered(waiting));
        if (Environment.GetEnvironmentVariable("REKEY_SCREENSHOTS") is { Length: > 0 } shots) { using var fs = File.Create(Path.Combine(shots, "desktop-connecting.png")); waiting.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }
        waiting.Close();
        var open = new MainWindow(real);
        open.Show();
        for (var i = 0; i < 40 && Covered(open); i++) await Task.Delay(50);
        Assert.False(Covered(open));
        open.Close();
    }

    private sealed class Down : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => throw new HttpRequestException("refused");
    }

    [Fact]
    public async Task In_a_container_the_script_around_it_opens_folders()
    {
        var (home, before, output) = (Environment.GetEnvironmentVariable("HOME"), Console.Out, new StringWriter());
        var dir = Directory.CreateTempSubdirectory("rekey folder").FullName;
        try
        {
            Console.SetOut(output);
            Environment.SetEnvironmentVariable("HOME", dir);
            Assert.Contains("can't show folders", await Folders.OpenAsync(null, dir, inContainer: true)); // nobody listens
            Environment.SetEnvironmentVariable(Folders.Variable, "1");
            Assert.Contains("only shares the folder", await Folders.OpenAsync(null, Path.GetTempPath(), inContainer: true));
            Assert.Equal("", output.ToString());
            Assert.Null(await Folders.OpenAsync(null, dir, inContainer: true));
            Assert.Equal(Folders.Request + dir, output.ToString().Trim());
        }
        finally
        {
            Console.SetOut(before);
            Environment.SetEnvironmentVariable("HOME", home);
            Environment.SetEnvironmentVariable(Folders.Variable, null);
            Directory.Delete(dir);
        }
    }

    [Fact]
    public void Every_kind_of_warning_has_a_card() =>
        Assert.Equal(typeof(ViewerWarning).Assembly.GetTypes().Where(t => t.IsSubclassOf(typeof(ViewerWarning))).ToHashSet(), WarningCards.Supported.ToHashSet());

    /// <summary>Renders each tab headlessly. Set REKEY_SCREENSHOTS to a folder to keep the PNGs.</summary>
    [AvaloniaFact]
    public async Task Machine_keys_are_generated_for_the_chosen_algorithm()
    {
        var file = Path.Combine(Path.GetTempPath(), "rekey-machine-key-" + Guid.NewGuid().ToString("N") + ".db");
        using var store = CredentialStore.Open(file, "test-db-key-not-real");
        Finding Key(string name, CredentialKind kind, int length) => new() { Analyzer = "web.config", FilePath = @"C:\inetpub\shop\web.config", Location = "configuration/system.web/machineKey/@" + name, Name = name, Kind = kind, Value = new string('A', length) };
        store.Ingest(new GatherBundle { Host = new HostInfo { MachineName = "WEB01" }, Findings = [Key("validationKey", CredentialKind.MachineKeyValidationKey, 128), Key("decryptionKey", CredentialKind.MachineKeyDecryptionKey, 64)] });
        using var viewer = new FindingsViewer(store);
        var card = new RemediationCard(viewer);
        var window = new Window { Content = new ScrollViewer { Content = card }, Width = 700, Height = 1300 };
        window.Show();
        async Task Settle() { for (var i = 0; i < 4; i++) { Avalonia.Threading.Dispatcher.UIThread.RunJobs(); await Task.Delay(50); } }
        await card.ForAsync([], store.ListCredentials()[0].Id);
        await Settle();
        string[] Boxes() => [.. card.GetVisualDescendants().OfType<TextBox>().Where(b => b.IsEffectivelyVisible).Select(b => b.Text ?? "")];
        Assert.Equal(4, Boxes().Length); // both keys, although only one was picked
        var make = card.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == "Generate new keys");
        make.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        await Settle();
        var first = Boxes();
        Assert.Equal([64, 64, 128, 128], first.Select(b => b.Length).Order());
        card.GetVisualDescendants().OfType<ComboBox>().Single(c => Avalonia.Automation.AutomationProperties.GetName(c)!.StartsWith("Decryption", StringComparison.Ordinal)).SelectedIndex = 2;
        await Settle();
        Assert.Equal([32, 32, 128, 128], Boxes().Select(b => b.Length).Order());
        if (Environment.GetEnvironmentVariable("REKEY_SCREENSHOTS") is { Length: > 0 } outDir) { using var fs = File.Create(Path.Combine(outDir, "desktop-machine-key.png")); window.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }
        card.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == "Generate scripts").RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        await Settle();
        Assert.Contains(card.GetVisualDescendants().OfType<TextBlock>(), t => t.Text?.StartsWith("remediate-WEB01", StringComparison.Ordinal) == true);
        window.Close();
    }

    [AvaloniaFact]
    public async Task Says_on_top_when_it_shows_the_demo()
    {
        var file = Path.Combine(Path.GetTempPath(), "rekey-demo-" + Guid.NewGuid().ToString("N") + ".db");
        using var store = CredentialStore.Open(file, "test-db-key-not-real");
        foreach (var demo in new[] { true, false })
        {
            using var viewer = new FindingsViewer(store) { Demo = demo };
            var window = new MainWindow(viewer) { Width = 1500, Height = 900 };
            window.Show();
            for (var i = 0; i < 12; i++) { Avalonia.Threading.Dispatcher.UIThread.RunJobs(); await Task.Delay(40); }
            Assert.Equal(demo, window.Title!.StartsWith("DEMO", StringComparison.Ordinal));
            Assert.Equal(demo, window.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == ViewerTitle.DemoBanner && t.IsEffectivelyVisible));
            if (demo && Environment.GetEnvironmentVariable("REKEY_SCREENSHOTS") is { Length: > 0 } outDir) { Directory.CreateDirectory(outDir); using var fs = File.Create(Path.Combine(outDir, "desktop-demo.png")); window.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }
            window.Close();
        }
    }

    [AvaloniaFact]
    public async Task An_empty_project_starts_with_the_guide_and_its_buttons_lead_on()
    {
        var file = Path.Combine(Path.GetTempPath(), "rekey-guide-" + Guid.NewGuid().ToString("N") + ".db");
        using var store = CredentialStore.Open(file, "test-db-key-not-real");
        store.RenameProject("Web farm");
        using var viewer = new FindingsViewer(store);
        var window = new MainWindow(viewer) { Width = 1500, Height = 900, Address = "127.0.0.1:1234" };
        window.Show();
        async Task Settle() { for (var i = 0; i < 12; i++) { Avalonia.Threading.Dispatcher.UIThread.RunJobs(); await Task.Delay(40); } }
        string? Front() => window.GetVisualDescendants().OfType<Dock.Avalonia.Controls.ToolChromeControl>().Where(t => t.IsEffectivelyVisible).Select(t => (t.DataContext as Dock.Model.Core.IDock)?.ActiveDockable).FirstOrDefault(d => d?.Id is "Details" or "Remediation" or "Getting started")?.Id;
        void Shot(string name) { if (Environment.GetEnvironmentVariable("REKEY_SCREENSHOTS") is { Length: > 0 } outDir) { using var fs = File.Create(Path.Combine(outDir, name)); window.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); } }
        await Settle();
        Assert.Equal("Web farm: nothing found yet - Rekey (127.0.0.1:1234)", window.Title);
        Assert.Equal("Getting started", Front());
        Shot("desktop-guide-empty.png");
        window.ShowPanels();
        await Settle();
        window.ResetLayout();
        await Settle();
        Assert.Equal("Getting started", Front());

        store.Ingest(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow, Host = new HostInfo { MachineName = "WEB01" }, Findings = [new() { Analyzer = "t", FilePath = "/srv/app.json", Location = "Api:Key", Name = "Api:Key", Kind = CredentialKind.ApiKey, Value = "fake-not-real-1" }] });
        window.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == "Refresh").RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        await Settle();
        Assert.StartsWith("Web farm: 1 to rotate", window.Title);
        Assert.Equal("Getting started", Front()); // it stays where it is
        Shot("desktop-guide.png");
        var grid = window.GetVisualDescendants().OfType<DataGrid>().First(g => g.IsEffectivelyVisible);
        grid.SelectedItem = grid.ItemsSource!.Cast<object>().First();
        await Settle();
        Assert.Equal("Details", Front());
        window.PlacePanel("Getting started", PanelPlace.Side); // to the front again
        await Settle();
        window.GetVisualDescendants().OfType<Button>().Single(b => b.IsEffectivelyVisible && b.Content as string == "Remediation").RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
        await Settle();
        Assert.Equal("Remediation", Front());
        window.Close();
    }

    [AvaloniaFact]
    public async Task Renders_every_tab_with_findings()
    {
        var dir = Path.Combine(Path.GetTempPath(), "rekey-desktop-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var store = CredentialStore.Open(Path.Combine(dir, "viewer.db"), "test-db-key-not-real");
        var scan = await new ConfigScanner(AnalyzerRegistry.Compose(typeof(XmlConfigAnalyzer).Assembly, typeof(AppSettingsJsonAnalyzer).Assembly, typeof(ProjectUserSecretsAnalyzer).Assembly)).ScanAsync(new ScanOptions { Roots = [Rekey.Tests.TestFiles.Folder], ResolveDns = false, MachineNameOverride = "WEB01" });
        scan.Metadata!["system"]!["elevated"] = false; // whoever runs this test
        scan.Metadata["openPorts"] = System.Text.Json.Nodes.JsonNode.Parse("""[{"port":80,"address":"0.0.0.0","process":"nginx","program":"/usr/sbin/nginx"},{"port":443,"address":"0.0.0.0","process":"nginx"},{"port":5432,"address":"127.0.0.1","process":"postgres"},{"port":49160,"address":"::"}]""");
        store.Ingest(scan);
        store.LinkBySecret(dryRun: false);
        // A secret found again after it was marked rotated, and a scan that couldn't read a file.
        var key = new Finding { Analyzer = "t", FilePath = @"C:\\inetpub\\app\\web.config", Location = "Smtp:Password", Name = "Smtp:Password", Kind = CredentialKind.Password, Value = "fake-not-real-1", Scope = "" };
        GatherBundle Of(int day) => new() { GatheredAtUtc = DateTimeOffset.UtcNow.AddDays(day), Host = new HostInfo { MachineName = "WEB02" }, Findings = [key], Errors = [new(@"C:\\inetpub\\locked.config", "Access to the path is denied.")] };
        store.Ingest(Of(-1));
        store.SetStatus([store.ListCredentials().Single(c => c.Name == "Smtp:Password" && c.Holds("fake-not-real-1")).Id], CredentialStatus.Rotated, null);
        store.Ingest(Of(1));
        store.AddAllowedHosts(["web02", "sql01.corp.test", "app07"]);
        Directory.CreateDirectory(Path.Combine(dir, "failed"));
        // Three bundles in the queue, one of them being loaded, after two others.
        foreach (var id in new[] { "4b0b1f0e-5a55-4a53-9d53-0c1f0f9f1a01", "b", "c" }) File.WriteAllText(Path.Combine(dir, id + ".credbundle"), "x");
        new QueueStatus.Progress("4b0b1f0e-5a55-4a53-9d53-0c1f0f9f1a01.credbundle", 2, 0, DateTime.UtcNow).Save(dir);
        for (var i = 0; i < 9; i++)
        {
            File.WriteAllText(Path.Combine(dir, "failed", $"late{i}.credbundle"), "x");
            File.WriteAllText(Path.Combine(dir, "failed", $"late{i}.credbundle.error.txt"), "NOT LOADED: it comes from a different computer than the WEB01 seen before. If you know where it came from, accept it: rekey accept 754d87eb-162f-4d26-8cdb-739cc011977f --dir <setup folder>");
        }
        var gatherers = new SlowGatherers();
        var viewer = new FindingsViewer(store, inbox: dir, gatherers: gatherers);
        var window = new MainWindow(viewer) { Width = 1500, Height = 900 };
        window.Show();
        await Task.Delay(300);
        var all = await viewer.CredentialsAsync();
        var linked = all.First(c => c.GroupId is not null);
        var outDir = Environment.GetEnvironmentVariable("REKEY_SCREENSHOTS");

        async Task Shot(string name)
        {
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            await Task.Delay(100);
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            var frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            if (!string.IsNullOrEmpty(outDir)) { Directory.CreateDirectory(outDir); using var fs = File.Create(Path.Combine(outDir, name)); frame!.Save(fs, PngBitmapEncoderOptions.Default); }
        }

        // At the start Details is open, and the left panels are only names at the edge. A click slides it out over the list, and a window it had goes back to that.
        var panels = new[] { "Project", "Allowed hosts", "DNS and linking", "Azure", "AWS", "Details", "Remediation", "Getting started" };
        async Task Wait() { for (var i = 0; i < 15; i++) { Avalonia.Threading.Dispatcher.UIThread.RunJobs(); await Task.Delay(20); } }
        void AtStart()
        {
            Assert.Equal(["Project", "Allowed hosts", "DNS and linking", "Azure", "AWS"], panels.Where(window.IsHidden));
            var front = window.GetVisualDescendants().OfType<Dock.Avalonia.Controls.ToolChromeControl>().Single(t => t.IsEffectivelyVisible);
            Assert.Equal("Details", (front.DataContext as Dock.Model.Core.IDock)?.ActiveDockable?.Id);
        }
        await Wait();
        AtStart();
        await Shot("desktop-start.png");
        // Nothing in the top bar covers anything else, however narrow the window is.
        foreach (var width in new[] { 900, 1100, 1267, 1500 })
        {
            window.Width = width;
            await Wait();
            await Shot($"desktop-top-{width}.png");
            var bar = window.GetVisualDescendants().OfType<TwoEnds>().Single();
            if (bar.Children[1].Bounds.X > 0) Assert.Equal(bar.Children[0].Bounds.Center.Y, bar.Children[1].Bounds.Center.Y, 1.0); // on one line: level with each other
            var parts = bar.Children.OfType<Panel>().SelectMany(p => p.Children).SelectMany(c => c is StackPanel chips ? chips.Children : [c]).Where(c => c.IsVisible)
                .Select(c => new Rect(c.TranslatePoint(default, bar)!.Value, c.Bounds.Size)).ToList();
            Assert.True(parts.Count >= 10, $"{parts.Count} parts");
            Assert.All(parts, p => Assert.True(p.X >= 0 && p.Right <= bar.Bounds.Width + 0.5 && p.Bottom <= bar.Bounds.Height + 0.5, $"{width}: {p} is outside {bar.Bounds.Size}"));
            for (var i = 0; i < parts.Count; i++)
                for (var j = 0; j < i; j++) Assert.False(parts[i].Deflate(0.5).Intersects(parts[j].Deflate(0.5)), $"{width}: {parts[i]} covers {parts[j]}");
        }
        var edge = window.GetVisualDescendants().OfType<Dock.Avalonia.Controls.ToolPinItemControl>().Single(t => (t.DataContext as Dock.Model.Core.IDockable)?.Id == "Project");
        var middle = edge.TranslatePoint(new Point(edge.Bounds.Width / 2, edge.Bounds.Height / 2), window)!.Value;
        window.MouseDown(middle, Avalonia.Input.MouseButton.Left);
        window.MouseUp(middle, Avalonia.Input.MouseButton.Left);
        await Wait();
        await Shot("desktop-start-clicked.png");
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(), t => t.Text == "SWITCH PROJECT" && t.IsEffectivelyVisible);
        var slid = window.GetVisualDescendants().OfType<Button>().Single(b => b.IsEffectivelyVisible && b.Content as string == "Start new project");
        Assert.True(slid.Bounds.Width > 200, $"slides out too narrow: {slid.Bounds}");
        window.PlacePanel("Project", PanelPlace.Window);
        await Wait();
        Assert.IsAssignableFrom<Window>(window.PanelWindow("Project")).Close();
        await Wait();
        AtStart();
        window.ShowPanels();
        await Wait();
        Assert.All(panels, p => Assert.False(window.IsHidden(p), p));
        await Shot("desktop-all-shown.png");
        await window.ShowSideAsync("Allowed hosts");
        await Wait();
        await Shot("desktop-allowed.png");
        // No label is cut off in the narrow panel.
        var labels = window.GetVisualDescendants().OfType<Button>().Where(b => b.IsEffectivelyVisible && b.HorizontalAlignment == Avalonia.Layout.HorizontalAlignment.Stretch && b.Content is string).SelectMany(b => b.GetVisualDescendants().OfType<TextBlock>()).ToList();
        Assert.Contains(labels, t => t.Text == "Add those that already reported");
        Assert.All(labels, t => Assert.True(t.TextLayout.WidthIncludingTrailingWhitespace <= t.Bounds.Width + 1 && t.TextWrapping == Avalonia.Media.TextWrapping.Wrap, $"cut off: {t.Text}"));
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(), t => t.Text?.Contains("Waiting for app07, sql01.corp.test.") == true);

        await window.SelectCredentialAsync(linked.Id);
        await Shot("desktop-credentials.png");
        var held = window.GetVisualDescendants().OfType<Expander>().Single(e => (e.Header as TextBlock)?.Text == "12 warnings: 1 rotated secret still in use · 9 uploads not loaded · 1 scan with errors · 1 scan without admin rights");
        Assert.True(held.IsVisible);
        held.IsExpanded = true;
        await Shot("desktop-held.png");
        Assert.Contains(window.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.Text?.Contains("different computer than the WEB01") == true);
        var scroll = held.GetVisualDescendants().OfType<ScrollViewer>().First(v => v.MaxHeight == 300);
        Assert.True(scroll.Extent.Height > scroll.Viewport.Height, "a long list scrolls");
        // Closing: a failed upload asks first and then deletes its bundle; the others just go.
        Button[] Closers() => held.GetVisualDescendants().OfType<Button>().Where(b => b.Content as string == "×").ToArray();
        async Task PressIn(Button b)
        {
            b.RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            for (var i = 0; i < 10; i++) { Avalonia.Threading.Dispatcher.UIThread.RunJobs(); await Task.Delay(30); }
        }
        Button InCard(string text) => held.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == text);
        int Bundles() => Directory.GetFiles(Path.Combine(dir, "failed"), "*.credbundle").Length;
        await PressIn(Closers()[2]);
        await Shot("desktop-close-warning.png");
        Assert.Equal(9, Bundles());
        await PressIn(InCard("Keep it"));
        Assert.DoesNotContain(held.GetVisualDescendants().OfType<Button>(), b => b.Content as string == "Delete bundle");
        await PressIn(Closers()[2]);
        await PressIn(InCard("Delete bundle"));
        Assert.Equal(8, Bundles());
        await PressIn(Closers()[0]);
        Assert.Equal("10 warnings: 8 uploads not loaded · 1 scan with errors · 1 scan without admin rights", (held.Header as TextBlock)?.Text);
        held.IsExpanded = false;

        // The details in their own window: opened by the button or a double-click, following the list, back again when closed.
        PanelPlace Place(string panel) => (panel == "Details" ? window.DetailsWindow : window.RemediationWindow) is not null ? PanelPlace.Window : window.GetVisualDescendants().OfType<Dock.Avalonia.Controls.DocumentTabStripItem>().Any(t => (t.DataContext as Dock.Model.Core.IDockable)?.Id == panel) ? PanelPlace.Tab : PanelPlace.Side;
        Window Popped() => Assert.IsAssignableFrom<Window>(window.DetailsWindow);
        string DetailText(Window w) => string.Join("\n", w.GetVisualDescendants().OfType<SelectableTextBlock>().Select(t => t.Text));
        async Task Settle() { for (var i = 0; i < 10; i++) { Avalonia.Threading.Dispatcher.UIThread.RunJobs(); await Task.Delay(20); } }
        Button On(Window w, string text) => w.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == text);
        Assert.Equal(PanelPlace.Side, Place("Details"));
        // "Pop out" in the ▾ menu of the panel's title bar.
        async Task PopOutFromMenu()
        {
            var chrome = window.GetVisualDescendants().OfType<Dock.Avalonia.Controls.ToolChromeControl>().Single(t => t.IsEffectivelyVisible && (t.DataContext as Dock.Model.Core.IDock)?.ActiveDockable?.Id == "Details");
            var button = chrome.GetVisualDescendants().OfType<Button>().Single(b => b.Name == "PART_MenuButton");
            var menu = Assert.IsAssignableFrom<MenuFlyout>(button.Flyout);
            menu.ShowAt(button);
            await Settle();
            var items = menu.Items.OfType<MenuItem>().ToList();
            Assert.Contains(items, m => m.Header as string == "Open as _tab" && m.IsVisible);
            var pop = items.Single(m => m.Header as string == "_Pop out");
            Assert.True(pop.IsVisible && pop.Command?.CanExecute(pop.CommandParameter) == true);
            pop.Command.Execute(pop.CommandParameter);
            menu.Hide();
            await Settle();
        }
        await PopOutFromMenu();
        await Shot("desktop-popped-main.png");
        Assert.Contains($"#{linked.Id} ", DetailText(Popped()));
        Assert.DoesNotContain($"#{linked.Id} {linked.DisplayName}", DetailText(window).Split('\n')); // the Remediation panel names it in a list
        var other = all.First(c => c.Id != linked.Id && c.GroupId is null);
        var list = window.GetVisualDescendants().OfType<DataGrid>().First();
        list.SelectedItem = list.ItemsSource!.OfType<CredentialListRow>().First(r => r.Credential.Id == other.Id);
        await Settle();
        Assert.Contains($"#{other.Id} {other.DisplayName}", DetailText(Popped()));
        Assert.Equal("Details", Popped().Title);
        await window.ShowTabAsync("Groups"); // still kept up to date from another tab
        await viewer.SetStatusAsync([other.Id], CredentialStatus.InProgress, null, false);
        await window.ShowTabAsync("Groups");
        Assert.Contains(Popped().GetVisualDescendants().OfType<TextBlock>(), t => t.Text?.StartsWith(CredentialStatus.InProgress) == true);
        await window.ShowTabAsync("Credentials");
        await Settle();
        if (!string.IsNullOrEmpty(outDir)) { using var fs = File.Create(Path.Combine(outDir, "desktop-popped.png")); Popped().CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }
        await PressIn(On(Popped(), "Put back"));
        Assert.Null(window.DetailsWindow);
        await Settle();
        Assert.Contains($"#{other.Id} {other.DisplayName}", DetailText(window));

        async Task DoubleClick(Visual v)
        {
            var at = v.TranslatePoint(new Point(v.Bounds.Width / 2, v.Bounds.Height / 2), window)!.Value;
            for (var i = 0; i < 2; i++) { window.MouseDown(at, Avalonia.Input.MouseButton.Left); window.MouseUp(at, Avalonia.Input.MouseButton.Left); }
            await Settle();
        }
        await DoubleClick(list.GetVisualDescendants().OfType<DataGridColumnHeader>().First(h => h.Content as string == "Kind"));
        Assert.Null(window.DetailsWindow);
        var line = list.GetVisualDescendants().OfType<DataGridRow>().First(r => r.IsVisible && r.DataContext is CredentialListRow x && x.Credential.Id != other.Id);
        await DoubleClick(line.GetVisualDescendants().OfType<TextBlock>().First());
        var first = Popped();
        Assert.Contains($"#{((CredentialListRow)line.DataContext!).Credential.Id} ", DetailText(first));
        first.Close();
        await Settle();

        // Several selected rows stay selected, and the window says what a new status applies to.
        var three = list.ItemsSource!.OfType<CredentialListRow>().Take(3).ToList();
        list.SelectedItem = three[0];
        foreach (var r in three.Skip(1)) list.SelectedItems.Add(r);
        await Settle();
        line = list.GetVisualDescendants().OfType<DataGridRow>().First(r => r.IsVisible && ReferenceEquals(r.DataContext, three[1]));
        await DoubleClick(line.GetVisualDescendants().OfType<TextBlock>().First());
        first = Popped();
        Assert.Equal(three.Select(r => r.Credential.Id).Order(), list.SelectedItems.OfType<CredentialListRow>().Select(r => r.Credential.Id).Order());
        Assert.Contains($"#{three[1].Credential.Id} ", DetailText(first));
        Assert.Contains(first.GetVisualDescendants().OfType<TextBlock>(), t => t.IsVisible && t.Text?.StartsWith("3 rows are selected") == true);
        On(first, "Set on 3 selected");
        if (!string.IsNullOrEmpty(outDir)) { using var fs = File.Create(Path.Combine(outDir, "desktop-popped-several.png")); first.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }

        // Remediation: a panel of its own, for every selected row, and what is typed survives a refresh and a move.
        await PressIn(On(first, "Remediation..."));
        await Settle();
        Assert.Equal(PanelPlace.Side, Place("Remediation"));
        RemediationCard Card() => new[] { window, window.DetailsWindow, window.RemediationWindow }.OfType<Window>().Distinct().SelectMany(w => w.GetVisualDescendants().OfType<RemediationCard>()).Single();
        TextBox[] Boxes() => Card().GetVisualDescendants().OfType<TextBox>().Where(b => b.IsEffectivelyVisible).ToArray();
        string CardText() => string.Join("\n", Card().GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible).Select(t => t.Text));
        Assert.Contains(RemediationAdvice.Title, CardText());
        Assert.Contains("for 3 selected rows", CardText());
        var plan = await viewer.PlanRemediationAsync(three.Select(r => r.Credential.Id).ToList(), true);
        var enter = plan.Items.Where(i => i.Places > 0).ToList();
        Assert.True(enter.Count > 1, "the rows need several new values");
        Assert.Equal(enter.Count * 2, Boxes().Length);
        Assert.All(Boxes(), b => Assert.NotEqual(default, b.PasswordChar));
        Boxes()[0].Text = "new\"one;'1";
        await window.ShowTabAsync("Credentials");
        await Settle();
        Assert.Equal("new\"one;'1", Boxes()[0].Text);
        await Shot("desktop-remediation-side.png");
        foreach (var to in new[] { PanelPlace.Tab, PanelPlace.Window, PanelPlace.Side, PanelPlace.Window })
        {
            window.PlacePanel("Remediation", to);
            await Settle();
            Assert.Equal(to, Place("Remediation"));
            Assert.Equal("new\"one;'1", Boxes()[0].Text);
            Assert.Equal(3, list.SelectedItems.Count);
            Assert.NotNull(window.DetailsWindow);
        }
        var own = window.RemediationWindow!;
        Assert.NotSame(first, own);
        Button Generate() => Card().GetVisualDescendants().OfType<Button>().Single(b => (b.Content as string)?.StartsWith("Generate scripts") == true);
        await PressIn(Generate());
        Assert.Contains("are not the same", CardText());
        Boxes()[1].Text = "new\"one;'1";
        Boxes()[2].Text = Boxes()[3].Text = "second-value";
        await Settle(); // the box reports a change a moment later
        await PressIn(Generate());
        Assert.True(CardText().Contains("Back up first, then dry run, then apply"), CardText());
        if (!string.IsNullOrEmpty(outDir)) { own.Height = 1500; await Settle(); using var fs = File.Create(Path.Combine(outDir, "desktop-remediation.png")); own.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }
        var saveTo = Directory.CreateDirectory(Path.Combine(dir, "scripts")).FullName;
        await Card().SaveToAsync(saveTo);
        var saved = Directory.GetFiles(saveTo);
        Assert.NotEmpty(saved);
        Assert.Contains(saved, f => File.ReadAllText(f).Contains(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("new\"one;'1"))));
        // Collected: the boxes are empty again, and it stays when other rows are selected.
        Assert.NotEmpty(plan.HandItems);
        var kept = enter.Count + plan.HandItems.Count; // what is left for a person goes along, so that the script lists it
        Assert.Contains("(by hand, the script says where)", CardText());
        Assert.Contains($"Collected for the scripts ({kept})", CardText());
        Assert.All(Boxes(), b => Assert.True(string.IsNullOrEmpty(b.Text)));
        Button CardButton(string text) => Card().GetVisualDescendants().OfType<Button>().First(b => b.IsEffectivelyVisible && b.Content as string == text);
        await PressIn(CardButton("Remove"));
        Assert.Contains($"Collected for the scripts ({kept - 1})", CardText());
        Boxes()[0].Text = Boxes()[1].Text = "entered-again";
        await Settle();
        await PressIn(CardButton("Add to collection"));
        Assert.Contains($"Collected for the scripts ({kept})", CardText());
        // Only the one shown, picked by hand: named, and what was typed for the others is gone.
        RadioButton Pick(string text) => Card().GetVisualDescendants().OfType<RadioButton>().Single(b => (b.Content as string)?.Contains(text) == true);
        Assert.Contains($"• #{three[0].Credential.Id} ", CardText());
        Pick("the one shown").IsChecked = true;
        await Settle();
        Assert.Contains($"for the one shown (#{three[1].Credential.Id})", CardText());
        Assert.Contains($"• #{three[1].Credential.Id} ", CardText());
        Assert.DoesNotContain($"• #{three[0].Credential.Id} ", CardText());
        Assert.All(Boxes(), b => Assert.True(string.IsNullOrEmpty(b.Text)));
        Pick("3 selected rows").IsChecked = true;
        await Settle();
        Assert.Contains("for 3 selected rows", CardText());
        // Other rows: nothing typed for these may carry over.
        list.SelectedItems.Remove(three[2]);
        await Settle();
        Assert.All(Boxes(), b => Assert.True(string.IsNullOrEmpty(b.Text)));
        Assert.DoesNotContain("Back up first, then dry run", CardText());
        Assert.Contains($"Collected for the scripts ({kept})", CardText());
        await PressIn(Generate());
        Assert.Contains("Back up first, then dry run", CardText());
        await PressIn(CardButton("Clear collection"));
        Assert.DoesNotContain("Collected for the scripts", CardText());

        window.PopOutDetails();
        Assert.Same(first, window.DetailsWindow);
        // Closing a window puts its panel back where it was before.
        own.Close();
        await Settle();
        Assert.Equal(PanelPlace.Side, Place("Remediation"));
        first.Close();
        await Settle();
        Assert.Equal(PanelPlace.Side, Place("Details"));
        window.PlacePanel("Details", PanelPlace.Tab);
        window.PlacePanel("Remediation", PanelPlace.Tab);
        await Shot("desktop-tabs.png");
        Assert.Equal((PanelPlace.Tab, PanelPlace.Tab), (Place("Details"), Place("Remediation")));
        window.PopOutDetails();
        await Settle();
        window.DetailsWindow!.Close();
        await Settle();
        Assert.Equal(PanelPlace.Tab, Place("Details"));
        window.PopOutDetails();
        await Settle();
        window.ResetLayout();
        await Settle();
        Assert.Equal((PanelPlace.Side, PanelPlace.Side), (Place("Details"), Place("Remediation")));
        AtStart();
        // The Layout menu. Each item is about all panels, those in windows too.
        window.TabPanels();
        await Settle();
        Assert.All(panels, p => Assert.Equal(PanelPlace.Tab, window.PlaceOf(p)));
        // From left to right as someone goes through them, also after one was away.
        string[] InOrder() => window.GetVisualDescendants().OfType<Dock.Avalonia.Controls.DocumentTabStripItem>().Select(t => (t.DataContext as Dock.Model.Core.IDockable)?.Id ?? "").ToArray();
        Assert.Equal(MainWindow.WalkThrough, InOrder());
        await Shot("desktop-all-tabs.png");
        Assert.True(window.GetVisualDescendants().OfType<DataGrid>().First().IsEffectivelyVisible); // the list stays in front
        window.PlacePanel("Details", PanelPlace.Window);
        window.PlacePanel("Project", PanelPlace.Window);
        await Settle();
        window.PutBackPanels();
        await Settle();
        Assert.All(panels, p => Assert.Equal(PanelPlace.Tab, window.PlaceOf(p)));
        Assert.Equal(MainWindow.WalkThrough, InOrder());
        window.ResetLayout();
        await Settle();
        foreach (var p in panels) window.PlacePanel(p, PanelPlace.Window);
        await Settle();
        Assert.All(panels, p => Assert.NotNull(window.PanelWindow(p)));
        window.PutBackPanels();
        await Settle();
        Assert.All(panels, p => Assert.Null(window.PanelWindow(p)));
        AtStart();
        window.PopOutDetails();
        await Settle();
        window.HidePanels();
        await Settle();
        Assert.All(panels, p => Assert.True(window.IsHidden(p), p));
        window.ShowPanels();
        await Settle();
        await window.SelectCredentialAsync(linked.Id);

        // The vault panels are at the left. Without the containers they say how to get them, and offer nothing that can only fail.
        await window.ShowSideAsync("Azure");
        await Settle();
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(), t => t.IsEffectivelyVisible && t.Text?.StartsWith("The container that looks into Azure isn't running") == true);
        Assert.False(window.GetVisualDescendants().OfType<Button>().First(b => b.IsEffectivelyVisible && b.Content as string == "Get list").IsEnabled);
        await Shot("desktop-azure.png");
        await window.ShowSideAsync("AWS");
        await Settle();
        await Shot("desktop-aws.png");

        var about = new AboutWindow();
        about.Show();
        await Settle();
        Assert.Contains(about.GetVisualDescendants().OfType<TextBlock>(), t => t.Text?.Contains("Jay Asbury", StringComparison.Ordinal) == true);
        if (!string.IsNullOrEmpty(outDir)) { using var fs = File.Create(Path.Combine(outDir, "desktop-about.png")); about.CaptureRenderedFrame()!.Save(fs, PngBitmapEncoderOptions.Default); }
        about.Close();

        window.ShowMarkdown(true);
        await Shot("desktop-markdown.png");
        Assert.Contains(window.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.Inlines?.Text == "Where it was found:");
        window.ShowMarkdown(true, raw: true);
        await Shot("desktop-markdown-text.png");
        Assert.Contains(window.GetVisualDescendants().OfType<TextBox>(), t => t.Text?.Contains("- **Status:**") == true);
        window.ShowMarkdown(false);
        foreach (var o in CredentialGrouping.Options)
        {
            await window.GroupByAsync(o.Value);
            await Shot($"desktop-group-by-{o.Value}.png");
            var grid = window.GetVisualDescendants().OfType<DataGrid>().First();
            Assert.Equal(linked.Id, Assert.Single(grid.SelectedItems.OfType<CredentialListRow>()).Credential.Id); // regrouping keeps the selection
            var headings = grid.GetVisualDescendants().OfType<DataGridRowGroupHeader>().Count(h => h.IsVisible);
            Assert.Equal(o.Value != CredentialGroupBy.None, headings > 0);
        }
        await window.GroupByAsync(CredentialGroupBy.None);
        await window.SelectGroupAsync(linked.GroupId!.Value);
        var picked = window.GetVisualDescendants().OfType<DataGrid>().First().SelectedItems.OfType<CredentialListRow>().Select(r => r.Credential.Id).Order();
        Assert.Equal(all.Where(c => c.GroupId == linked.GroupId).Select(c => c.Id).Order(), picked);
        await Shot("desktop-select-group.png");
        await window.ShowTabAsync("Groups");
        await Shot("desktop-groups.png");
        await window.SelectHostAsync("WEB01");
        await Settle();
        Assert.Contains(window.GetVisualDescendants().OfType<Expander>(), e => e.IsEffectivelyVisible && (e.Header as TextBlock)?.Text?.StartsWith("⚠ ") == true && !e.GetVisualDescendants().OfType<Button>().Any(b => b.Content as string == "Open host"));
        await Shot("desktop-host-warnings.png");
        // The host is on the Details panel, and so is a credential again once one is picked.
        Control InDetails(string text) => window.GetVisualDescendants().OfType<SelectableTextBlock>().First(t => t.IsEffectivelyVisible && t.Text?.StartsWith(text) == true && !t.GetVisualAncestors().OfType<DataGrid>().Any());
        Assert.NotEmpty(InDetails("WEB01").GetVisualAncestors().OfType<Dock.Avalonia.Controls.ToolControl>());
        Assert.DoesNotContain(window.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.IsEffectivelyVisible && t.Text == $"#{linked.Id} {linked.DisplayName}");
        await window.ShowTabAsync("Credentials");
        await Settle();
        InDetails($"#{linked.Id} ");
        await window.ShowTabAsync("Hosts");
        await Settle();
        InDetails("WEB01");
        window.PopOutDetails();
        await Settle();
        Assert.Contains(window.DetailsWindow!.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.IsEffectivelyVisible && t.Text == "WEB01");
        window.DetailsWindow.Close();
        await Settle();
        await Shot("desktop-hosts.png");
        TreeViewItem[] Sections() => window.GetVisualDescendants().OfType<TreeViewItem>().Where(i => i.ItemCount > 0 && i.IsEffectivelyVisible).ToArray();
        void Click(string button)
        {
            window.GetVisualDescendants().OfType<Button>().First(b => b.Content as string == button).RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        }
        var ports = window.GetVisualDescendants().OfType<Expander>().Single(e => e.Header as string == "Open ports (4)");
        Assert.Contains(ports.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.Text == "443 (https)");
        Assert.Contains(ports.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.Text == "This computer only");
        ports.IsExpanded = false; // the metadata below moves up, to be clicked
        await Settle();
        Assert.NotEmpty(Sections());
        Assert.All(Sections(), i => Assert.True(i.IsExpanded));
        void MouseClick(Visual v)
        {
            var at = v.TranslatePoint(new Point(Math.Min(20, v.Bounds.Width / 2), v.Bounds.Height / 2), window)!.Value;
            window.MouseMove(at);
            window.MouseDown(at, Avalonia.Input.MouseButton.Left);
            window.MouseUp(at, Avalonia.Input.MouseButton.Left);
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        }
        Visual Chevron(int i) => Sections()[i].GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ToggleButton>().First();
        Visual Name(int i) => (Visual)Sections()[i].Header!;
        foreach (var target in new[] { Chevron, Name }) // real clicks: something lying over the tree would take them
            foreach (var i in new[] { 0, 1, 2 })
                foreach (var open in new[] { false, true })
                {
                    MouseClick(target(i));
                    Assert.Equal(open, Sections()[i].IsExpanded);
                    await Task.Delay(700); // not a double click
                }
        MouseClick(Name(0));
        MouseClick(Name(0)); // a quick double click closes and opens again
        Assert.True(Sections()[0].IsExpanded);
        Sections()[0].IsExpanded = false;
        await window.ShowTabAsync("Groups");
        await window.SelectHostAsync("WEB01");
        await Shot("desktop-hosts-one-closed.png");
        Assert.False(Sections()[0].IsExpanded); // still closed after coming back
        Click("Collapse all");
        window.GetVisualDescendants().OfType<CheckBox>().First(b => b.Content as string == "Plain text").IsChecked = true;
        Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        Assert.Contains(window.GetVisualDescendants().OfType<TextBox>(), t => t.IsEffectivelyVisible && t.Text?.Contains("\"fingerprint\": {") == true);
        window.GetVisualDescendants().OfType<CheckBox>().First(b => b.Content as string == "Plain text").IsChecked = false;
        Click("Refresh");
        await Task.Delay(500);
        await Shot("desktop-hosts-collapsed.png");
        Assert.Contains(window.GetVisualDescendants().OfType<DataGrid>(), g => g.SelectedItem is HostRow { MachineName: "WEB01" }); // a refresh keeps the selected host
        Assert.All(Sections(), i => Assert.False(i.IsExpanded));
        Click("Expand all");
        Assert.All(Sections(), i => Assert.True(i.IsExpanded));
        await window.ShowTabAsync("Credentials");
        await window.ShowSideAsync("DNS and linking");
        await viewer.AddAliasAsync("somesql.corp.example.test", "10.20.30.40"); // orders_app is on both
        await window.PreviewDnsLinkingAsync();
        Assert.Equal(0, window.CheckProposals(true)); // their secrets differ, so each has to be checked by itself
        Assert.True(window.CheckProposals(true, warned: true) > 0);
        await Shot("desktop-dns.png");
        // In a low window both sections scroll to their end, and stay inside the window.
        window.Height = 560;
        foreach (var (section, last) in new[] { ("DNS and linking", "Remove aliases for name"), ("Project", "Start new project"), ("DNS and linking", "Apply checked (") })
        {
            await window.ShowSideAsync(section);
            await Shot($"desktop-low-{section.Split(' ')[0]}.png");
            var end = window.GetVisualDescendants().OfType<Button>().Single(b => b.IsEffectivelyVisible && (b.Content as string)?.StartsWith(last) == true);
            var pane = end.GetVisualAncestors().OfType<ScrollViewer>().First();
            Assert.True(pane.Extent.Height > pane.Viewport.Height + 50, $"{section} is taller than its space: {pane.Extent} in {pane.Viewport}");
            Assert.True(pane.TranslatePoint(new Point(0, pane.Bounds.Height), window)!.Value.Y <= window.Bounds.Height + 1, section);
            pane.Offset = default;
            window.MouseWheel(pane.TranslatePoint(new Point(4, 60), window)!.Value, new Vector(0, -3));
            await Settle();
            Assert.True(pane.Offset.Y > 0, $"the wheel scrolls {section}");
            pane.ScrollToEnd();
            await Shot($"desktop-low-{section.Split(' ')[0]}-end.png");
        }
        // So does everything in the tabs. Whatever isn't inside another scrolling part has to end above the window's edge.
        void Inside(Window w, string where)
        {
            foreach (var c in w.GetVisualDescendants().OfType<Control>().Where(c => c is ScrollViewer or DataGrid && c.IsEffectivelyVisible && !c.GetVisualAncestors().Any(a => a is ScrollViewer or DataGrid)))
                Assert.True(c.TranslatePoint(new Point(0, c.Bounds.Height), w)!.Value.Y <= w.Bounds.Height + 1, $"{where}: {c.GetType().Name} {c.Bounds} goes past the window");
        }
        async Task WheelMoves(Window w, string text)
        {
            var pane = w.GetVisualDescendants().OfType<Control>().First(c => c.IsEffectivelyVisible && (c as TextBlock)?.Text?.StartsWith(text) == true).GetVisualAncestors().OfType<ScrollViewer>().First();
            pane.Offset = default;
            Assert.True(pane.Extent.Height > pane.Viewport.Height, $"{text}: {pane.Extent} in {pane.Viewport}");
            w.MouseWheel(pane.TranslatePoint(new Point(6, pane.Bounds.Height / 2), w)!.Value, new Vector(0, -3));
            await Settle();
            Assert.True(pane.Offset.Y > 0, $"the wheel scrolls the part with {text}");
        }
        foreach (var warningsOpen in new[] { false, true })
        {
            held.IsExpanded = warningsOpen;
            foreach (var tab in new[] { "Credentials", "Groups", "Hosts" })
            {
                await window.ShowTabAsync(tab);
                await Shot($"desktop-low-{tab}{(warningsOpen ? "-warnings" : "")}.png");
                Inside(window, tab);
            }
        }
        held.IsExpanded = false;
        await window.ShowTabAsync("Credentials");
        await window.SelectCredentialAsync(linked.Id);
        await Settle();
        await WheelMoves(window, $"#{linked.Id} ");
        await PressIn(On(window, "Remediation..."));
        Inside(window, "Remediation");
        await WheelMoves(window, "Remediation for");
        window.PopOutDetails();
        Popped().Height = 300;
        await Settle();
        Inside(Popped(), "details window");
        await WheelMoves(Popped(), $"#{linked.Id} ");
        Popped().Close();
        await Settle();
        window.Height = 900;
        bool Shown(string cardTitle) => window.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == cardTitle && t.IsEffectivelyVisible);
        Assert.True(Shown("NAME LOOKUPS") && !Shown("SWITCH PROJECT")); // one section at a time

        await window.ShowSideAsync(null); // hidden at the edge
        await Settle();
        Assert.False(Shown("NAME LOOKUPS") || Shown("SWITCH PROJECT"));
        Assert.Equal(PanelPlace.Side, window.PlaceOf("Project"));
        await Shot("desktop-panel-collapsed.png");
        await window.ShowSideAsync("Project");
        await Settle();
        Assert.True(Shown("SWITCH PROJECT") && !Shown("NAME LOOKUPS"));
        await window.ShowSideAsync("DNS and linking");
        await Settle();
        Assert.True(Shown("NAME LOOKUPS") && !Shown("SWITCH PROJECT"));
        await Shot("desktop-side-again.png");
        double Left(string cardTitle) => window.GetVisualDescendants().OfType<TextBlock>().First(t => t.Text == cardTitle && t.IsEffectivelyVisible).TranslatePoint(default, window)!.Value.X;
        double List() => window.GetVisualDescendants().OfType<DataGrid>().First(g => g.IsEffectivelyVisible).TranslatePoint(default, window)!.Value.X;
        Assert.True(Left("NAME LOOKUPS") < List());

        // They move like the other panels, and go back to their own side.
        var typed = window.GetVisualDescendants().OfType<TextBox>().Single(t => t.PlaceholderText == "corp.example.com");
        typed.Text = "typed.example";
        window.PlacePanel("DNS and linking", PanelPlace.Window);
        await Settle();
        var dnsWindow = Assert.IsAssignableFrom<Window>(window.PanelWindow("DNS and linking"));
        Assert.Contains(dnsWindow.GetVisualDescendants().OfType<TextBox>(), t => t.IsEffectivelyVisible && t.Text == "typed.example");
        Assert.True(Shown("SWITCH PROJECT")); // the other one stays
        window.PlacePanel("Project", PanelPlace.Window);
        await Settle();
        await Shot("desktop-sides-popped.png");
        window.PanelWindow("Project")!.Close();
        dnsWindow.Close();
        await Settle();
        Assert.Equal((PanelPlace.Side, PanelPlace.Side), (window.PlaceOf("Project"), window.PlaceOf("DNS and linking")));
        await window.ShowSideAsync("Project");
        await Settle();
        Assert.True(Left("SWITCH PROJECT") < List());
        await Shot("desktop-sides-back.png");
        window.PlacePanel("Project", PanelPlace.Tab);
        await Settle();
        Assert.Equal(PanelPlace.Tab, window.PlaceOf("Project"));
        await Shot("desktop-project-tab.png");
        await window.ShowSideAsync(null);
        window.ResetLayout();
        await Settle();
        Assert.All(new[] { "Project", "Allowed hosts", "DNS and linking", "Azure", "AWS", "Details", "Remediation", "Getting started" }, p => Assert.Equal(PanelPlace.Side, window.PlaceOf(p)));
        // Two hosts of a web farm that don't agree about a password.
        store.Ingest(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow, Host = new HostInfo { MachineName = "WEB03" }, Findings = [key with { Value = "fake-not-real-2" }] });
        await viewer.LinkHostsAsync(["WEB02", "WEB03"], null);
        // A refresh asks the viewer several things, so this waits for what it shows.
        async Task Until(Func<bool> shown)
        {
            for (var n = 0; n < 50 && !shown(); n++) await Settle();
            Assert.True(shown(), "Shown: " + string.Join(" | ", window.GetVisualDescendants().OfType<SelectableTextBlock>().Where(t => t.IsEffectivelyVisible).Select(t => t.Text)));
        }
        bool HasText(string text) => window.GetVisualDescendants().OfType<SelectableTextBlock>().Any(t => t.IsEffectivelyVisible && t.Text?.StartsWith(text) == true);
        await window.SelectHostAsync("WEB02");
        await Settle();
        await PressIn(On(window, "Refresh"));
        await Settle();
        await Until(() => window.GetVisualDescendants().OfType<TextBox>().Any(t => t.Text == "Web farm 1"));
        var farmName = window.GetVisualDescendants().OfType<TextBox>().Single(t => t.Text == "Web farm 1");
        farmName.Text = "Shop";
        await PressIn(On(window, "Save farm name"));
        await Settle();
        await Until(() => HasText("Web farm Shop: WEB02, WEB03"));
        Assert.Equal("Shop", Assert.Single(store.Farms()).Name);
        await Shot("desktop-farm-host.png");
        InDetails("Web farm Shop: WEB02, WEB03");
        InDetails("Value 2 on WEB03");
        await window.SelectCredentialAsync(store.ListCredentials().Single(c => c.Holds("fake-not-real-2")).Id);
        await Settle();
        await Until(() => HasText("Value 2 on WEB03") && HasText("#20 "));
        InDetails("Value 2 on WEB03");
        await Shot("desktop-farm-credential.png");
        await viewer.UnlinkHostsAsync(["WEB02", "WEB03"]);
        await window.ShowTabAsync("Credentials");
        await window.ShowSideAsync("Project");
        await Settle();
        Assert.True(Shown("SWITCH PROJECT") && !Shown("NAME LOOKUPS"));
        await viewer.RenameProjectAsync("Contoso");
        await window.ExportProjectAsync("", "");
        await Shot("desktop-project.png");
        await window.NewProjectAsync();
        Assert.Empty(await viewer.CredentialsAsync());
        await Shot("desktop-project-new.png");
        await window.ImportProjectAsync((await viewer.ProjectFilesAsync())[0].Name);
        Assert.Equal(20, (await viewer.CredentialsAsync()).Count);
        await Shot("desktop-project-imported.png");
        await PressIn(On(window, "Make a setup script"));
        await Settle();
        await Until(() => On(window, "Save the setup script...").IsEffectivelyVisible);
        On(window, "Save the setup script...").BringIntoView();
        await Settle();
        await Shot("desktop-setup-script.png");
        Assert.Contains("rekey project rename 'Contoso'\n", window.ScriptText());
        Assert.Contains("rekey build-gatherer --name default --runtime linux-x64 --current\n", window.ScriptText());
        // Get gatherer, dropped down from its button at the top: asks once while building, then shows where the file is.
        var gathererMenu = On(window, "Get gatherer ▾");
        gathererMenu.Flyout!.ShowAt(gathererMenu);
        await Settle();
        var gathererForm = Assert.IsAssignableFrom<Control>(Assert.IsType<Flyout>(gathererMenu.Flyout).Content);
        Button Named(string text) => gathererForm.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == text);
        async Task Press(string text)
        {
            var b = Named(text);
            b.BringIntoView();
            await Settle();
            var top = TopLevel.GetTopLevel(b)!;
            var at = b.TranslatePoint(new Point(b.Bounds.Width / 2, b.Bounds.Height / 2), top)!.Value;
            top.MouseDown(at, Avalonia.Input.MouseButton.Left);
            top.MouseUp(at, Avalonia.Input.MouseButton.Left);
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            await Task.Delay(50);
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        }
        // Folders of your own: added in the menu, and what is wrong with one is said there too.
        var ownFolders = gathererForm.GetVisualDescendants().OfType<Expander>().First();
        Assert.Equal("Folders of your own (0)", ownFolders.Header);
        ownFolders.IsExpanded = true;
        await Settle();
        var folderBox = ownFolders.GetVisualDescendants().OfType<TextBox>().Single();
        folderBox.Text = "config";
        await Press("Add folders");
        Assert.Contains(ownFolders.GetVisualDescendants().OfType<TextBlock>(), t => t.IsEffectivelyVisible && t.Text?.Contains("isn't a full path") == true);
        folderBox.Text = "C:\\Windows\\SomeCompanyConfig\n/srv/config";
        await Press("Add folders");
        Assert.Equal(("Folders of your own (2)", ""), (ownFolders.Header, folderBox.Text));
        Assert.Equal(["/mnt/c/Windows/SomeCompanyConfig", "/srv/config"], await viewer.GathererFoldersAsync());
        await Shot("desktop-gatherer-folders.png");
        ownFolders.GetVisualDescendants().OfType<ListBox>().Single().SelectedItem = "/srv/config";
        await Press("Remove selected folder");
        Assert.Equal(["/mnt/c/Windows/SomeCompanyConfig"], await viewer.GathererFoldersAsync());
        // Analyzers of your own: projects are offered, and added only by someone who says they trust it.
        var extra = gathererForm.GetVisualDescendants().OfType<Expander>().Last();
        Assert.Equal("Extra analyzers (0)", extra.Header);
        ownFolders.IsExpanded = false;
        extra.IsExpanded = true;
        await Settle();
        extra.GetVisualDescendants().OfType<ListBox>().Single().SelectedIndex = 0;
        await Settle();
        Assert.False(Named("Build and add selected").IsEnabled || Named("Add package").IsEnabled);
        await Shot("desktop-analyzers.png");
        extra.GetVisualDescendants().OfType<CheckBox>().Single().IsChecked = true;
        await Press("Build and add selected");
        Assert.Equal("Extra analyzers (1)", extra.Header);
        await Press("Remove selected");
        Assert.Equal("Extra analyzers (0)", extra.Header);
        Assert.Empty(gatherers.Analyzers);
        var package = extra.GetVisualDescendants().OfType<TextBox>().ToList();
        (package[0].Text, package[1].Text) = ("Acme.Packs", "1.2.0");
        await Press("Add package");
        Assert.Equal(("Acme.Packs", "1.2.0"), (gatherers.Analyzers[0].Name, gatherers.Analyzers[0].Version));
        Assert.Equal("", package[0].Text);
        await Press("Build gatherer");
        Assert.False(Named("Build gatherer").IsEnabled);
        await Press("Build gatherer");
        await Task.Delay(100);
        Assert.Equal("default", Assert.Single(gatherers.Asked));
        gatherers.Answer.SetResult(new("rekey-scan.exe", "Built. It sends to https://intake.example.test:8443.", @"C:\rekey\gatherers\default\rekey-scan.exe"));
        await Task.Delay(100);
        await Shot("desktop-gatherer.png");
        Assert.True(Named("Save it...").IsEffectivelyVisible && Named("Build gatherer").IsEnabled);
        Assert.Contains(gathererForm.GetVisualDescendants().OfType<SelectableTextBlock>(), t => t.Text?.Contains("intake.example.test:8443") == true && t.IsEffectivelyVisible);
        gathererMenu.Flyout.Hide();
        // Someone got into a host: that colors it, and its details say which others have to change something.
        foreach (var host in new[] { "SAME1", "SAME2" })
            store.Ingest(new GatherBundle { GatheredAtUtc = DateTimeOffset.UtcNow, Host = new HostInfo { MachineName = host }, Findings = [key with { Value = "fake-not-real-same" }] });
        await window.SelectHostAsync("SAME1");
        await Until(() => window.GetVisualDescendants().OfType<Button>().Any(b => b.Content as string == "Yes" && b.IsEffectivelyVisible && b.IsEnabled));
        await PressIn(On(window, "Yes"));
        await Until(() => HasText("uses 1 of the same secret(s)"));
        Assert.Equal(HostVerdict.Compromised, store.ListHosts().Single(h => h.MachineName == "SAME1").Verdict);
        InDetails("Compromised: yes");
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(), t => t.IsEffectivelyVisible && t.Text == "Causes changes in 1 other host(s)");
        Assert.Contains(window.GetVisualDescendants().OfType<TextBlock>(), t => t is not SelectableTextBlock && t.Text == "SAME1" && t.Foreground?.ToString() == "#ffb3261e");
        await Shot("desktop-compromised.png");

        window.Close();
        viewer.Dispose();
        store.Dispose();
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }
}

