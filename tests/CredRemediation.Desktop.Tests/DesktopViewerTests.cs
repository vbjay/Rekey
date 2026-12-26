using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.VisualTree;
using Xunit;
using CredRemediation.Core.Analyzers;
using CredRemediation.Core.Gathering;
using CredRemediation.Desktop;
using CredRemediation.Store;

[assembly: AvaloniaTestApplication(typeof(CredRemediation.Desktop.Tests.HeadlessApp))]

namespace CredRemediation.Desktop.Tests;

public static class HeadlessApp
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>()
        .UseSkia()
        .WithInterFont()
        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });
}

public class DesktopViewerTests
{
    /// <summary>Renders each tab headlessly. Set CREDREM_SCREENSHOTS to a folder to keep the PNGs.</summary>
    [AvaloniaFact]
    public async Task Renders_every_tab_with_findings()
    {
        var dir = Path.Combine(Path.GetTempPath(), "credrem-desktop-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var store = CredentialStore.Open(Path.Combine(dir, "viewer.db"), "test-db-key-not-real");
        var samples = Path.Combine(AppContext.BaseDirectory, "Samples");
        store.Ingest(await new ConfigScanner(AnalyzerRegistry.BuiltInto(System.Reflection.Assembly.Load("credgather"))).ScanAsync(new ScanOptions { Roots = [samples], ResolveDns = false, MachineNameOverride = "WEB01" }));
        store.LinkBySecret(dryRun: false);
        var viewer = new FindingsViewer(store);
        var window = new MainWindow(viewer) { Width = 1500, Height = 900 };
        window.Show();
        await Task.Delay(300);
        var all = await viewer.CredentialsAsync();
        var linked = all.First(c => c.GroupId is not null);
        var outDir = Environment.GetEnvironmentVariable("CREDREM_SCREENSHOTS");

        async Task Shot(string name)
        {
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            await Task.Delay(100);
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            var frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            if (!string.IsNullOrEmpty(outDir)) { Directory.CreateDirectory(outDir); using var fs = File.Create(Path.Combine(outDir, name)); frame!.Save(fs); }
        }

        await window.SelectCredentialAsync(linked.Id);
        await Shot("desktop-credentials.png");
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
        await Shot("desktop-hosts.png");
        await window.ShowTabAsync("Credentials");
        await window.ShowSideAsync("DNS and linking");
        await viewer.AddAliasAsync("somesql.corp.example.test", "10.20.30.40"); // orders_app is on both
        await window.PreviewDnsLinkingAsync();
        Assert.True(window.CheckProposals(true) > 0);
        await Shot("desktop-dns.png");
        bool Shown(string cardTitle) => window.GetVisualDescendants().OfType<TextBlock>().Any(t => t.Text == cardTitle && t.IsEffectivelyVisible);
        Assert.True(Shown("NAME LOOKUPS") && !Shown("SWITCH PROJECT")); // one section at a time

        await window.ShowSideAsync(null);
        Assert.False(Shown("NAME LOOKUPS") || Shown("SWITCH PROJECT"));
        await Shot("desktop-panel-collapsed.png");
        await window.ShowSideAsync("Project");
        Assert.True(Shown("SWITCH PROJECT") && !Shown("NAME LOOKUPS"));
        void ClickHeader(string name)
        {
            window.GetVisualDescendants().OfType<Button>().First(b => Avalonia.Automation.AutomationProperties.GetName(b) == $"Show or hide {name}")
                .RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        }
        ClickHeader("Project"); // an open header closes its section
        Assert.False(Shown("NAME LOOKUPS") || Shown("SWITCH PROJECT"));
        await Shot("desktop-sections-closed.png");
        ClickHeader("DNS and linking");
        Assert.True(Shown("NAME LOOKUPS"));
        ClickHeader("Project");
        Assert.True(Shown("SWITCH PROJECT") && !Shown("NAME LOOKUPS"));
        await viewer.RenameProjectAsync("Contoso");
        await window.ExportProjectAsync("", "");
        await Shot("desktop-project.png");
        await window.NewProjectAsync();
        Assert.Empty(await viewer.CredentialsAsync());
        await Shot("desktop-project-new.png");
        await window.ImportProjectAsync((await viewer.ProjectFilesAsync())[0].Path);
        Assert.Equal(18, (await viewer.CredentialsAsync()).Count);
        await Shot("desktop-project-imported.png");
        window.Close();
        viewer.Dispose();
        store.Dispose();
        try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
    }
}

