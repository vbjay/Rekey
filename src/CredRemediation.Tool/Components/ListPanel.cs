using Microsoft.AspNetCore.Components;

namespace CredRemediation.Tool.Components;

/// <summary>A panel beside the list: loads again when the list changes, and shows what went wrong instead of ending the page.</summary>
public abstract class ListPanel : ComponentBase, IDisposable
{
    [Parameter, EditorRequired] public required ListLink Link { get; set; }

    protected CredRemediation.Store.IFindings Viewer => Link.Viewer;

    private ListLink? _joined;
    protected string? Error { get; set; }

    protected abstract Task LoadAsync();

    protected override async Task OnParametersSetAsync()
    {
        if (_joined == Link) return;
        Leave();
        _joined = Link;
        _joined.Changed += OnChanged;
        await Guard(LoadAsync);
    }

    private void OnChanged() => _ = InvokeAsync(async () => { await Guard(LoadAsync); StateHasChanged(); });
    private void Leave() { if (_joined is not null) _joined.Changed -= OnChanged; }

    public void Dispose()
    {
        Leave();
        GC.SuppressFinalize(this);
    }

    protected async Task Guard(Func<Task> f)
    {
        try { await f(); }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or KeyNotFoundException or InvalidDataException or System.Data.Common.DbException) { Error = ex.Message; }
    }
}
