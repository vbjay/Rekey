using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class DetailLinkTests
{
    [Fact]
    public async Task A_details_tab_follows_its_own_list_only()
    {
        var links = new DetailLinks(() => null!);
        Guid a = Guid.NewGuid(), b = Guid.NewGuid();
        var list = links.Join(a);
        var other = links.Join(b);
        var details = links.Join(a, PanelKind.Details);
        Assert.Same(list, details);
        Assert.Equal([PanelKind.Details], list.Away);
        Assert.Empty(other.Away);
        links.Join(a, PanelKind.Remediation);
        links.Join(a, PanelKind.Remediation); // reloaded: the old one leaves later
        links.Leave(a, PanelKind.Remediation);
        Assert.Equal([PanelKind.Details, PanelKind.Remediation], list.Away);

        var seen = new List<long?>();
        details.Changed += () => seen.Add(details.Selected);
        list.Select(5);
        other.Select(9);
        list.Select(null);
        Assert.Equal([5, null], seen);

        // Checked rows are shared, and only news is passed on.
        var rows = new HashSet<long> { 1, 2, 3 };
        list.ShareChecked(rows);
        list.ShareChecked(new HashSet<long>(rows));
        Assert.Equal((3, 3), (seen.Count, details.Checked.Count));
        rows.Clear(); // the list's own set
        Assert.Equal(3, details.Checked.Count);

        var told = new List<string?>();
        Func<string?, Task> edited = n => { told.Add(n); return Task.CompletedTask; };
        list.Edited += edited;
        await details.EditedAsync("x");
        Assert.Equal(["x"], told);
        list.Edited -= edited;
        await details.EditedAsync("y"); // without a list the details refresh themselves
        Assert.Equal((1, 4), (told.Count, seen.Count));
    }

    [Fact]
    public void A_link_outlives_a_reload_but_not_its_last_tab()
    {
        var links = new DetailLinks(() => null!);
        var id = Guid.NewGuid();
        links.Join(id).Select(7);
        links.Join(id, PanelKind.Remediation);
        links.Leave(id);
        Assert.Equal(7, links.Join(id).Selected);
        links.Leave(id, PanelKind.Remediation);
        links.Leave(id);
        Assert.Equal(0, links.Count);
        links.Leave(id); // nothing left to leave
        Assert.Null(links.Join(id).Selected);
    }
}
