using Avalonia;
using Avalonia.Controls;

namespace CredRemediation.Desktop;

/// <summary>Two parts at the ends of one line, or below each other when they don't fit beside each other.</summary>
public sealed class TwoEnds : Panel
{
    private const double Gap = 16, LineGap = 8;

    public TwoEnds(Control start, Control end) => Children.AddRange([start, end]);

    private bool OneLine(double width) => Children[0].DesiredSize.Width + Gap + Children[1].DesiredSize.Width <= width;

    protected override Size MeasureOverride(Size available)
    {
        foreach (var c in Children) c.Measure(new Size(available.Width, double.PositiveInfinity));
        var (a, b) = (Children[0].DesiredSize, Children[1].DesiredSize);
        return OneLine(available.Width) ? new Size(a.Width + Gap + b.Width, Math.Max(a.Height, b.Height)) : new Size(Math.Max(a.Width, b.Width), a.Height + LineGap + b.Height);
    }

    protected override Size ArrangeOverride(Size final)
    {
        var (a, b) = (Children[0].DesiredSize, Children[1].DesiredSize);
        if (OneLine(final.Width))
        {
            // Both in the middle of the line: the parts put their own contents at the top.
            Children[0].Arrange(new Rect(0, (final.Height - a.Height) / 2, a.Width, a.Height));
            Children[1].Arrange(new Rect(final.Width - b.Width, (final.Height - b.Height) / 2, b.Width, b.Height));
        }
        else
        {
            Children[0].Arrange(new Rect(0, 0, final.Width, a.Height));
            Children[1].Arrange(new Rect(0, a.Height + LineGap, final.Width, b.Height));
        }
        return final;
    }
}
