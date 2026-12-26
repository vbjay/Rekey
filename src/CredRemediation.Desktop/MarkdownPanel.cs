using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Documents;
using Avalonia.Media;
using CredRemediation.Store;
using Markdig.Extensions.Tables;
using Markdig.Syntax;
using Markdig.Syntax.Inlines;
using MdInline = Markdig.Syntax.Inlines.Inline;

namespace CredRemediation.Desktop;

/// <summary>Draws Markdown as Avalonia controls: headings, paragraphs, lists, tables, bold, italic and code. Links and images show as their text.</summary>
internal static class MarkdownPanel
{
    private static readonly FontFamily Mono = new("Cascadia Mono,Consolas,DejaVu Sans Mono,monospace");
    private static readonly IBrush CodeBackground = Look.Code;

    public static Control Render(string markdown)
    {
        var panel = new StackPanel { Spacing = 8 };
        AddBlocks(panel, MarkdownView.Parse(markdown));
        return panel;
    }

    private static void AddBlocks(Panel to, ContainerBlock blocks)
    {
        foreach (var b in blocks)
        {
            switch (b)
            {
                case HeadingBlock h:
                    to.Children.Add(Text(h.Inline, size: h.Level switch { 1 => 22, 2 => 18, 3 => 16, _ => 14 }, bold: true));
                    break;
                case Table t:
                    to.Children.Add(TableGrid(t));
                    break;
                case ListBlock l:
                    to.Children.Add(List(l));
                    break;
                case CodeBlock c:
                    to.Children.Add(new SelectableTextBlock { Text = c.Lines.ToString(), FontFamily = Mono, FontSize = 12, Background = CodeBackground, Padding = new Thickness(8), TextWrapping = TextWrapping.Wrap });
                    break;
                case LeafBlock { Inline: { } inline }:
                    to.Children.Add(Text(inline));
                    break;
                case ContainerBlock inner:
                    AddBlocks(to, inner);
                    break;
            }
        }
    }

    private static StackPanel List(ListBlock list)
    {
        var panel = new StackPanel { Spacing = 3 };
        var n = int.TryParse(list.OrderedStart, out var start) ? start : 1;
        foreach (var item in list.OfType<ListItemBlock>())
        {
            var body = new StackPanel { Spacing = 3 };
            AddBlocks(body, item);
            Grid.SetColumn(body, 1);
            panel.Children.Add(new Grid
            {
                ColumnDefinitions = new ColumnDefinitions("22,*"),
                Children = { new TextBlock { Text = list.IsOrdered ? $"{n++}." : "•", Margin = new Thickness(6, 0, 0, 0) }, body },
            });
        }
        return panel;
    }

    private static Border TableGrid(Table table)
    {
        var rows = table.OfType<TableRow>().ToList();
        var columns = rows.Count == 0 ? 0 : rows.Max(r => r.Count);
        var grid = new Grid();
        for (var c = 0; c < columns; c++)
        {
            // Share the width by how much text each column holds, so paths get more room than host names.
            var longest = rows.Max(r => c < r.Count ? r[c].Span.Length : 0);
            grid.ColumnDefinitions.Add(new ColumnDefinition(Math.Clamp(longest, 12, 40), GridUnitType.Star));
        }
        for (var r = 0; r < rows.Count; r++)
        {
            grid.RowDefinitions.Add(new RowDefinition(GridLength.Auto));
            for (var c = 0; c < rows[r].Count; c++)
            {
                var text = Text(((rows[r][c] as TableCell)?.FirstOrDefault() as LeafBlock)?.Inline, size: 13, bold: rows[r].IsHeader);
                if (c < table.ColumnDefinitions.Count && table.ColumnDefinitions[c].Alignment == TableColumnAlign.Right) text.TextAlignment = TextAlignment.Right;
                var cell = new Border
                {
                    BorderBrush = Look.Line, BorderThickness = new Thickness(0, 0, c < columns - 1 ? 1 : 0, r < rows.Count - 1 ? 1 : 0),
                    Background = rows[r].IsHeader ? CodeBackground : null, Padding = new Thickness(8, 4), Child = text,
                };
                Grid.SetRow(cell, r);
                Grid.SetColumn(cell, c);
                grid.Children.Add(cell);
            }
        }
        return new Border { BorderBrush = Look.Line, BorderThickness = new Thickness(1), Child = grid };
    }

    private static SelectableTextBlock Text(ContainerInline? content, double size = 14, bool bold = false)
    {
        var text = new SelectableTextBlock { FontSize = size, FontWeight = bold ? FontWeight.SemiBold : FontWeight.Normal, TextWrapping = TextWrapping.Wrap };
        if (content is not null) AddInlines(text.Inlines!, content, false, false);
        return text;
    }

    private static void AddInlines(InlineCollection to, ContainerInline from, bool bold, bool italic)
    {
        foreach (MdInline i in from)
        {
            switch (i)
            {
                case LiteralInline l: to.Add(Run(l.Content.ToString(), bold, italic)); break;
                case HtmlEntityInline e: to.Add(Run(e.Transcoded.ToString(), bold, italic)); break;
                case CodeInline c:
                    var run = Run(c.Content, bold, italic);
                    run.FontFamily = Mono;
                    run.Background = CodeBackground;
                    to.Add(run);
                    break;
                case LineBreakInline b: to.Add(b.IsHard ? new LineBreak() : Run(" ", bold, italic)); break;
                case EmphasisInline e: AddInlines(to, e, bold || e.DelimiterCount >= 2, italic || e.DelimiterCount == 1); break;
                case ContainerInline c: AddInlines(to, c, bold, italic); break;
            }
        }
    }

    private static Run Run(string text, bool bold, bool italic)
    {
        var run = new Run(text);
        if (bold) run.FontWeight = FontWeight.SemiBold;
        if (italic) run.FontStyle = FontStyle.Italic;
        return run;
    }
}
