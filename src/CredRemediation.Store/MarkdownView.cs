using Markdig;
using Markdig.Renderers;
using Markdig.Syntax;

namespace CredRemediation.Store;

/// <summary>
/// Reads the Markdown that <see cref="MarkdownReport"/> writes, so both viewers show it formatted. Host-supplied text is already escaped
/// there; as a second layer, raw HTML is off and links go nowhere.
/// </summary>
public static class MarkdownView
{
    private static readonly MarkdownPipeline Pipeline = new MarkdownPipelineBuilder().UsePipeTables().DisableHtml().Build();

    public static MarkdownDocument Parse(string markdown) => Markdown.Parse(markdown, Pipeline);

    public static string ToHtml(string markdown)
    {
        using var w = new StringWriter();
        var renderer = new HtmlRenderer(w) { LinkRewriter = _ => "#" };
        Pipeline.Setup(renderer);
        renderer.Render(Parse(markdown));
        return w.ToString();
    }
}
