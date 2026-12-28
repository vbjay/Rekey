using CredRemediation.Tool;

namespace CredRemediation.Tests;

public class ServeCommandTests
{
    private readonly List<string> _opened = [];
    private ServeCommands Commands => new(() => { _opened.Add("web"); return Task.FromResult("link"); }, () => { _opened.Add("desktop"); return "desktop is open"; }, () => { _opened.Add("api"); return Task.FromResult("api link"); }, () => { _opened.Add("logs"); return "seq"; });

    [Theory]
    [InlineData("gui", "web", "link")]
    [InlineData("  GUI  web ", "web", "link")]
    [InlineData("gui desktop", "desktop", "desktop is open")]
    [InlineData("api help", "api", "api link")]
    [InlineData("API", "api", "api link")]
    [InlineData("logs", "logs", "seq")]
    public async Task Opens_the_viewer_asked_for(string line, string opened, string answer)
    {
        Assert.Equal(answer, await Commands.AnswerAsync(line));
        Assert.Equal([opened], _opened);
    }

    [Theory]
    [InlineData("?", "gui desktop")]
    [InlineData("gui tablet", "Type ? for the list")]
    [InlineData("", null)]
    public async Task Anything_else_opens_nothing(string line, string? part)
    {
        var answer = await Commands.AnswerAsync(line);
        if (part is null) Assert.Null(answer); else Assert.Contains(part, answer);
        Assert.Empty(_opened);
    }

    [Fact]
    public async Task A_viewer_that_fails_is_reported_and_the_next_command_still_works()
    {
        var output = new StringWriter();
        var commands = new ServeCommands(() => throw new IOException("port 8444 is in use"), () => "desktop is open", () => Task.FromResult(""), () => "");
        await commands.RunAsync(new StringReader("gui\n\ngui desktop\n"), output, CancellationToken.None);
        Assert.Contains("port 8444 is in use", output.ToString());
        Assert.EndsWith("desktop is open", output.ToString().Trim());
    }
}
