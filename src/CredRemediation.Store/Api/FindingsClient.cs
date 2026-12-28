using System.Net.Http.Json;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using CredRemediation.Core.Logging;

namespace CredRemediation.Store;

/// <summary><see cref="IFindings"/> over the API. One per viewer window: each has its own undo history.</summary>
public class FindingsClient : DispatchProxy
{
    private static readonly MethodInfo CallOf = typeof(FindingsClient).GetMethod(nameof(CallAsync), BindingFlags.NonPublic | BindingFlags.Instance)!;

    private ApiConnection _connection = null!;
    private readonly string _session = Guid.NewGuid().ToString("N");
    private readonly Lock _gate = new();
    private ApiState? _state;
    private int _generation;

    /// <param name="connection">Shared by all windows of a program.</param>
    public static IFindings Create(ApiConnection connection)
    {
        var proxy = Create<IFindings, FindingsClient>();
        var client = (FindingsClient)(object)proxy;
        client._connection = connection;
        return proxy;
    }

    public static string WrapperText(string wrapper) => $"\"{wrapper}\" on this computer opens the connection to the API and can read what this viewer shows, as it does with websites. The API proved that it is the right one.";

    protected override object? Invoke(MethodInfo? method, object?[]? args) => method!.Name switch
    {
        "get_" + nameof(IFindings.Generation) => _generation,
        "get_" + nameof(IFindings.Wrapper) => _connection.Wrapper,
        "get_" + nameof(IFindings.NextUndo) => _state?.NextUndo,
        "get_" + nameof(IFindings.CanExport) => _state?.CanExport ?? false,
        "get_" + nameof(IFindings.ProjectsFolder) => _state?.ProjectsFolder,
        nameof(IFindings.WatchQueueAsync) => EventsAsync<QueueStatus>(method, (CancellationToken)args![0]!),
        _ => CallOf.MakeGenericMethod(method.ReturnType.GetGenericArguments()[0]).Invoke(this, BindingFlags.DoNotWrapExceptions, null, [method, args ?? []], null),
    };

    private async Task<T> CallAsync<T>(MethodInfo method, object?[] args)
    {
        var call = ApiContract.Name(method);
        using var span = FindingsViewer.IsRead(call) ? Spans.Read("ask API: " + call) : Spans.Start("ask API: " + call);
        try { return await SendAsync<T>(method, args, span?.Id); }
        catch (Exception ex) { span.Fail(ex); throw; }
    }

    /// <summary>One JSON line for each event.</summary>
    private async IAsyncEnumerable<T> EventsAsync<T>(MethodInfo method, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        await using var lines = await SendAsync<Stream>(method, [], null);
        await foreach (var e in JsonSerializer.DeserializeAsyncEnumerable<T>(lines, topLevelValues: true, ApiContract.Json, ct)) if (e is not null) yield return e;
    }

    private async Task<T> SendAsync<T>(MethodInfo method, object?[] args, string? step)
    {
        var parameters = method.GetParameters();
        var path = ApiContract.Path.TrimStart('/') + ApiContract.Name(method);
        HttpContent body;
        if (Array.Find(args, a => a is Stream) is Stream upload)
        {
            path += "?" + string.Join('&', parameters.Zip(args).Where(x => x.Second is string).Select(x => $"{x.First.Name}={Uri.EscapeDataString((string)x.Second!)}"));
            body = new StreamContent(upload);
            body.Headers.ContentType = new("application/octet-stream");
        }
        else
        {
            var json = new JsonObject();
            foreach (var (p, value) in parameters.Zip(args)) json[p.Name!] = JsonSerializer.SerializeToNode(value, p.ParameterType, ApiContract.Json);
            body = new StringContent(json.ToJsonString(ApiContract.Json), Encoding.UTF8, "application/json");
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = body };
        request.Headers.Add(ApiContract.SessionHeader, _session);
        if (_state is { } known) request.Headers.Add(ApiContract.ProjectHeader, "=" + known.Project);
        if (step is not null) request.Headers.Add(ApiContract.TraceHeader, step);
        HttpResponseMessage? answer = null;
        try
        {
            answer = await _connection.Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
            if (answer.Headers.TryGetValues(ApiContract.StateHeader, out var state))
                Take(JsonSerializer.Deserialize<ApiState>(Convert.FromBase64String(state.First()), ApiContract.Json)!);
            if (!answer.IsSuccessStatusCode)
                throw ApiContract.Error(await answer.Content.ReadFromJsonAsync<ApiProblem>(ApiContract.Json) ?? throw new JsonException());
            if (typeof(T) == typeof(Stream))
            {
                var stream = await answer.Content.ReadAsStreamAsync();
                answer = null; // the stream needs it until it is read
                return (T)(object)stream;
            }
            return (await answer.Content.ReadFromJsonAsync<T>(ApiContract.Json))!;
        }
        catch (HttpRequestException ex) when (ex.InnerException is ApiException why) { throw why; } // from connecting
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { throw new ApiException($"The API at {_connection.Address} isn't answering. Is 'credrem serve' (with Docker: the api container) running? Trying again.", ex); }
        catch (Exception ex) when (ex is JsonException or FormatException) { throw new ApiException($"What answers at {_connection.Address} isn't the credrem API this viewer needs.", ex); }
        finally { answer?.Dispose(); }
    }

    private void Take(ApiState s)
    {
        lock (_gate)
        {
            if (_state is not null && _state.Project != s.Project) _generation++;
            _state = s;
        }
    }
}
