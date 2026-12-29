using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// 'rekey seq-key', run once by Compose beside the bundled Seq: tells Seq the API key that setup made, with permission to add events and
/// nothing else, and makes sure that Seq refuses events without a key. Done here and not with seqcli, whose command line would show the key to other users of this computer.
/// </summary>
internal static class SeqKey
{
    private const string Title = "rekey";
    private const string RequireKey = "api/settings/setting-requireapikeyforwritingevents";

    public static async Task<int> RunAsync(string configPath, string passwordFile, CancellationToken ct)
    {
        var cfg = IntakeConfig.Load(configPath);
        if (cfg.SeqUrl != IntakeConfig.DockerSeqUrl || cfg.SeqApiKeyFile is null) { Console.WriteLine("This deployment doesn't use the bundled Seq."); return 0; }
        using var http = new HttpClient(PrivateNetwork.CreateHandler())
        {
            BaseAddress = new Uri(cfg.SeqUrl), Timeout = TimeSpan.FromSeconds(15),
        };
        Console.WriteLine(await RegisterAsync(http, (await File.ReadAllTextAsync(passwordFile, ct)).Trim(),
            (await File.ReadAllTextAsync(IntakeConfigHost.MapPath(configPath, cfg.SeqApiKeyFile), ct)).Trim(), TimeSpan.FromMinutes(3), ct));
        return 0;
    }

    /// <summary>Returns what was done. Safe to run on every start: a key Seq already takes is left alone, and the requirement for one is switched on again when it is off.</summary>
    internal static async Task<string> RegisterAsync(HttpClient http, string password, string key, TimeSpan wait, CancellationToken ct = default)
    {
        for (var until = DateTime.UtcNow + wait; !await HealthyAsync(); await Task.Delay(TimeSpan.FromSeconds(1), ct))
            if (DateTime.UtcNow >= until) throw new InvalidOperationException("Seq didn't start, so its API key wasn't registered. See 'docker compose logs seq', then run 'docker compose up -d' again.");

        // Compose asks Seq for this, but Seq only listens to that when it starts empty. While it is off, Seq takes any key, so this comes first.
        string? csrf = null;
        var closed = "";
        if (await TakesAsync(null))
        {
            await LoginAsync();
            var setting = await ReadAsync(await http.GetAsync(RequireKey, ct));
            setting["Value"] = true;
            await ReadAsync(await SendAsync(HttpMethod.Put, RequireKey, setting));
            if (await TakesAsync(null)) throw new InvalidOperationException("Seq takes logs from programs without an API key, and that could not be switched off. Look in Seq's settings for what it requires of programs that send logs.");
            closed = " It also took logs from programs without an API key. That is switched off now.";
        }
        if (await TakesAsync(key)) return "Seq already takes logs from rekey, and refuses those without an API key." + closed;

        if (csrf is null) await LoginAsync();
        using var template = await http.GetAsync("api/apikeys/template", ct);
        var entity = await ReadAsync(template);
        entity["Title"] = Title;
        entity["Token"] = key;
        entity["AssignedPermissions"] = new JsonArray("Ingest");
        await ReadAsync(await SendAsync(HttpMethod.Post, "api/apikeys/", entity));
        return await TakesAsync(key) ? "Seq now takes logs from rekey, and refuses those without an API key." + closed
            : throw new InvalidOperationException("Seq made the API key but doesn't accept logs with it. See 'docker compose logs seq'.");

        async Task LoginAsync()
        {
            using var login = await http.PostAsync("api/users/login", Json(new JsonObject { ["Username"] = "admin", ["Password"] = password }), ct);
            if (login.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
                throw new InvalidOperationException("Seq doesn't accept the password in secrets/seq/admin_password.txt, so its API key wasn't registered. Either the password was changed in Seq (put the new one in that file), "
                    + "or Seq still has the data of an earlier setup. To start Seq empty: docker compose rm -sf seq seq-key setup && docker volume rm rekey_seqdata, then docker compose up -d.");
            csrf = (string?)(await ReadAsync(login))["CsrfToken"];
        }

        async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, JsonObject what)
        {
            using var request = new HttpRequestMessage(method, path) { Content = Json(what) };
            request.Headers.Add("X-Seq-CsrfToken", csrf);
            return await http.SendAsync(request, ct);
        }

        async Task<bool> HealthyAsync()
        {
            try { using var r = await http.GetAsync("health", ct); return r.IsSuccessStatusCode; }
            catch (HttpRequestException) { return false; }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return false; }
        }

        async Task<bool> TakesAsync(string? with)
        {
            using var nothing = new HttpRequestMessage(HttpMethod.Post, "api/events/raw") { Content = new StringContent("", Encoding.UTF8, "application/vnd.serilog.clef") };
            if (with is not null) nothing.Headers.Add("X-Seq-ApiKey", with);
            using var r = await http.SendAsync(nothing, ct);
            return r.IsSuccessStatusCode;
        }

        // Only the status is reported: an answer could repeat what was sent.
        async Task<JsonObject> ReadAsync(HttpResponseMessage r) => r.IsSuccessStatusCode
            ? JsonNode.Parse(await r.Content.ReadAsStringAsync(ct)) as JsonObject ?? []
            : throw new InvalidOperationException($"Seq refused '{r.RequestMessage?.RequestUri?.AbsolutePath}' ({(int)r.StatusCode}), so its API key wasn't registered.");
    }

    private static StringContent Json(JsonNode n) => new(n.ToJsonString(), Encoding.UTF8, "application/json");
}
