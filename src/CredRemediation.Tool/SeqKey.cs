using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using CredRemediation.Core.Transport;
using CredRemediation.Store;

namespace CredRemediation.Tool;

/// <summary>
/// 'credrem seq-key', run once by Compose beside the bundled Seq: tells Seq the API key that setup made, with permission to add events and
/// nothing else. Done here and not with seqcli, whose command line would show the key to other users of this computer.
/// </summary>
internal static class SeqKey
{
    private const string Title = "credrem";

    public static async Task<int> RunAsync(string configPath, string passwordFile, CancellationToken ct)
    {
        var cfg = IntakeConfig.Load(configPath);
        if (cfg.SeqUrl != IntakeConfig.DockerSeqUrl || cfg.SeqApiKeyFile is null) { Console.WriteLine("This deployment doesn't use the bundled Seq."); return 0; }
        using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, ConnectCallback = (c, t) => PrivateNetwork.ConnectAsync(c.DnsEndPoint, t) })
        {
            BaseAddress = new Uri(cfg.SeqUrl), Timeout = TimeSpan.FromSeconds(15),
        };
        Console.WriteLine(await RegisterAsync(http, (await File.ReadAllTextAsync(passwordFile, ct)).Trim(),
            (await File.ReadAllTextAsync(IntakeConfigHost.MapPath(configPath, cfg.SeqApiKeyFile), ct)).Trim(), TimeSpan.FromMinutes(3), ct));
        return 0;
    }

    /// <summary>Returns what was done. Safe to run on every start: a key Seq already takes is left alone.</summary>
    internal static async Task<string> RegisterAsync(HttpClient http, string password, string key, TimeSpan wait, CancellationToken ct = default)
    {
        for (var until = DateTime.UtcNow + wait; !await HealthyAsync(); await Task.Delay(TimeSpan.FromSeconds(1), ct))
            if (DateTime.UtcNow >= until) throw new InvalidOperationException("Seq didn't start, so its API key wasn't registered. See 'docker compose logs seq', then run 'docker compose up -d' again.");

        if (await TakesKeyAsync()) return "Seq already takes logs from credrem.";

        using var login = await http.PostAsync("api/users/login", Json(new JsonObject { ["Username"] = "admin", ["Password"] = password }), ct);
        if (login.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Seq doesn't accept the password in secrets/seq/admin_password.txt, so its API key wasn't registered. Either the password was changed in Seq (put the new one in that file), "
                + "or Seq still has the data of an earlier setup. To start Seq empty: docker compose rm -sf seq seq-key setup && docker volume rm credrem_seqdata, then docker compose up -d.");
        var csrf = (string?)(await ReadAsync(login))["CsrfToken"];

        using var template = await http.GetAsync("api/apikeys/template", ct);
        var entity = await ReadAsync(template);
        entity["Title"] = Title;
        entity["Token"] = key;
        entity["AssignedPermissions"] = new JsonArray("Ingest");
        using var create = new HttpRequestMessage(HttpMethod.Post, "api/apikeys/") { Content = Json(entity) };
        create.Headers.Add("X-Seq-CsrfToken", csrf);
        using (var made = await http.SendAsync(create, ct)) await ReadAsync(made);
        return await TakesKeyAsync() ? "Seq now takes logs from credrem." : throw new InvalidOperationException("Seq made the API key but doesn't accept logs with it. See 'docker compose logs seq'.");

        async Task<bool> HealthyAsync()
        {
            try { using var r = await http.GetAsync("health", ct); return r.IsSuccessStatusCode; }
            catch (HttpRequestException) { return false; }
            catch (TaskCanceledException) when (!ct.IsCancellationRequested) { return false; }
        }

        async Task<bool> TakesKeyAsync()
        {
            using var nothing = new HttpRequestMessage(HttpMethod.Post, "api/events/raw") { Content = new StringContent("", Encoding.UTF8, "application/vnd.serilog.clef") };
            nothing.Headers.Add("X-Seq-ApiKey", key);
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
