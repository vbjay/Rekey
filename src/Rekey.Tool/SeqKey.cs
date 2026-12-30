using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Rekey.Core.Logging;
using Rekey.Core.Transport;
using Rekey.Store;

namespace Rekey.Tool;

/// <summary>
/// 'rekey seq-key', run by Compose beside the bundled Seq at every start. Seq then takes logs only with the API key that setup made, which can add
/// events and nothing else, and its one login can only read. (Seq's free license has one user, so there is no second login for managing it.)
/// What manages Seq is another key, in a folder that only this container sees. Done here and not with seqcli, whose command line would show the keys.
/// </summary>
internal static class SeqKey
{
    /// <summary>What setup made for Seq.</summary>
    internal sealed record Keys(string Password, string Logs, string Management);

    public const string ManagementKeyFile = "/run/secrets/seq-admin/management_key.txt";
    /// <summary>What Seq's one user is called. It starts as "admin", but that isn't what it is any more.</summary>
    public const string User = "viewer";
    public const string AdminCommand = "docker compose run --rm seq-key seq-key --login admin";
    /// <summary>What Seq shows them under, in its list of signals. Of one group you can choose several: Seq then shows the entries of each.</summary>
    internal const string FilterGroup = "Rekey";

    /// <summary>Saved filters ("signals") for each part that logs to Seq. The gatherer never does itself: that one shows what came in its bundles.</summary>
    internal static readonly IReadOnlyList<(string Title, string Filter)> Filters =
    [
        .. new[] { Parts.Intake, Parts.Api, Parts.WebViewer, Parts.DesktopViewer, Parts.Builder, Parts.CommandLine, Parts.AnalyzerBuilder, Parts.Vaults, Parts.Firewall }.Select(p => (p, $"{LogContext.Part} = '{p}'")),
        (Parts.Gatherer, $"{LogContext.From} = '{Parts.Gatherer}'"),
    ];

    private const string RequireKey = "api/settings/setting-requireapikeyforwritingevents", Login = "api/users/user-admin";
    private const string StartEmpty = "To start Seq empty: docker compose rm -sf seq seq-key setup && docker volume rm rekey_seqdata, then docker compose up -d.";

    public static async Task<int> RunAsync(string configPath, string passwordFile, string managementFile, bool admin, CancellationToken ct)
    {
        var cfg = IntakeConfig.Load(configPath);
        if (cfg.SeqUrl != IntakeConfig.DockerSeqUrl || cfg.SeqApiKeyFile is null) { Console.WriteLine("This deployment doesn't use the bundled Seq."); return 0; }
        using var http = new HttpClient(PrivateNetwork.CreateHandler())
        {
            BaseAddress = new Uri(cfg.SeqUrl), Timeout = TimeSpan.FromSeconds(15),
        };
        async Task<string> Read(string file) => (await File.ReadAllTextAsync(file, ct)).Trim();
        var keys = new Keys(await Read(passwordFile), await Read(IntakeConfigHost.MapPath(configPath, cfg.SeqApiKeyFile)), await Read(managementFile));
        Console.WriteLine(await RegisterAsync(http, keys, admin, TimeSpan.FromSeconds(90), ct) /* the intake waits for this */);
        return 0;
    }

    /// <summary>Returns what was done. Safe to run on every start: what is right already is left alone.</summary>
    /// <param name="admin">Lets the login change things in Seq, instead of only read.</param>
    internal static async Task<string> RegisterAsync(HttpClient http, Keys keys, bool admin, TimeSpan wait, CancellationToken ct = default)
    {
        for (var until = DateTime.UtcNow + wait; !await HealthyAsync(); await Task.Delay(TimeSpan.FromSeconds(1), ct))
            if (DateTime.UtcNow >= until) throw new InvalidOperationException("Seq didn't start, so its API key wasn't registered. See 'docker compose logs seq', then run 'docker compose up -d' again.");

        var said = new List<string>();
        using (var manages = await SendAsync(HttpMethod.Get, RequireKey))
            if (!manages.IsSuccessStatusCode) await MakeManagementKeyAsync();

        // Compose asks Seq for this, but Seq only listens to that when it starts empty. While it is off, Seq takes any key, so this comes first.
        if (await TakesAsync(null))
        {
            var setting = await ReadAsync(await SendAsync(HttpMethod.Get, RequireKey));
            setting["Value"] = true;
            await ReadAsync(await SendAsync(HttpMethod.Put, RequireKey, setting));
            if (await TakesAsync(null)) throw new InvalidOperationException("Seq takes logs from programs without an API key, and that could not be switched off. Look in Seq's settings for what it requires of programs that send logs.");
            said.Add("Seq took logs from programs without an API key. That is switched off now.");
        }
        if (!await TakesAsync(keys.Logs))
        {
            await ReadAsync(await MakeKeyAsync("rekey", keys.Logs, ["Ingest"]));
            if (!await TakesAsync(keys.Logs)) throw new InvalidOperationException("Seq made the API key but doesn't accept logs with it. See 'docker compose logs seq'.");
        }
        said.Add("Seq takes logs from rekey, and refuses those without an API key.");

        var role = admin ? "role-administrator" : "role-ro";
        var user = await ReadAsync(await SendAsync(HttpMethod.Get, Login));
        if (!IsRight(user))
        {
            user["Username"] = User;
            user["DisplayName"] = "Viewer";
            user["RoleIds"] = new JsonArray(role);
            await ReadAsync(await SendAsync(HttpMethod.Put, Login, user));
            if (!IsRight(await ReadAsync(await SendAsync(HttpMethod.Get, Login)))) throw new InvalidOperationException("Seq didn't change what its login may do. See 'docker compose logs seq'.");
        }
        said.Add(admin ? $"Its login '{User}' can now change everything in Seq, until 'docker compose up -d' or scripts/docker-up.sh runs again." : $"Its login '{User}' can only read.");
        try { said.Add(await SaveFiltersAsync() is > 0 and var n ? $"Added {n} filter(s) to Seq, one for each part of rekey. They are under Signals." : "Its filters for each part of rekey are there."); }
        catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or System.Text.Json.JsonException || (ex is TaskCanceledException && !ct.IsCancellationRequested))
        {
            said.Add("Its filters for each part of rekey could not be saved; everything else works. " + ex.Message); // a convenience: other containers wait for this one
        }
        return string.Join(Environment.NewLine, said);

        // One that is there is left alone, whatever somebody made of it.
        async Task<int> SaveFiltersAsync()
        {
            using var answer = await SendAsync(HttpMethod.Get, "api/signals?shared=true");
            if (!answer.IsSuccessStatusCode) throw new InvalidOperationException($"Seq answered {(int)answer.StatusCode}.");
            var there = (JsonNode.Parse(await answer.Content.ReadAsStringAsync(ct)) as JsonArray ?? []).OfType<JsonObject>()
                .Where(s => (string?)s["ExplicitGroupName"] == FilterGroup).Select(s => (string?)s["Title"]).ToHashSet();
            var missing = Filters.Where(f => !there.Contains(f.Title)).ToList();
            foreach (var (title, filter) in missing)
            {
                var signal = await ReadAsync(await SendAsync(HttpMethod.Get, "api/signals/template"));
                signal["Title"] = title;
                signal["Description"] = "Made by rekey";
                signal["Filters"] = new JsonArray(new JsonObject { ["Filter"] = filter });
                signal["Grouping"] = "Explicit";
                signal["ExplicitGroupName"] = FilterGroup;
                signal["OwnerId"] = null; // for every login
                await ReadAsync(await SendAsync(HttpMethod.Post, "api/signals/", signal));
            }
            return missing.Count;
        }

        bool IsRight(JsonObject u) => (string?)u["Username"] == User && u["RoleIds"] is JsonArray { Count: 1 } roles && (string?)roles[0] == role;

        // Only the first time: after that, the login may no longer do this.
        async Task MakeManagementKeyAsync()
        {
            Task<HttpResponseMessage> LoginAs(string name) => http.PostAsync("api/users/login", Json(new JsonObject { ["Username"] = name, ["Password"] = keys.Password }), ct);
            var login = await LoginAs("admin");
            if (!login.IsSuccessStatusCode) login = await LoginAs(User); // renamed before, and the management key was lost since
            if (login.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest)
                throw new InvalidOperationException("Seq doesn't accept the password in secrets/seq/admin_password.txt, so its API key wasn't registered. Either the password was changed in Seq (put the new one in that file), "
                    + "or Seq still has the data of an earlier setup. " + StartEmpty);
            var csrf = (string?)(await ReadAsync(login))["CsrfToken"];
            // A key can only do, and give to others, what it has itself. It gives the login back all of these.
            using var made = await MakeKeyAsync("rekey management", keys.Management, ["Read", "Write", "Ingest", "Project", "Organization", "System"], csrf);
            if (made.StatusCode == HttpStatusCode.Forbidden)
                throw new InvalidOperationException("Seq doesn't know the key in secrets/seq-admin/management_key.txt, and its login can only read, so nothing can manage it. Restore that file from a backup. " + StartEmpty);
            await ReadAsync(made);
        }

        async Task<HttpResponseMessage> MakeKeyAsync(string title, string key, string[] permissions, string? csrf = null)
        {
            var entity = await ReadAsync(await SendAsync(HttpMethod.Get, "api/apikeys/template", null, csrf));
            entity["Title"] = title;
            entity["Token"] = key;
            entity["AssignedPermissions"] = new JsonArray([.. permissions.Select(p => (JsonNode)p)]);
            return await SendAsync(HttpMethod.Post, "api/apikeys/", entity, csrf);
        }

        // With the management key, or as the login that this token is of.
        async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, JsonObject? what = null, string? csrf = null)
        {
            using var request = new HttpRequestMessage(method, path);
            if (what is not null) request.Content = Json(what);
            if (csrf is null) request.Headers.Add("X-Seq-ApiKey", keys.Management); else request.Headers.Add("X-Seq-CsrfToken", csrf);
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
            : throw new InvalidOperationException($"Seq refused '{r.RequestMessage?.RequestUri?.AbsolutePath}' ({(int)r.StatusCode}), so it isn't set up completely.");
    }

    private static StringContent Json(JsonNode n) => new(n.ToJsonString(), Encoding.UTF8, "application/json");
}
