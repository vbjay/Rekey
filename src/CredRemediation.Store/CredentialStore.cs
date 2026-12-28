using CredRemediation.Core.Bundles;
using CredRemediation.Core.Logging;
using System.Data;
using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CredRemediation.Core.Detection;
using CredRemediation.Core.Models;
using Dapper;

namespace CredRemediation.Store;

/// <summary>
/// The findings database, reached through Dapper so the same code runs on SQLite (SQLCipher), SQL Server and PostgreSQL.
/// Credentials are de-duplicated by an HMAC fingerprint; secret values are encrypted in the app (see <see cref="KeyVault"/>).
/// </summary>
public sealed partial class CredentialStore : IDisposable
{
    private readonly DbConnection _conn;
    private readonly IStoreDialect _dialect;
    private KeyVault _vault;
    private string _key; // kept for exporting, and for unlocking the data key of an imported project
    private DbTransaction? _tx;

    static CredentialStore() => DefaultTypeMap.MatchNamesWithUnderscores = true;

    private CredentialStore(DbConnection conn, IStoreDialect dialect, KeyVault vault, string target, string key)
    {
        _key = key;
        _conn = conn;
        _dialect = dialect;
        _vault = vault;
        DatabasePath = target;
        _loadedProject = ProjectId;
    }

    /// <summary>File path (SQLite) or a description of the server database.</summary>
    public string DatabasePath { get; }

    public StoreProvider Provider => _dialect.Provider;

    /// <summary>Opens (and if needed creates) an encrypted SQLite database file.</summary>
    public static CredentialStore Open(string path, string key, bool createIfMissing = true) =>
        Open(StoreProvider.Sqlite, path, key, createIfMissing);

    /// <summary>
    /// Opens a store. <paramref name="target"/> is a file path for SQLite and a connection string otherwise.
    /// The schema is created on first use. Throws <see cref="InvalidDataException"/> for a wrong key.
    /// </summary>
    public static CredentialStore Open(StoreProvider provider, string target, string key, bool createIfMissing = true) =>
        Spans.Run("open database", span => { span.With("Provider", provider.ToString()); return OpenCore(provider, target, key, createIfMissing); });

    private static CredentialStore OpenCore(StoreProvider provider, string target, string key, bool createIfMissing)
    {
        if (string.IsNullOrEmpty(key)) throw new ArgumentException("A database key is required.", nameof(key));
        var dialect = Dialect.For(provider);
        var conn = dialect.Open(target, key, createIfMissing);
        try
        {
            if (!dialect.TableExists(conn, "meta"))
            {
                if (!createIfMissing) throw new InvalidDataException("The database has no credential schema. Run 'credrem init' first.");
                using var tx = conn.BeginTransaction();
                foreach (var stmt in Schema.Statements(dialect)) conn.Execute(stmt, transaction: tx);
                var (vault, wrapped) = KeyVault.Create(key);
                SaveWrapped(conn, tx, wrapped, insert: true);
                conn.Execute("INSERT INTO meta (name, value) VALUES ('schema_version', @v), ('created_at', @t)",
                    new { v = Schema.Version.ToString(), t = Now() }, tx);
                tx.Commit();
                return new CredentialStore(conn, dialect, vault, Describe(provider, target), key);
            }

            var w = LoadWrapped(conn, null);
            return new CredentialStore(conn, dialect, KeyVault.Unlock(key, w), Describe(provider, target), key);
        }
        catch
        {
            conn.Dispose();
            throw;
        }
    }

    private static string Describe(StoreProvider p, string target) =>
        p == StoreProvider.Sqlite ? Path.GetFullPath(target) : $"{p} database";

    private static KeyVault.Wrapped LoadWrapped(DbConnection conn, DbTransaction? tx)
    {
        var meta = conn.Query<(string Name, string Value)>("SELECT name, value FROM meta WHERE name IN ('dek_salt', 'dek_iterations', 'dek_wrapped')", transaction: tx)
            .ToDictionary(x => x.Name, x => x.Value);
        if (meta.Count != 3) throw new InvalidDataException("The database is missing its key record.");
        return new KeyVault.Wrapped(meta["dek_salt"], int.Parse(meta["dek_iterations"]), meta["dek_wrapped"]);
    }

    private static void SaveWrapped(DbConnection conn, DbTransaction tx, KeyVault.Wrapped w, bool insert)
    {
        var rows = new[] { ("dek_salt", w.Salt), ("dek_iterations", w.Iterations.ToString()), ("dek_wrapped", w.Blob) };
        foreach (var (n, v) in rows)
            conn.Execute(insert ? "INSERT INTO meta (name, value) VALUES (@n, @v)" : "UPDATE meta SET value = @v WHERE name = @n", new { n, v }, tx);
    }

    /// <summary>Changes the database key: re-wraps the data key, and for SQLite also re-encrypts the file (PRAGMA rekey).</summary>
    public void Rekey(string currentKey, string newKey)
    {
        if (string.IsNullOrEmpty(newKey)) throw new ArgumentException("New key is empty.", nameof(newKey));
        using (var tx = _conn.BeginTransaction())
        {
            var rewrapped = KeyVault.Rewrap(currentKey, newKey, LoadWrapped(_conn, tx));
            SaveWrapped(_conn, tx, rewrapped, insert: false);
            tx.Commit();
        }
        _dialect.RekeyDatabase(_conn, newKey);
        _key = newKey;
    }

    public void Dispose()
    {
        _tx?.Dispose();
        _vault.Dispose();
        _conn.Dispose();
    }

    // ---------------------------------------------------------------- fingerprints

    /// <summary>Identity of a credential: scope (service/host/port/login) + value. Equal passwords for different logins stay separate.</summary>
    public string Fingerprint(string scope, string? value) => Hmac($"c\0{scope}\0{value}");

    /// <summary>Value only: finds the same secret reused across different credentials.</summary>
    public string ValueFingerprint(string? value) => Hmac($"v\0{value}");

    private string Hmac(string s) => Convert.ToHexString(HMACSHA256.HashData(_vault.Pepper, Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    // ---------------------------------------------------------------- ingest

    /// <summary>
    /// Loads one gatherer bundle. Ingesting the same bundle twice is a no-op.
    /// A credential marked rotated that shows up in a bundle gathered after the rotation goes back to needs_rotation.
    /// A place whose value changed since an earlier gather marks the old value rotated (see DetectRotations).
    /// </summary>
    public IngestResult Ingest(GatherBundle bundle, string? sourceFile = null, bool storeSecretValues = true, string? sourceSha256 = null) =>
        Ingest(bundle, BundlePart.Of(bundle), sourceFile, storeSecretValues, sourceSha256);

    /// <summary>The same for a bundle that is still being read: each part is stored as it comes. When reading fails, even at the very end, nothing of it stays.</summary>
    /// <param name="bundle">Everything but the lists, which come from <paramref name="parts"/>.</param>
    public IngestResult Ingest(GatherBundle bundle, IEnumerable<BundlePart> parts, string? sourceFile, bool storeSecretValues, string? sourceSha256) =>
        Spans.Run("store bundle", span =>
        {
            span.With("BundleId", bundle.BundleId).With("Host", bundle.Host.MachineName);
            var r = IngestCore(bundle, parts, sourceFile, storeSecretValues, sourceSha256);
            span.With("AlreadyIngested", r.AlreadyIngested).With("Findings", r.Findings).With("NewCredentials", r.NewCredentials)
                .With("Rotated", r.Rotated).With("PartlyRotated", r.PartlyRotated).With("Reappeared", r.Reappeared);
            return r;
        });

    /// <summary>The part of a bundle's metadata that the intake writes.</summary>
    public const string IntakeSection = "intake";

    private IngestResult IngestCore(GatherBundle bundle, IEnumerable<BundlePart> parts, string? sourceFile, bool storeSecretValues, string? sourceSha256)
    {
        var bundleId = bundle.BundleId.ToString();
        if (Scalar<long>("SELECT count(*) FROM bundles WHERE id = @bundleId", new { bundleId }) > 0)
            return new IngestResult(bundle.BundleId, bundle.Host.MachineName, true, 0, 0, 0, 0);

        _changes.Clear();
        using var scope = Begin();
        var now = Now();
        var gatheredAt = Iso(bundle.GatheredAtUtc);
        var hostId = UpsertHost(bundle.Host, gatheredAt);

        // Written here, never taken from the bundle: who stored it, and on which computer.
        var metadata = bundle.Metadata?.DeepClone().AsObject() ?? [];
        var intake = Core.Metadata.RunBy.Current.ToJson();
        intake["receivedAtUtc"] = now;
        metadata[IntakeSection] = intake;

        Exec("""
            INSERT INTO bundles (id, host_id, gathered_at, ingested_at, source_file, source_sha256, gatherer_version, gathered_by, roots, metadata, file_count, finding_count, error_count)
            VALUES (@bundleId, @hostId, @gatheredAt, @now, @sourceFile, @sourceSha256, @ver, @by, @roots, @metadata, 0, 0, 0)
            """,
            new
            {
                bundleId, hostId, gatheredAt, now, sourceFile, sourceSha256, ver = bundle.GathererVersion, by = bundle.Host.UserName,
                roots = JsonSerializer.Serialize(bundle.Roots), metadata = metadata.ToJsonString(),
            });

        long files = 0, found = 0, errors = 0;
        int reappeared = 0, findings = 0;
        HashSet<long> created = [];
        HashSet<Guid> places = []; // a hash of each, because asking the database for every finding takes longer the more there are
        foreach (var part in parts)
        {
            if (part.File is { } file) { AddFile(file); files++; }
            else if (part.Error is { } error) { Exec("INSERT INTO gather_errors (bundle_id, path, message) VALUES (@bundleId, @p, @m)", new { bundleId, p = error.Path, m = error.Message }); errors++; }
            else if (part.Dns is { } dns) AddDns(dns);
            else if (part.Finding is { } finding) { AddFinding(finding); found++; }
        }
        Exec("UPDATE bundles SET file_count = @files, finding_count = @found, error_count = @errors WHERE id = @bundleId", new { files, found, errors, bundleId });

        var (rotated, partly, replacements) = Spans.Run("detect rotations", _ => DetectRotations(bundleId, now));
        scope.Commit();
        created.ExceptWith(replacements);
        _changes.RemoveAll(c => replacements.Contains(c.CredentialId));
        return new IngestResult(bundle.BundleId, bundle.Host.MachineName, false, findings, created.Count, reappeared, (int)errors, rotated, partly) { Changes = [.. _changes] };

        void AddFile(ScannedFile f) =>
            Exec("INSERT INTO files (bundle_id, host_id, path, analyzer, size, last_write, sha256, finding_count) VALUES (@bundleId, @hostId, @p, @a, @s, @w, @x, @n)",
                new { bundleId, hostId, p = f.Path, a = f.Analyzer, s = f.Size, w = Iso(f.LastWriteUtc), x = f.Sha256, n = (long)f.FindingCount });

        void AddDns(DnsResolution d)
        {
            var name = d.Name.ToLowerInvariant();
            if (d.Addresses.Count == 0)
                Exec("INSERT INTO dns_resolutions (name, address, error, source, host_id, bundle_id, resolved_at) VALUES (@name, NULL, @e, 'gatherer', @hostId, @bundleId, @gatheredAt)",
                    new { name, e = d.Error, hostId, bundleId, gatheredAt });
            foreach (var a in d.Addresses)
                Exec("INSERT INTO dns_resolutions (name, address, error, source, host_id, bundle_id, resolved_at) VALUES (@name, @a, NULL, 'gatherer', @hostId, @bundleId, @gatheredAt)",
                    new { name, a, hostId, bundleId, gatheredAt });
        }

        void AddFinding(Finding f)
        {
            var value = f.Value;
            var fingerprint = value is null
                ? Fingerprint($"novalue|{bundle.Host.MachineName}|{PathKey.Of(f.FilePath)}|{f.Location}", null)
                : Fingerprint(f.Scope.Length > 0 ? f.Scope : SettingIdentity.Key(f.Name, f.Location, f.FilePath), value);
            var credId = Scalar<long?>("SELECT id FROM credentials WHERE fingerprint = @fingerprint", new { fingerprint });
            long? splitFrom = null;
            if (credId is null && value is not null && f.Scope.Length == 0 && ValueOnlyCredential(value) is { } old)
                (credId, splitFrom) = SameSetting(old, f) ? ((long?)old, (long?)null) : (null, old);
            if (credId is null)
            {
                var e = f.Endpoint;
                credId = Scalar<long>(_dialect.InsertReturningId("credentials",
                    "fingerprint, value_fingerprint, kind, name, display_name, scope, secret_value, masked, service, endpoint_host, endpoint_port, " +
                    "endpoint_instance, endpoint_login, endpoint_is_local, confidence, status, first_seen, last_seen",
                    "@fingerprint, @vf, @kind, @name, @display, @scope, @secret, @masked, @service, @host, @port, @instance, @login, @local, @confidence, " +
                    "'needs_rotation', @gatheredAt, @gatheredAt"),
                    new
                    {
                        fingerprint, vf = ValueFingerprint(value), kind = f.Kind.ToString(), name = f.Name, display = DisplayName(f), scope = f.Scope,
                        secret = storeSecretValues ? _vault.EncryptValue(value, fingerprint) : null, masked = SecretHeuristics.Mask(value),
                        service = e?.Service, host = e?.Host, port = (long?)e?.EffectivePort, instance = e?.Instance, login = e?.Login,
                        local = e?.IsLocal == true ? 1L : 0L, confidence = f.Confidence.ToString(), gatheredAt,
                    });
                AddHistory(credId.Value, null, CredentialStatus.NeedsRotation, $"First seen on {bundle.Host.MachineName} in {f.FilePath}", now);
                if (splitFrom is { } from) CopyStatusIfSplit(from, credId.Value, bundle.Host.MachineName, f, now);
                created.Add(credId.Value);
            }
            else
            {
                var (status, rotatedAt) = StatusOf(credId.Value);
                if (status == CredentialStatus.Rotated && rotatedAt is not null && string.CompareOrdinal(gatheredAt, rotatedAt) > 0)
                {
                    SetStatusCore(credId.Value, CredentialStatus.NeedsRotation,
                        $"{StillPresent}{bundle.Host.MachineName} in {f.FilePath} (gathered {gatheredAt}) after being marked rotated {rotatedAt}", now);
                    reappeared++;
                }
                Exec("""
                    UPDATE credentials SET
                        last_seen = CASE WHEN last_seen < @gatheredAt THEN @gatheredAt ELSE last_seen END,
                        first_seen = CASE WHEN first_seen > @gatheredAt THEN @gatheredAt ELSE first_seen END
                    WHERE id = @credId
                    """, new { gatheredAt, credId });
                // Named by the last part of its key only, before the full key was recorded.
                if (f.Name.Contains(':') && Scalar<string>("SELECT name FROM credentials WHERE id = @credId", new { credId }) is { } shortName && f.Name.EndsWith(":" + shortName, StringComparison.Ordinal))
                    Exec("UPDATE credentials SET name = @name, display_name = @display WHERE id = @credId", new { name = f.Name, display = DisplayName(f), credId });
                if (storeSecretValues && value is not null)
                {
                    // Values are encrypted against the row's own fingerprint, which for older rows is not the one computed above.
                    var own = Scalar<string>("SELECT fingerprint FROM credentials WHERE id = @credId", new { credId })!;
                    Exec("UPDATE credentials SET secret_value = @secret WHERE id = @credId AND secret_value IS NULL",
                        new { secret = _vault.EncryptValue(value, own), credId });
                }
            }

            if (!places.Add(new Guid(SHA256.HashData(Encoding.UTF8.GetBytes($"{f.Kind}\0{f.FilePath}\0{f.Location}")).AsSpan(0, 16)))) return;
            Exec("""
                INSERT INTO findings (credential_id, bundle_id, host_id, file_path, location, name, analyzer, kind, metadata, note, linked_from, gathered_at)
                VALUES (@credId, @bundleId, @hostId, @p, @l, @n, @a, @k, @m, @note, @lf, @gatheredAt)
                """,
                new
                {
                    credId, bundleId, hostId, p = f.FilePath, l = f.Location, n = f.Name, a = f.Analyzer, k = f.Kind.ToString(),
                    m = JsonSerializer.Serialize(f.Metadata), note = f.Note, lf = f.Metadata.TryGetValue(FindingKeys.LinkedFrom, out var lf) ? lf : null, gatheredAt,
                });
            findings++;
        }
    }

    /// <summary>
    /// Databases from before setting names counted hold one credential per value, whatever the settings were called.
    /// Returns that credential for a value, if there is one.
    /// </summary>
    private long? ValueOnlyCredential(string value) =>
        Scalar<long?>("SELECT id FROM credentials WHERE fingerprint = @fp", new { fp = Fingerprint("", value) });

    /// <summary>An old value-only credential keeps the setting it was first found in; other settings get their own credential.</summary>
    private bool SameSetting(long credentialId, Finding f)
    {
        var first = QueryFirstOrDefault<(string Name, string Location, string FilePath)?>(
            "SELECT name, location, file_path FROM findings WHERE credential_id = @credentialId ORDER BY id", new { credentialId });
        return first is { } x && SettingIdentity.Key(x.Name, x.Location, x.FilePath) == SettingIdentity.Key(f.Name, f.Location, f.FilePath);
    }

    /// <summary>A setting split off from an old value-only credential keeps the status people gave it there.</summary>
    private void CopyStatusIfSplit(long from, long to, string host, Finding f, string now)
    {
        if (Scalar<long>("SELECT count(*) FROM findings f JOIN hosts h ON h.id = f.host_id WHERE f.credential_id = @from AND h.machine_key = @host AND f.file_path = @p AND f.location = @l",
                new { from, host = host.ToLowerInvariant(), p = f.FilePath, l = f.Location }) == 0) return;
        var (status, _) = StatusOf(from);
        if (status is CredentialStatus.NeedsRotation or CredentialStatus.Rotated) return; // found again, so it still needs rotation
        SetStatusCore(to, status, $"Separated from #{from}, which held every setting with this value", now);
    }

    private static string DisplayName(Finding f)
    {
        if (f.Endpoint is { } e && e.Host != "(unspecified)") return $"{f.Name} ({e})";
        if (f.Endpoint?.Login is { } login) return $"{f.Name} ({login})";
        if (f.Metadata.TryGetValue(FindingKeys.Detector, out var d)) return $"{f.Name} ({d})";
        return f.Name;
    }

    private long UpsertHost(HostInfo h, string seenAt)
    {
        var key = h.MachineName.ToLowerInvariant();
        var id = Scalar<long?>("SELECT id FROM hosts WHERE machine_key = @key", new { key });
        var fqdn = h.Fqdn?.Contains('.') == true ? h.Fqdn : null; // older gatherers could send the bare host name
        var ips = JsonSerializer.Serialize(h.IpAddresses);
        var suffixes = JsonSerializer.Serialize(h.DnsSuffixes);
        if (id is null)
            return Scalar<long>(_dialect.InsertReturningId("hosts", "machine_key, machine_name, fqdn, os, ip_addresses, dns_suffixes, first_seen, last_seen",
                "@key, @name, @fqdn, @os, @ips, @suffixes, @seenAt, @seenAt"),
                new { key, name = h.MachineName, fqdn, os = h.OsDescription, ips, suffixes, seenAt });
        Exec("""
            UPDATE hosts SET fqdn = CASE WHEN @fqdn IS NULL AND fqdn LIKE '%.%' THEN fqdn ELSE @fqdn END, os = CASE WHEN @os IS NULL THEN os ELSE @os END,
                ip_addresses = @ips, dns_suffixes = @suffixes,
                first_seen = CASE WHEN first_seen > @seenAt THEN @seenAt ELSE first_seen END,
                last_seen = CASE WHEN last_seen < @seenAt THEN @seenAt ELSE last_seen END
            WHERE id = @id
            """, new { fqdn, os = h.OsDescription, ips, suffixes, seenAt, id });
        return id.Value;
    }

    // ---------------------------------------------------------------- status

    private (string Status, string? RotatedAt) StatusOf(long credId)
    {
        var row = QueryFirstOrDefault<(string Status, string? RotatedAt)?>("SELECT status, rotated_at FROM credentials WHERE id = @credId", new { credId });
        return row ?? throw new KeyNotFoundException($"No credential with id {credId}.");
    }

    /// <summary>
    /// Sets the status of credentials. By default a linked group moves together, except that marking an old value rotated
    /// leaves the group's current value alone. Returns the ids changed.
    /// </summary>
    public IReadOnlyList<long> SetStatus(IEnumerable<long> credentialIds, string status, string? note, bool applyToLinkedGroup = true)
    {
        status = CredentialStatus.Normalize(status);
        var ids = new SortedSet<long>();
        foreach (var id in credentialIds)
        {
            StatusOf(id);
            ids.Add(id);
            if (!applyToLinkedGroup) continue;
            var group = Scalar<long?>("SELECT group_id FROM credentials WHERE id = @id", new { id });
            if (group is not null)
                foreach (var m in Query<long>("SELECT id FROM credentials WHERE group_id = @group", new { group }))
                    if (status != CredentialStatus.Rotated || StatusOf(m).Status != CredentialStatus.Current) ids.Add(m);
        }

        using var scope = Begin();
        var now = Now();
        foreach (var id in ids) SetStatusCore(id, status, note, now);
        scope.Commit();
        return ids.ToList();
    }

    private void SetStatusCore(long id, string status, string? note, string now)
    {
        var (old, _) = StatusOf(id);
        if (status == CredentialStatus.Rotated)
            Exec("UPDATE credentials SET status = @status, status_note = @note, rotated_at = @now WHERE id = @id", new { status, note, now, id });
        else
            Exec("UPDATE credentials SET status = @status, status_note = @note WHERE id = @id", new { status, note, id });
        AddHistory(id, old, status, note, now);
    }

    /// <summary>What the present <see cref="Ingest"/> did, for the log.</summary>
    private readonly List<StatusChange> _changes = [];

    /// <summary>What credentials are called, for the log: the setting and where it leads, never the value. Unknown numbers are left out.</summary>
    public IReadOnlyDictionary<long, string> CredentialNames(IEnumerable<long> ids)
    {
        var names = new Dictionary<long, string>();
        foreach (var id in ids.Distinct())
            if (Scalar<string>("SELECT display_name FROM credentials WHERE id = @id", new { id }) is { } name) names[id] = name;
        return names;
    }

    private void AddHistory(long credentialId, string? oldStatus, string newStatus, string? note, string now)
    {
        _changes.Add(new(credentialId, oldStatus, newStatus));
        Exec("INSERT INTO status_history (credential_id, old_status, new_status, note, changed_at) VALUES (@credentialId, @oldStatus, @newStatus, @note, @now)",
            new { credentialId, oldStatus, newStatus, note, now });
    }

    // ---------------------------------------------------------------- queries

    private sealed class CredentialDb
    {
        public long Id { get; set; }
        public string Kind { get; set; } = "";
        public string Name { get; set; } = "";
        public string DisplayName { get; set; } = "";
        public string Masked { get; set; } = "";
        public string? SecretValue { get; set; }
        public string Fingerprint { get; set; } = "";
        public string ValueFingerprint { get; set; } = "";
        public string? Service { get; set; }
        public string? EndpointHost { get; set; }
        public long? EndpointPort { get; set; }
        public string? EndpointInstance { get; set; }
        public string? EndpointLogin { get; set; }
        public string Status { get; set; } = "";
        public string? StatusNote { get; set; }
        public string? RotatedAt { get; set; }
        public long? GroupId { get; set; }
        public string Confidence { get; set; } = "";
        public string FirstSeen { get; set; } = "";
        public string LastSeen { get; set; } = "";
    }

    public IReadOnlyList<CredentialRow> ListCredentials(CredentialFilter? filter = null)
    {
        UseCurrentProject();
        filter ??= new CredentialFilter();
        var where = new List<string>();
        var p = new DynamicParameters();
        if (filter.Status is not null) { where.Add("c.status = @status"); p.Add("status", CredentialStatus.Normalize(filter.Status)); }
        if (filter.Kind is not null)
        {
            var kind = Enum.TryParse<CredentialKind>(filter.Kind, ignoreCase: true, out var k) ? k.ToString() : filter.Kind;
            where.Add("c.kind = @kind"); p.Add("kind", kind);
        }
        // Asked for by status or group, they are what somebody wants to see.
        if (!filter.Replacements && filter.GroupId is null && filter.Status?.Trim().ToLowerInvariant() != CredentialStatus.Current) where.Add($"NOT {IsReplacement}");
        if (filter.GroupId is not null) { where.Add("c.group_id = @group"); p.Add("group", filter.GroupId); }
        if (filter.Host is not null)
        {
            where.Add("EXISTS (SELECT 1 FROM findings f2 JOIN hosts h2 ON h2.id = f2.host_id WHERE f2.credential_id = c.id AND h2.machine_key = @host)");
            p.Add("host", filter.Host.ToLowerInvariant());
        }
        if (filter.Search is not null)
        {
            where.Add("(LOWER(c.display_name) LIKE @q OR LOWER(c.name) LIKE @q OR LOWER(c.endpoint_host) LIKE @q OR LOWER(c.endpoint_login) LIKE @q)");
            p.Add("q", $"%{filter.Search.ToLowerInvariant()}%");
        }

        var rows = Query<CredentialDb>($"""
            SELECT c.id, c.kind, c.name, c.display_name, c.masked, c.secret_value, c.fingerprint, c.value_fingerprint, c.service, c.endpoint_host,
                   c.endpoint_port, c.endpoint_instance, c.endpoint_login, c.status, c.status_note, c.rotated_at, c.group_id, c.confidence,
                   c.first_seen, c.last_seen
            FROM credentials c
            {(where.Count > 0 ? "WHERE " + string.Join(" AND ", where) : "")}
            ORDER BY CASE WHEN c.group_id IS NULL THEN 1 ELSE 0 END, c.group_id, c.id
            """, p).ToList();

        // Occurrence and host counts, gathered in one portable query and combined here (no engine-specific string aggregation).
        var seen = Query<(long CredentialId, string MachineName)>(
                "SELECT f.credential_id, h.machine_name FROM findings f JOIN hosts h ON h.id = f.host_id")
            .GroupBy(x => x.CredentialId)
            .ToDictionary(g => g.Key, g => (Count: g.Count(), Hosts: g.Select(x => x.MachineName).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x).ToList()));

        return rows.Select(r =>
        {
            seen.TryGetValue(r.Id, out var s);
            return new CredentialRow
            {
                Id = r.Id, Kind = r.Kind, Name = r.Name, DisplayName = r.DisplayName, Masked = r.Masked,
                SecretValue = _vault.DecryptValue(r.SecretValue, r.Fingerprint), Service = r.Service, EndpointHost = r.EndpointHost,
                EndpointPort = (int?)r.EndpointPort, EndpointInstance = r.EndpointInstance, EndpointLogin = r.EndpointLogin, Status = r.Status,
                StatusNote = r.StatusNote, RotatedAt = r.RotatedAt, GroupId = r.GroupId, Confidence = r.Confidence, FirstSeen = r.FirstSeen,
                LastSeen = r.LastSeen, Occurrences = s.Count, HostCount = s.Hosts?.Count ?? 0, Hosts = s.Hosts is null ? "" : string.Join(",", s.Hosts),
                ValueFingerprint = r.ValueFingerprint,
            };
        }).ToList();
    }

    public CredentialRow GetCredential(long id) =>
        ListCredentials(new() { Replacements = true }).FirstOrDefault(c => c.Id == id) ?? throw new KeyNotFoundException($"No credential with id {id}.");

    public IReadOnlyList<FindingRow> FindingsFor(long credentialId) =>
        Query<(long Id, string Host, string FilePath, string Location, string Name, string Analyzer, string Kind, string Metadata, string? Note,
                string? LinkedFrom, string GatheredAt, string BundleId, string? FileChanged)>("""
            SELECT f.id, h.machine_name, f.file_path, f.location, f.name, f.analyzer, f.kind, f.metadata, f.note, f.linked_from, f.gathered_at, f.bundle_id,
                (SELECT MAX(s.last_write) FROM files s WHERE s.bundle_id = f.bundle_id AND s.path = f.file_path)
            FROM findings f JOIN hosts h ON h.id = f.host_id WHERE f.credential_id = @credentialId ORDER BY f.gathered_at, h.machine_name, f.id
            """, new { credentialId })
            .Select(x => new FindingRow(x.Id, x.Host, x.FilePath, x.Location, x.Name, x.Analyzer, x.Kind, x.Metadata, x.Note, x.LinkedFrom, x.GatheredAt, x.BundleId) { FileChanged = x.FileChanged })
            .ToList();

    public IReadOnlyList<HistoryRow> HistoryFor(long credentialId) =>
        Query<(string? OldStatus, string NewStatus, string? Note, string ChangedAt)>(
                "SELECT old_status, new_status, note, changed_at FROM status_history WHERE credential_id = @credentialId ORDER BY id", new { credentialId })
            .Select(x => new HistoryRow(x.OldStatus, x.NewStatus, x.Note, x.ChangedAt)).ToList();

    public IReadOnlyList<HostRow> ListHosts()
    {
        var bundles = Query<long>("SELECT host_id FROM bundles").GroupBy(x => x).ToDictionary(g => g.Key, g => g.Count());
        var creds = Query<(long HostId, long CredentialId)>("SELECT host_id, credential_id FROM findings")
            .GroupBy(x => x.HostId).ToDictionary(g => g.Key, g => g.Select(x => x.CredentialId).Distinct().Count());
        var farms = Farms().SelectMany(f => f.Hosts.Select(h => (Host: h, f.Name))).DistinctBy(x => x.Host.ToLowerInvariant()).ToDictionary(x => x.Host, x => x.Name, StringComparer.OrdinalIgnoreCase);
        return Query<(long Id, string MachineName, string? Fqdn, string? Os, string IpAddresses, string DnsSuffixes, string FirstSeen, string LastSeen)>(
                "SELECT id, machine_name, fqdn, os, ip_addresses, dns_suffixes, first_seen, last_seen FROM hosts ORDER BY machine_key")
            .Select(h => new HostRow(h.Id, h.MachineName, h.Fqdn, h.Os, h.IpAddresses, h.DnsSuffixes, h.FirstSeen, h.LastSeen,
                bundles.GetValueOrDefault(h.Id), creds.GetValueOrDefault(h.Id), farms.GetValueOrDefault(h.MachineName)))
            .ToList();
    }

    /// <summary>Bundles gathered from a machine, newest first, with their metadata JSON.</summary>
    public IReadOnlyList<(string BundleId, string GatheredAt, string? SourceFile, string? Metadata)> BundlesFor(string machineName) =>
        Query<(string BundleId, string GatheredAt, string? SourceFile, string? Metadata)>(
            "SELECT b.id, b.gathered_at, b.source_file, b.metadata FROM bundles b JOIN hosts h ON h.id = b.host_id WHERE h.machine_key = @key ORDER BY b.gathered_at DESC",
            new { key = machineName.ToLowerInvariant() }).ToList();

    public (int Credentials, int NeedsRotation, int Rotated, int Hosts, int Bundles, int Groups) Summary() =>
    (
        (int)Scalar<long>($"SELECT count(*) FROM credentials c WHERE NOT {IsReplacement}"),
        (int)Scalar<long>("SELECT count(*) FROM credentials WHERE status IN ('needs_rotation','in_progress')"),
        (int)Scalar<long>($"SELECT count(*) FROM credentials c WHERE status = 'rotated' AND NOT {IsReplacement}"),
        (int)Scalar<long>("SELECT count(*) FROM hosts"),
        (int)Scalar<long>("SELECT count(*) FROM bundles"),
        ListGroups().Count
    );

    // ---------------------------------------------------------------- Dapper helpers

    private static string Now() => Iso(DateTimeOffset.UtcNow);
    private static string Iso(DateTimeOffset t) => t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'");

    private sealed class TxScope(CredentialStore store, DbTransaction? tx) : IDisposable
    {
        public void Commit()
        {
            if (tx is null) return;
            tx.Commit();
            store._tx = null;
        }

        public void Dispose()
        {
            if (tx is null) return;
            if (store._tx == tx) { tx.Rollback(); store._tx = null; }
            tx.Dispose();
        }
    }

    /// <summary>Starts a transaction unless one is already open (nested calls join the outer one).</summary>
    /// <param name="exclusive">For replacing or exporting the whole project: waits for every other writer, and they wait for this one.</param>
    private TxScope Begin(bool exclusive = false)
    {
        if (_tx is not null) return new TxScope(this, null);
        _tx = _conn.BeginTransaction(IsolationLevel.ReadCommitted);
        var scope = new TxScope(this, _tx);
        try
        {
            _dialect.LockProject(_conn, _tx, exclusive); // before looking which project it is, so nobody writes with the key of one that was just replaced
            UseCurrentProject();
        }
        catch { scope.Dispose(); throw; }
        return scope;
    }

    private int Exec(string sql, object? param = null)
    {
        using var scope = Begin(); // the caller's, or one for just this statement
        using var _ = Spans.Statement(sql);
        var rows = _conn.Execute(sql, param, _tx);
        scope.Commit();
        return rows;
    }

    private IEnumerable<T> Query<T>(string sql, object? param = null) { using var _ = Spans.Statement(sql); return _conn.Query<T>(sql, param, _tx); }
    private T? QueryFirstOrDefault<T>(string sql, object? param = null) { using var _ = Spans.Statement(sql); return _conn.QueryFirstOrDefault<T>(sql, param, _tx); }

    private T Scalar<T>(string sql, object? param = null)
    {
        using var span = Spans.Statement(sql);
        var v = _conn.ExecuteScalar(sql, param, _tx);
        if (v is null || v is DBNull) return default!;
        var target = Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T);
        return (T)Convert.ChangeType(v, target, System.Globalization.CultureInfo.InvariantCulture);
    }
}
