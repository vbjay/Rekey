using Rekey.Core.Bundles;
using Rekey.Core.Logging;
using System.Data;
using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rekey.Core.Detection;
using Rekey.Core.Models;
using Dapper;

namespace Rekey.Store;

/// <summary>
/// The findings database, reached through Dapper so the same code runs on SQLite (SQLCipher), SQL Server and PostgreSQL.
/// Credentials are de-duplicated by an HMAC fingerprint; the hashes of secrets are encrypted in the app (see <see cref="KeyVault"/>).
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
                if (!createIfMissing) throw new InvalidDataException("The database has no credential schema. Run 'rekey init' first.");
                using var tx = conn.BeginTransaction();
                foreach (var stmt in Schema.Statements(dialect)) conn.Execute(stmt, transaction: tx);
                var (vault, wrapped) = KeyVault.Create(key);
                SaveWrapped(conn, tx, wrapped, insert: true);
                conn.Execute("INSERT INTO meta (name, value) VALUES ('schema_version', @v), ('created_at', @t)",
                    new { v = Schema.Version.ToString(), t = Now() }, tx);
                tx.Commit();
                return new CredentialStore(conn, dialect, vault, Describe(provider, target), key);
            }

            var version = conn.QueryFirstOrDefault<string>("SELECT value FROM meta WHERE name = 'schema_version'");
            if (version != Schema.Version.ToString())
                throw new InvalidOperationException($"This database was made by a different version of rekey (format {version}, this one uses {Schema.Version}). Start over with a new one.");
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
    public void ResetDbKey(string currentKey, string newKey)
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

    /// <summary>Identity of a credential: scope (service/host/port/login) + the secret's hash. Equal passwords for different logins stay separate.</summary>
    public string Fingerprint(string scope, string? hash) => Hmac($"c\0{scope}\0{hash}");

    /// <summary>The hash only: finds the same secret reused across different credentials.</summary>
    public string ValueFingerprint(string? hash) => Hmac($"v\0{hash}");

    private string Hmac(string s) => Convert.ToHexString(HMACSHA256.HashData(_vault.Pepper, Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    // ---------------------------------------------------------------- ingest

    /// <summary>
    /// Loads one gatherer bundle. Ingesting the same bundle twice is a no-op.
    /// A credential marked rotated that shows up in a bundle gathered after the rotation goes back to needs_rotation.
    /// A place whose value changed since an earlier gather marks the old value rotated (see DetectRotations).
    /// Each part is stored as it comes. When reading fails, even at the very end, nothing of it stays.
    /// </summary>
    /// <param name="bundle">Everything but the lists, which come from <paramref name="parts"/>.</param>
    public IngestResult Ingest(GatherBundle bundle, IEnumerable<BundlePart> parts, string? sourceFile, string? sourceSha256) =>
        Spans.Run("store bundle", span =>
        {
            span.With("BundleId", bundle.BundleId).With("Host", bundle.Host.MachineName);
            var r = IngestCore(bundle, parts, sourceFile, sourceSha256);
            span.With("AlreadyIngested", r.AlreadyIngested).With("Findings", r.Findings).With("NewCredentials", r.NewCredentials)
                .With("Rotated", r.Rotated).With("PartlyRotated", r.PartlyRotated).With("Reappeared", r.Reappeared);
            return r;
        });

    /// <summary>The part of a bundle's metadata that the intake writes.</summary>
    public const string IntakeSection = "intake";

    private IngestResult IngestCore(GatherBundle bundle, IEnumerable<BundlePart> parts, string? sourceFile, string? sourceSha256)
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
        var machineKeys = false;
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
        if (machineKeys) Spans.Run("link machine keys", _ => { LinkMachineKeys(); return true; });
        ApplyVerdicts();
        scope.Commit();
        created.ExceptWith(replacements);
        _changes.RemoveAll(c => replacements.Contains(c.CredentialId));
        return new IngestResult(bundle.BundleId, bundle.Host.MachineName, false, findings, created.Count, reappeared, (int)errors, rotated, partly) { Changes = [.. _changes] };

        void AddFile(ScannedFile f) =>
            Exec("INSERT INTO files (bundle_id, host_id, path, analyzer, size, last_write, finding_count) VALUES (@bundleId, @hostId, @p, @a, @s, @w, @n)",
                new { bundleId, hostId, p = f.Path, a = f.Analyzer, s = f.Size, w = Iso(f.LastWriteUtc), n = (long)f.FindingCount });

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
            machineKeys |= f.Kind is CredentialKind.MachineKeyValidationKey or CredentialKind.MachineKeyDecryptionKey;
            var hash = f.Hash;
            if (hash is not null) CheckSalt(hash);
            // A vault that several computers use is one place.
            var fingerprint = f.Kind == CredentialKind.VaultReference ? Fingerprint(f.Scope, null) : hash is null
                ? Fingerprint($"novalue|{bundle.Host.MachineName}|{PathKey.Of(f.FilePath)}|{f.Location}", null)
                : Fingerprint(MachineKeyKinds.Contains(f.Kind.ToString()) ? MachineKeyIdentity(bundle.Host.MachineName, f.Name, f.FilePath) : f.Scope.Length > 0 ? f.Scope : SettingIdentity.Key(f.Name, f.Location, f.FilePath), hash);
            var credId = Scalar<long?>("SELECT id FROM credentials WHERE fingerprint = @fingerprint", new { fingerprint });
            if (credId is null)
            {
                var e = f.Endpoint;
                credId = Scalar<long>(_dialect.InsertReturningId("credentials",
                    "fingerprint, value_fingerprint, kind, name, display_name, scope, secret_hash, masked, service, endpoint_host, endpoint_port, " +
                    "endpoint_instance, endpoint_login, endpoint_is_local, confidence, status, first_seen, last_seen",
                    "@fingerprint, @vf, @kind, @name, @display, @scope, @secret, @masked, @service, @host, @port, @instance, @login, @local, @confidence, " +
                    "'needs_rotation', @gatheredAt, @gatheredAt"),
                    new
                    {
                        fingerprint, vf = ValueFingerprint(hash), kind = f.Kind.ToString(), name = f.Name, display = DisplayName(f), scope = f.Scope,
                        secret = _vault.EncryptValue(hash, fingerprint), masked = SecretHeuristics.Mask(f.Length),
                        service = e?.Service, host = e?.Host, port = (long?)e?.EffectivePort, instance = e?.Instance, login = e?.Login,
                        local = e?.IsLocal == true ? 1L : 0L, confidence = f.Confidence.ToString(), gatheredAt,
                    });
                AddHistory(credId.Value, null, CredentialStatus.NeedsRotation, $"{FirstSeenOn}{bundle.Host.MachineName} in {f.FilePath}", now);
                created.Add(credId.Value);
            }
            else
            {
                var (status, rotatedAt) = StatusOf(credId.Value);
                // That a file still names a place in a vault says nothing about the secret there.
                if (f.Kind != CredentialKind.VaultReference && status == CredentialStatus.Rotated && rotatedAt is not null && string.CompareOrdinal(gatheredAt, rotatedAt) > 0)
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
                // Found in a better place than before: then it is certain, whatever a note says.
                if (f.Confidence > Confidence.Low)
                    Exec("UPDATE credentials SET confidence = @c WHERE id = @credId AND (confidence = 'Low' OR confidence = 'Medium' AND @c = 'High')", new { c = f.Confidence.ToString(), credId });
                // Named by the last part of its key only, before the full key was recorded.
                if (f.Name.Contains(':') && Scalar<string>("SELECT name FROM credentials WHERE id = @credId", new { credId }) is { } shortName && f.Name.EndsWith(":" + shortName, StringComparison.Ordinal))
                    Exec("UPDATE credentials SET name = @name, display_name = @display WHERE id = @credId", new { name = f.Name, display = DisplayName(f), credId });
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

    private const string SaltKey = "secret_salt";

    /// <summary>Hashes made with another salt can't be compared: every secret would look changed, and be marked rotated.</summary>
    private void CheckSalt(string hash)
    {
        var salt = SecretHash.PrefixOf(hash);
        var before = Meta(SaltKey);
        if (before is null) SetMeta(SaltKey, salt);
        else if (before != salt) throw new InvalidDataException("This project's findings were gathered for another key pair, or with another version's hashes, so this bundle can't be compared with them. Start a new project for it, or import the project where it belongs.");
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
        if (status == CredentialStatus.NotExposed) throw new ArgumentException($"{CredentialStatus.NotExposed} follows from the hosts: mark those as not compromised. To leave this one as it is anyway, use {CredentialStatus.AcceptedRisk}.");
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
        public string? SecretHash { get; set; }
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
        if (filter.Confidence is not null)
        {
            var least = Enum.TryParse<Confidence>(filter.Confidence, ignoreCase: true, out var x) && Enum.IsDefined(x) ? x : throw new ArgumentException($"'{Core.PlainText.OneLine(filter.Confidence)}' is not Low, Medium or High.");
            where.Add("c.confidence IN @confidences"); p.Add("confidences", Enum.GetValues<Confidence>().Where(v => v >= least).Select(v => v.ToString()).ToArray());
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
            SELECT c.id, c.kind, c.name, c.display_name, c.masked, c.secret_hash, c.fingerprint, c.value_fingerprint, c.service, c.endpoint_host,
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
                SecretHash = _vault.DecryptValue(r.SecretHash, r.Fingerprint), Service = r.Service, EndpointHost = r.EndpointHost,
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
        var verdicts = Verdicts();
        return Query<(long Id, string MachineName, string? Fqdn, string? Os, string IpAddresses, string DnsSuffixes, string FirstSeen, string LastSeen)>(
                "SELECT id, machine_name, fqdn, os, ip_addresses, dns_suffixes, first_seen, last_seen FROM hosts ORDER BY machine_key")
            .Select(h => new HostRow(h.Id, h.MachineName, h.Fqdn, h.Os, h.IpAddresses, h.DnsSuffixes, h.FirstSeen, h.LastSeen,
                bundles.GetValueOrDefault(h.Id), creds.GetValueOrDefault(h.Id), farms.GetValueOrDefault(h.MachineName), verdicts.GetValueOrDefault(h.MachineName)?.State))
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
