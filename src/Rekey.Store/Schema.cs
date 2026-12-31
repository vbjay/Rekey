namespace Rekey.Store;

/// <summary>Portable schema. Column types come from the dialect; nothing engine-specific beyond that.</summary>
internal static class Schema
{
    public const int Version = 5;

    public static IEnumerable<string> Statements(IStoreDialect d)
    {
        string ID = d.IdColumn, K = d.KeyText, T = d.LongText, B = d.BigInt;
        return
        [
            $"CREATE TABLE meta (name {K} PRIMARY KEY, value {T} NOT NULL)",
            $"""
             CREATE TABLE hosts (
                 id {ID}, machine_key {K} NOT NULL UNIQUE, machine_name {T} NOT NULL, fqdn {T}, os {T},
                 ip_addresses {T} NOT NULL, dns_suffixes {T} NOT NULL, first_seen {K} NOT NULL, last_seen {K} NOT NULL)
             """,
            $"""
             CREATE TABLE bundles (
                 id {K} PRIMARY KEY, host_id {B} NOT NULL REFERENCES hosts(id), gathered_at {K} NOT NULL, ingested_at {K} NOT NULL,
                 source_file {T}, source_sha256 {K}, gatherer_version {T}, gathered_by {T}, roots {T}, metadata {T},
                 file_count {B} NOT NULL, finding_count {B} NOT NULL, error_count {B} NOT NULL)
             """,
            $"""
             CREATE TABLE files (
                 id {ID}, bundle_id {K} NOT NULL REFERENCES bundles(id), host_id {B} NOT NULL REFERENCES hosts(id), path {T} NOT NULL,
                 analyzer {T} NOT NULL, size {B}, last_write {K}, finding_count {B} NOT NULL)
             """,
            $"CREATE TABLE gather_errors (id {ID}, bundle_id {K} NOT NULL REFERENCES bundles(id), path {T}, message {T})",
            $"CREATE TABLE link_groups (id {ID}, label {T}, created_at {K} NOT NULL)",
            $"""
             CREATE TABLE credentials (
                 id {ID}, fingerprint {K} NOT NULL UNIQUE, value_fingerprint {K} NOT NULL, kind {K} NOT NULL, name {T} NOT NULL,
                 display_name {T} NOT NULL, scope {T} NOT NULL, secret_hash {T}, masked {T} NOT NULL, service {K},
                 endpoint_host {K}, endpoint_port {B}, endpoint_instance {K}, endpoint_login {K}, endpoint_is_local {B} NOT NULL,
                 confidence {K} NOT NULL, status {K} NOT NULL, status_note {T}, rotated_at {K},
                 group_id {B} REFERENCES link_groups(id), first_seen {K} NOT NULL, last_seen {K} NOT NULL)
             """,
            "CREATE INDEX ix_credentials_value_fp ON credentials(value_fingerprint)",
            "CREATE INDEX ix_credentials_group ON credentials(group_id)",
            $"""
             CREATE TABLE findings (
                 id {ID}, credential_id {B} NOT NULL REFERENCES credentials(id), bundle_id {K} NOT NULL REFERENCES bundles(id),
                 host_id {B} NOT NULL REFERENCES hosts(id), file_path {T} NOT NULL, location {T} NOT NULL, name {T} NOT NULL,
                 analyzer {T} NOT NULL, kind {K} NOT NULL, metadata {T} NOT NULL, note {T}, linked_from {T}, gathered_at {K} NOT NULL)
             """,
            "CREATE INDEX ix_findings_credential ON findings(credential_id)",
            "CREATE INDEX ix_findings_bundle ON findings(bundle_id)",
            $"""
             CREATE TABLE credential_links (
                 id {ID}, group_id {B} NOT NULL REFERENCES link_groups(id), credential_id {B} NOT NULL REFERENCES credentials(id),
                 method {K} NOT NULL, reason {T}, created_at {K} NOT NULL)
             """,
            $"""
             CREATE TABLE status_history (
                 id {ID}, credential_id {B} NOT NULL REFERENCES credentials(id), old_status {K}, new_status {K} NOT NULL,
                 note {T}, changed_at {K} NOT NULL)
             """,
            $"""
             CREATE TABLE dns_resolutions (
                 id {ID}, name {K} NOT NULL, address {K}, error {T}, source {K} NOT NULL,
                 host_id {B} REFERENCES hosts(id), bundle_id {K} REFERENCES bundles(id), resolved_at {K} NOT NULL)
             """,
            "CREATE INDEX ix_dns_name ON dns_resolutions(name)",
            $"""
             CREATE TABLE vault_links (
                 id {ID}, credential_id {B} NOT NULL UNIQUE REFERENCES credentials(id), service {K} NOT NULL, place {K} NOT NULL, account {K}, item {T} NOT NULL,
                 version {T}, changed_at {K}, checked_at {K} NOT NULL, first_version {T}, first_changed_at {K})
             """,
            $"CREATE TABLE dns_suffixes (suffix {K} PRIMARY KEY, added_at {K} NOT NULL)",
        ];
    }
}
