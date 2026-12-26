# Credential remediation tool (.NET 10)

Designed by [Jay Asbury](https://github.com/vbjay) with [Claude](https://claude.com/claude-code).

Finds every credential on a compromised system that needs rotating, and tracks each one until it is rotated.

| Program | Runs on | Does |
| --- | --- | --- |
| `credgather` | Each machine under investigation | Scans config files, extracts connection strings, API keys, passwords and `machineKey` values, resolves the server names it found with that machine's DNS, and writes one **encrypted** `.credbundle` (plus a `.sha256`). |
| `credrem` | The analyst workstation (or the Docker intake) | Decrypts bundles, stores findings in an encrypted database (SQLite/SQLCipher, PostgreSQL or SQL Server), de-duplicates across machines, links findings that are the same login, tracks rotation status. |

Both programs parse arguments with **System.CommandLine** (`--help` on any command).

## Quick start (command line)

```sh
dotnet build -c Release
dotnet test

# 1. On your workstation: key pair. Keep credrem.key.pem here; copy credrem.pub.pem to the targets.
credrem keygen --out keys            # prompts for a private key password; prints the key id

# 2. On each target (Windows: the single-file exe from scripts/publish.ps1)
credgather --public-key credrem.pub.pem --key-id <key id from step 1> [--root D:\Sites] [--dns-suffix corp.example.com]
#   or, with an intake running: credgather --config gatherer.json   (see "Deploying the intake")
#   No --root on Windows = inetpub, IIS config, .NET Framework config and every IIS site path from applicationHost.config.
#   Writes bundles/credgather-<MACHINE>-<time>.credbundle and .credbundle.sha256 under the current folder (--out to change)

# 3. Back on the workstation
export CREDREM_DB_KEY=...            # or --db-key-file, or you are prompted
credrem init   --db findings.db
credrem ingest --db findings.db --private-key keys/credrem.key.pem bundles/   # verifies .sha256 sidecars, counts possible links
credrem list   --db findings.db --status needs_rotation
credrem show   --db findings.db 12
credrem mark   --db findings.db 12 --status rotated --note "CHG-1234"         # linked group moves together
credrem export --db findings.db --out rotation.csv                            # masked unless --show-secrets
credrem export --db findings.db --format markdown --out report.md             # full Markdown report, always masked
credrem host-info --db findings.db WEB01                                      # OS, network, gatherer arguments
```

Other databases: add `--provider Postgres` or `--provider SqlServer` and give `--db` a connection string,
or better `--db env:VAR` / `--db file:/path` so the server password stays off the command line. The schema is created on first use.

## Deploying the intake (setup tooling)

`credrem setup` builds a whole deployment folder: it asks which database to use (or take `--provider`), then creates
random secrets, the bundle key pair, a self-signed TLS certificate for the intake, `config/intake.json`, an empty
upload-token list, `docker-compose.yml` and `.env`.

```sh
# With Docker only (runs setup from the image as you):
scripts/setup.sh /opt/credrem --provider Postgres --public-host intake.example.com --dns-suffix corp.example.com
cd /opt/credrem && docker compose up -d          # PostgreSQL (healthy) -> intake on https://:8443

# Or with the .NET SDK:
credrem setup --dir /opt/credrem --provider Sqlite --public-host intake.example.com
credrem setup --dir C:\credrem --mode local ...  # no Docker: then 'credrem serve --config C:\credrem\config\intake.json'
```

| Choice | What runs |
| --- | --- |
| `Sqlite` | One SQLCipher file in `./data`. Simplest. |
| `Postgres` | A PostgreSQL container on an internal-only network (compose profile `postgres`, volume `credrem_pgdata`). |
| `SqlServer` | Your existing SQL Server; give `--sqlserver-connection-file`. |

The intake (`credrem serve`) is an HTTPS upload endpoint plus the inbox watcher. Uploads are written to `./inbox`, then
decrypted and ingested; files move to `inbox/processed` or `inbox/failed`. The HTTP side never opens the
database or the private key. Bundles copied into `./inbox` by hand are ingested the same way.

### Without Docker

Docker is optional everywhere. `scripts/publish.ps1` (or `.sh`) builds self-contained single-file `credgather` and
`credrem` for Windows, Linux or macOS, so neither machine needs .NET installed.

```sh
credrem setup --dir C:\credrem --mode local --provider Sqlite --public-host intake.example.com
#   Postgres/SqlServer you already run: --provider Postgres --postgres-connection-file pg.txt (or --sqlserver-connection-file)
credrem serve --config C:\credrem\config\intake.json         # runs while it is open
```

While running, `credrem serve` prints how gatherers connect: this machine's addresses with the port, the certificate
names and SHA-256 fingerprint, the bundle key id, and the `gatherer-config` / `credgather` commands to use.

The images stay useful piecemeal: run only PostgreSQL in Docker, or only the gatherer image on a Linux host, against a
non-Docker intake.

### Gatherer configs

```sh
scripts/credrem.sh gatherer-config --name site-a --url https://intake.example.com:8443   # or: credrem gatherer-config --dir . ...
# -> gatherers/site-a.json : public key + key id, intake URL, intake certificate SHA-256 (pinned), upload-only token, DNS suffixes
scripts/credrem.sh token list                                # or: credrem token list --dir C:\credrem
scripts/credrem.sh token revoke site-a
```

On a target: `credgather --config site-a.json` scans, encrypts, uploads, and keeps the local copy unless
`--delete-after-upload`. If the upload fails the bundle stays on disk (exit code 4) for carrying by hand.
`--offline` makes a config with only the public key.

With Docker on a Linux target:

```sh
GATHER_CONFIG=./gatherers/site-a.json SCAN_PATH=/var/www GATHER_HOST=$(hostname) docker compose --profile gather run --rm gatherer
```

IIS servers are Windows: use the single-file `credgather.exe` (`scripts/publish.ps1`) with the same `--config`.

### Keeping keys safe across `docker compose down`

Nothing that matters lives only inside Docker: `./keys`, `./secrets`, `./tls`, `./config` and `./data` are host folders,
and PostgreSQL uses the external volume `credrem_pgdata`, so `docker compose down` (even `-v`) loses none of them.
**Back up `./secrets` and `./keys` off the machine.** Without `db_key`, `key_password` and the private key nothing can be decrypted.
`setup --force` regenerates the certificate and compose file but never `db_key`, `key_password` or the key pair.

Behind a TLS-inspecting proxy, build images with `docker build --secret id=extra_ca,src=proxy-ca.crt ...`.

## Linking findings that are the same account

Each credential is identified by service + host + port/instance + login + secret, so `orders_app @ 10.20.30.40,1433` and
`orders_app @ somesql.corp.example.com` start as two rows. Linking groups them; marking one rotated marks the group.

* `credrem link-dns` links rows that reach the same login on the same server, using: lookups the gatherer made on each host
  (that host's view of DNS), each host's DNS search suffixes, saved suffixes (`credrem dns-suffix add corp.example.com`),
  manual aliases (`credrem alias add somesql.corp.example.com 10.20.30.40`, or name to name), the gathered machines' own
  names and IPs (for `.`, `(local)`, `localhost`), and with `--live` lookups from your workstation. `--dry-run` shows the plan.
* `credrem link-secret` links rows with the same secret **and** the same login, server or setting name (`Stripe:ApiKey` in JSON and `Stripe--ApiKey` in Key Vault are the same name).
  An equal value alone is never enough: it is reported as possible reuse, here and in the viewers' details panel, for you to judge. Different logins are never linked. Common names such as `ApiKey` or `Password` don't count as a match.
* Ingest follows the same rule: findings with no login or server are one credential only when the value and setting name match (and the file, for common names). A database from an older version is split up this way as machines are gathered again; links already made stay until you unlink them.
* `credrem link 3 14 --note "same service account"` / `credrem unlink 3` / `credrem groups`.
* `ingest` and the intake only count possible links after loading bundles; you approve them in the viewers' DNS and linking panel (or run the commands above). To link without asking, use `ingest --auto-link` or `"autoLink": true` in intake.json.

Ports: a missing port means the service default (1433 for SQL Server). Named instances match by instance name, not port.

## Azure Key Vault

`credgather` can read Key Vault secrets through the Azure CLI, using the sign-in `az` already has (`az login`, a service principal or a managed identity). It never handles Azure credentials itself.

```sh
az login
credgather --config gatherer.json --key-vault myvault --key-vault othervault    # or --public-key ...
credgather --config gatherer.json --all-key-vaults --azure-subscription "Production"
```

* With `--key-vault` or `--all-key-vaults` and no `--root`, only the vaults are read. Add `--root` to scan files in the same run.
* The account needs permission to list and get secrets. The current version of each enabled secret is read; disabled secrets and older versions are not. Each read shows up in the vault's own logs.
* Values go only into the encrypted bundle. A key found in a config file and in a vault is treated as one only when the setting name, login or server matches too.
* Exit code 5: `az` is not installed. 6: the bundle was written, but some vault or secret could not be read (the reasons are printed and stored).

## Detecting rotated secrets

Run the gatherer again and ingest the new bundle. Each place (file and setting, or vault secret) is compared with the previous gather of the same place:

| What the new gather shows | Old value | New value |
|---|---|---|
| New value, and the old one is found nowhere else | `rotated` | `current` |
| New value, but another place was last seen with the old one | `in_progress`, naming the hosts | `current` |
| A value already marked `rotated` is found again | `needs_rotation` | |

* The comparison happens at ingest. Gatherers leave no secrets or hashes behind on the target.
* A different server or login is a repointed setting, not a rotation. A setting that was deleted is not treated as rotated either.
* The details panel lists **Value changes**, and each status change is in the history. Statuses `false_positive` and `accepted_risk` are never overridden.
* A changed setting shows that the new value is deployed, not that the old one was disabled. Check that at the server or provider.

## Projects: new, export and import

The database holds one project at a time (an engagement, a client, a trial run): its findings, secrets, statuses, links, hosts and DNS settings. Use the **Project** section of the side panel in either viewer, or:

```sh
credrem project --db data/findings.db                          # what is open, and the exported projects
credrem project new --db data/findings.db --name "Contoso"     # saves the current one, then starts empty
credrem project export --db data/findings.db                   # one encrypted file in data/projects/
credrem project export --db data/findings.db --password        # same, with a password, for another computer or person
credrem project import --db data/findings.db Contoso-20260105-101500.credproj
```

* **Nothing is lost by default:** `new` and `import` first export the current project to `projects/` beside the database. If that fails, nothing is replaced. To skip it, untick the box (or `--discard-current`) and type DISCARD.
* **Who can open an export:** without a password, only a database with the same key (as it was at the time; `rekey` doesn't change old exports). With a password (12 characters or more), any credrem database.
* **An export holds the live secrets**, encrypted. Store it like the database, and delete it when it is no longer needed.
* **Not part of a project:** the database key, key pair, tokens, `config/` and bundle files (`bundles/`, `inbox/processed/`). Delete old bundle files yourself.
* **Intake:** uploads go into whichever project is open. A bundle already in `inbox/processed/` is refused as a duplicate even in a new project; move it back to `inbox/` to load it again.
* A new project keeps your DNS suffixes and aliases unless you untick it (`--clear-dns`). An imported one brings its own.
* PostgreSQL and SQL Server: `new --discard-current` works; for export and import use the server's own tools.

## Adding an analyzer
## Adding an analyzer

Create a public class with a parameterless constructor in `CredRemediation.Core` that implements `IFileAnalyzer`:

```csharp
public sealed class DotEnvAnalyzer : IFileAnalyzer
{
    public string Name => ".env";
    public bool CanAnalyze(string filePath) => Path.GetFileName(filePath).Equals(".env", StringComparison.OrdinalIgnoreCase);
    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx) =>
        ctx.Content.Split('\n').Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
           .SelectMany(p => FindingFactory.FromSetting(Name, ctx, p[0].Trim(), p[0].Trim(), p[1].Trim()));
}
```

`AnalyzerRegistry.CreateDefault()` discovers it automatically (`credgather --list-analyzers`). Use `FindingFactory` and
`SecretHeuristics` so connection-string parsing, endpoint extraction, placeholder skipping and masking stay consistent.
Throw `FormatException` for unparsable files: the gatherer records it and carries on.

Built in:

* `web.config`: web/app/machine/exe/dll `.config`, `applicationHost.config`; follows `configSource` and `appSettings file=` links.
* `appsettings.json`: `appsettings*.json` and user-secrets `secrets.json`.
* `user-secrets`: `.csproj`/`.vbproj`/`.fsproj`/`Directory.Build.props` with `<UserSecretsId>`. Reads that id's `secrets.json`
  in every user profile. Before analyzing, the gatherer runs `dotnet --list-sdks`; when an SDK is present it also uses
  `dotnet user-secrets list --id <id> --json` for the current user (by id, so no project code is evaluated).
  `--dotnet-user-secrets On|Off` overrides. On Windows the default scan also covers every profile's UserSecrets folder.

## Host metadata

Before scanning, metadata providers record facts about the machine and the run in the bundle: host name, FQDN, domain,
OS, architecture, uptime, time zone, user and elevation, every network interface (addresses and prefixes, MAC, gateways,
DNS servers, DNS suffix, DHCP, like `ipconfig /all`), the DNS search list, installed .NET SDKs, and the gatherer's version
and exact arguments. Environment variables are not collected (they often hold secrets).

```sh
credrem host-info --db findings.db WEB01          # newest bundle; --all for every bundle from that machine
```

Add a provider like an analyzer: a public class implementing `IMetadataProvider` (in `CredRemediation.Core/Metadata`)
is discovered automatically; its section appears under its `Name`.

## Viewing findings (web and desktop)

Two viewers share one service (`FindingsViewer`), so they behave the same: three tabs (Credentials, Groups, Hosts), a side panel with Project and DNS and linking (opening one closes the other, and clicking an open header closes it; « collapses the panel to a strip, » opens it), a details panel with where each credential was found, linked logins and status history, Reveal on click (logged, hides itself after a minute), set status for one, several or a whole linked group, link and unlink, DNS suffixes and aliases, and preview or apply linking.

The credentials list can be grouped by credential type, host it was found on, server it logs in to, or status; click a heading to collapse it. By host, a credential found on several machines is listed under each one, and it still counts once when you set a status or link.

Linked groups can be managed in both viewers:

* On the Credentials tab, pick two or more rows and **Link**; **Unlink** takes the picked rows out of their groups. Click a row's colored group number to pick every row in that group.
* Under **DNS and linking** in the side panel, preview matches by DNS or by same secret, check the ones you want, and **Apply checked**.
* On the Groups tab, name a group, merge several, set a status on all of a group, remove one credential, or dissolve the group.
* **Undo** steps back through the last 20 linking changes made since the viewer started (not status changes).
* Ingest never links on its own, unless automatic linking is turned on. With it on, a pair you unlink is linked again by the next ingest if it still matches.

```sh
credrem serve --config config/intake.json --gui            # web viewer (Blazor) in your browser
credrem serve --config config/intake.json --gui desktop    # desktop viewer (Avalonia), Windows, macOS or Linux
credrem serve --config config/intake.json --gui none       # intake only
credrem-desktop --config config/intake.json                # desktop viewer on its own (or --db/--provider/--db-key-file)
```

* The default comes from `"gui"` in intake.json (`none`, `web` or `desktop`); `--gui` overrides it. `--gui-port` (default 8444), `--gui-bind` (default 127.0.0.1) and `--no-browser` tune the web viewer. `--desktop-path` or `CREDREM_DESKTOP` points to credrem-desktop when it isn't next to credrem.
* The web viewer listens on 127.0.0.1 only, on its own port, separate from the intake port gatherers use. Every start prints a new link with a one-time access token; the browser swaps it for an HttpOnly, SameSite=Strict cookie. Other sites can't call it (Origin check, strict Content-Security-Policy, no framing). Binding anything other than loopback switches it to HTTPS with the intake certificate.
* In Docker the viewer runs inside the intake container and compose publishes it on the host's 127.0.0.1:8444 only. The link is in `docker compose logs intake`. Set `INTAKE_GUI=none` in `.env` to turn it off.

### Markdown

* **Show Markdown** on the details panel (both viewers) shows the credential as a formatted report; switch to **Markdown text** to see or select the source. It stays on as you pick other credentials.
* **Copy as Markdown** copies one credential.
* **Export Markdown report** (both viewers, or `credrem export --format markdown -o report.md`) writes every credential: summary, counts by status, a table of all credentials, linked groups, hosts, then each credential's details, where it was found and history.
* Secret values are always masked in Markdown, even with `--show-secrets`, and host-supplied text is escaped so it can't add links, images or HTML. A report is safe to attach to a ticket.

## Security summary

See the security plan document for detail.

* Uploads go over HTTPS to an intake whose certificate SHA-256 is pinned in the gatherer config, with an upload-only token (the intake stores only its hash; tokens are revocable). Rate-limited, size-limited, and bundles not encrypted to the intake's key are refused.
* Bundles are always encrypted to the analyst's RSA-4096 public key (AES-256-GCM, header authenticated). The gatherer has no plaintext mode and cannot decrypt its own output. `--key-id` stops a run if the public key file was swapped.
* Every bundle has a SHA-256 (printed and in a `.sha256` sidecar) that ingest verifies.
* Private key: PKCS#8, AES-256, PBKDF2-SHA256 600,000 rounds.
* Database: SQLite files are encrypted whole with SQLCipher. On every provider, secret values are additionally encrypted by credrem (AES-256-GCM, bound to the row) with a data key wrapped by a key derived from your database key, so server DBAs and database backups never see raw secrets. `credrem rekey` changes the key.
* Secrets are masked in output by default; `--no-store-values` keeps only fingerprints and masked previews.
* The viewers show masked values; revealing one is a click that is logged with the credential id (never the value). Text from hosts is rendered as plain text in both viewers.
* Config files are treated as hostile: no DTDs or external entities, size limits, errors recorded rather than fatal.

## Layout

```
src/CredRemediation.Core       models, analyzers, scanner, bundle encryption
src/CredRemediation.Store      Dapper storage: SQLite/SQLCipher, PostgreSQL, SQL Server; linking
src/CredRemediation.Gatherer   credgather
src/CredRemediation.Tool       credrem (CLI, setup, HTTPS intake, Blazor web viewer)
src/CredRemediation.Desktop    credrem-desktop (Avalonia desktop viewer)
tests/CredRemediation.Tests    xUnit tests and sample configs (all secrets are fake)
tests/CredRemediation.Desktop.Tests  headless render of the desktop viewer (CREDREM_SCREENSHOTS=dir keeps PNGs)
Dockerfile, docker-compose.yml, scripts/
```

Tests run on SQLite always; set `CREDREM_TEST_POSTGRES` (or `CREDREM_TEST_SQLSERVER`) to a connection string to run the store tests on that server too.

Avalonia's build tasks try to send anonymous build telemetry; set `AVALONIA_TELEMETRY_OPTOUT=1` (the publish scripts do) to turn that off. `DOTNET_CLI_TELEMETRY_OPTOUT=1` does the same for the .NET CLI.
