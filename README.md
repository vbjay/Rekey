# Rekey

Designed by [Jay Asbury](https://github.com/vbjay) with [Claude](https://claude.com/claude-code).

**Find stored credentials and replace them safely.**

When someone may have copied your keys, you rekey the locks: the old keys stop working. Rekey helps you do that for the passwords and keys stored on your computers.

It finds every credential on a compromised system that needs rotating, and tracks each one until it is rotated.

| Program | Runs on | Does |
| --- | --- | --- |
| **Gatherer** (`rekey-scan`) | Each machine under investigation | Scans config files, extracts connection strings, API keys, passwords and `machineKey` values, resolves the server names it found with that machine's DNS, and writes one **encrypted** `.credbundle` (plus a `.sha256`). |
| `rekey` | The analyst workstation (or Docker) | Receives and decrypts bundles, stores findings in a database (SQLite, PostgreSQL or SQL Server) with their hashes encrypted, de-duplicates across machines, links findings that are the same login, tracks rotation status, and shows it all in a web viewer. |
| `rekey-desktop` | The same computer | The desktop viewer: the same as the web viewer, in a window of its own. |

`rekey-scan` and `rekey` parse arguments with **System.CommandLine** (`--help` on any command).

Guides: [running with Docker](docs/docker.md) and the [security plan](docs/security-plan.md).
The [gatherer's own README](src/Rekey.Gatherer/README.md) explains the goal to whoever finds it on a server. It is built into the program; `rekey-scan --about` shows it.

## Why this exists

When a system has been broken into, every password and key on it has to be treated as stolen. Changing them is what stops the attacker from coming back, and one forgotten connection string is enough to undo that work. Nobody remembers all the places: config files, old sites, scheduled scripts, the same login on five servers.

This tool finds them, shows which belong together, and keeps each one on a list until it has really been replaced everywhere. **The goal is that the secrets it finds stop working.**

**Use it only on systems you own or are authorized to check.** Tell the people who run them: the program says what it is (`rekey-scan --about`), and has nothing to hide itself with.

### Why it works the way it does

A program that collects credentials is dangerous in the wrong hands. These choices make this one useful for cleaning up and a poor choice for stealing:

| It does this | Because |
| --- | --- |
| Never takes a secret along, only a slow, salted hash of it and its length | The hash is enough to see whether a secret was changed and where else it is used. It doesn't log anyone in |
| Encrypts what it reports, always, for one key that isn't on the scanned computer | Whoever is still on that computer, or runs the gatherer without the key, gets nothing readable |
| Sends only to private networks. There is no option to change that | Findings must not leave your network. The gatherer's only internet contact is with public time servers, which get hashes; you can turn it off. Adding a NuGet package with analyzers downloads it |
| Never tries a password or key it finds | Finding out what an account can reach is what an attacker does. To replace it, you don't need to know |
| Loads results only from computers a person allowed | Nobody can quietly add computers, or report in another one's name |
| Has its config signed and built in | A gatherer that was made for you can't be pointed at someone else |
| Runs once, visibly, and only reads. It installs nothing, doesn't spread and doesn't stay | It is a check, not an implant |
| Can't show a secret it found: it doesn't have it | Replacing a secret doesn't take knowing the old one |
| Makes remediation scripts that change nothing until told to | The point is to replace secrets, without breaking what uses them |
| Encrypts its own database, and with Docker its volumes | A list of which credentials are where is itself a target, and a weak password could be guessed from its hash |

**What this can't do:** the source is open to whoever has it, so someone determined can build a version without these limits. They protect against misuse of the program as it is, against mistakes, and against theft of what it collected. They are no substitute for deciding who may run it.
The [security plan](docs/security-plan.md) has the details and the known limits.

## Try it out: the demo

One command shows the whole thing on made-up servers with made-up credentials. You need Linux or WSL with Docker, no .NET and no server of your own. In Rekey's source folder:

```sh
bash scripts/demo.sh
```

It starts a second Rekey beside your own, with its own ports, keys and database, opens the desktop viewer for it and shows the links of the web viewer and the logs. Then it scans three small servers, makes remediation scripts for what must be replaced, runs those, and scans again to show the result.
It asks before each of the last steps, so you can look around first. Like `scripts/docker-up.sh`, it asks for `sudo` once and needs `cryptsetup` (`sudo apt install cryptsetup-bin`).

| Add | To |
| --- | --- |
| `--full` | turn everything on: the example analyzers, and the containers that look into Azure and AWS vaults |
| `--yes` | do the whole round without questions |
| `--no-desktop` | leave out the desktop viewer |
| `--analyzers` | also build and use the [analyzers in `3rdParty`](src/Analyzers/3rdParty/README.md): the example, and two that find names of secrets in Azure and AWS vaults |

Your own system isn't touched, so you can run the demo while that is at work. The demo's viewers have a DEMO bar on top. It stays up to look around, the next demo starts empty, and `scripts/demo.sh --remove` deletes it. `scripts/docker-down.sh` stops both systems. [More about the demo](docs/docker.md#try-it-with-made-up-credentials).

## Quick start (command line)

```sh
dotnet build -c Release
dotnet test                                    # leaves out integration tests; the network is mocked
dotnet test -p:Integration=true                # everything: also starts a real intake and viewer on this computer
dotnet test --filter Category=Integration      # only the integration tests

# 1. On your workstation: key pair. Keep rekey.key.pem here; copy rekey.pub.pem to the targets.
rekey keygen --out keys            # prompts for a private key password; prints the key id

# 2. On each target (Windows: the single-file exe from scripts/publish.ps1)
rekey-scan --public-key rekey.pub.pem --key-id <key id from step 1> [--root D:\Sites] [--dns-suffix corp.example.com]
#   or, with an intake running: rekey-scan --config gatherer.json   (see "Deploying the intake")
#   Run it as administrator (Linux: sudo). Without --root it finds this computer's websites itself, see "Where it looks".
#   Writes bundles/rekey-scan-<MACHINE>-<time>-<bundle id>.credbundle and .credbundle.sha256 under the current folder (--out to change)

# 3. Back on the workstation
export REKEY_DB_KEY=...            # or --db-key-file, or you are prompted
rekey init   --db findings.db
rekey ingest --db findings.db --private-key keys/rekey.key.pem bundles/   # verifies .sha256 sidecars, counts possible links
rekey list   --db findings.db --status needs_rotation
rekey list   --db findings.db --confidence medium                           # leaves out what may only look like a password
rekey show   --db findings.db 12
rekey mark   --db findings.db 12 --status rotated --note "CHG-1234"         # linked group moves together
rekey export --db findings.db --out rotation.csv                            # CSV; holds no secrets
rekey export --db findings.db --format markdown --out report.md             # full Markdown report; holds no secrets
rekey host-info --db findings.db WEB01                                      # OS, network, gatherer arguments
```

Other databases: add `--provider Postgres` or `--provider SqlServer` and give `--db` a connection string,
or better `--db env:VAR` / `--db file:/path` so the server password stays off the command line. The schema is created on first use.

## Deploying the intake (setup tooling)

With Docker, start with the [Docker guide](docs/docker.md): first start, settings, updates, backup and troubleshooting.

`rekey setup` needs no options: no Docker, a SQLite database, this computer's name, and port 8443 or the next one that works here. It uses the current
folder if that is empty, otherwise `rekey` in it. Run again, it keeps what was chosen before. It also makes a gatherer config named `default` and builds
`gatherers/default/rekey-scan` with that config inside (skip with `--no-gatherer`). Building needs the .NET SDK and the source code (`--source`); without
them you still get the config. It creates random secrets, the bundle key pair, a self-signed TLS certificate for the intake, `config/intake.json` and an empty
upload-token list. With `--mode docker` it also writes `docker-compose.yml` and `.env`; the Docker scripts use that.

```sh
scripts/docker-up.sh                 # Docker: builds, sets up encrypted volumes with defaults, starts, and shows the viewer's link
scripts/docker-reset.sh              # Docker: deletes all of that again, keys and findings too, to start over
rekey setup --dir C:\rekey       # no Docker: then 'rekey serve --config C:\rekey\config\intake.json'
```

`docker-up.sh` needs Docker 28 or newer, asks for `sudo` once and needs `cryptsetup` (`sudo apt install cryptsetup-bin`), for the [encrypted volumes](docs/docker.md#encrypted-volumes).
Run it as yourself, not with `sudo`.

The database is SQLite, or with Docker a PostgreSQL container that comes along. It can also be a PostgreSQL or SQL Server you already run: see [Choosing a database](docs/docker.md#choosing-a-database).

The intake (`rekey serve`) is an HTTPS upload endpoint plus the inbox watcher. Uploads are written to `./inbox`, then
decrypted and ingested; files move to `inbox/processed` or `inbox/failed`. The HTTP side never opens the
database or the private key. Bundles copied into `./inbox` by hand are ingested the same way.

**Many at once is fine.** Both viewers show the queue: a progress bar, how many bundles wait or are still uploading, and the id of the one being loaded. The inbox is a queue: bundles are loaded one at a time, in order of arrival, also after a restart. An upload is written under a name ending in `.pending` and renamed when it is complete; pending files are never picked up.

| Folder | What is in it |
| --- | --- |
| `inbox/` | Bundles that arrived, waiting for their turn |
| `inbox/processing/` | The bundle that passed the checks (hash, signature, date, computer) and is being loaded |
| `inbox/processed/` | Loaded |
| `inbox/failed/` | Didn't pass, or couldn't be read, with the reason in a file beside it |

A bundle can hold any number of findings. It is compressed, encrypted, sent and loaded as a stream, so its size doesn't decide how much memory that takes. The viewers show new findings as soon as a bundle is loaded; during a long queue, every few seconds.
Several computers can upload together, a script can run `rekey-scan` several times with a different `--root` each, and several people can copy files in. A run says nothing about folders it didn't read, and the bundles' own dates decide which value is newer, not the order they are loaded in.
Bundle names end in the bundle's GUID, so two runs never use the same one. Keep those names when copying: a file with the same name would overwrite one that is still waiting. When one address uploads more than 30 bundles in a minute, its gatherers wait for their turn.

### Docker

One command sets up and starts everything, in Linux or WSL. The image also works alone, with `docker run`: each person who starts it gets their own keys and config. To see it work on made-up credentials, from the scan to the new values, run `bash scripts/demo.sh`. The [Docker guide](docs/docker.md) has the first start, ports and settings, updates, backup, starting over and troubleshooting.

### Logs and Seq

`rekey` and both viewers log to the console, with timed steps (traces) when asked. Docker Compose also runs [Seq](https://datalust.co/seq) to search them: see [Logs and traces](docs/docker.md#logs-and-traces).
Gathered secrets, tokens and keys are never logged. The gatherer logs to its own window and into its encrypted bundle, never to a log server.

Without Docker, a Seq you already have on the private network can be used:

```sh
rekey setup --seq-url http://seq.corp.example:5341 --seq-api-key-file key.txt
```

`"logLevel"` (for Seq) and `"consoleLogLevel"` in `intake.json` set how much is logged; the variable `REKEY_LOG_LEVEL` wins over the second. For the gatherer, use `rekey-scan --verbose`.

### Without Docker

Docker is optional everywhere. `scripts/publish.ps1` (or `.sh`) builds self-contained single-file `rekey-scan`,
`rekey` and `rekey-desktop` for Windows, Linux or macOS, so no computer needs .NET installed. Each run compiles everything again, then empties `dist`, other
platforms too; to keep several, give each its own folder outside `dist` (`-Out`, or the second argument of the `.sh`).

Beside each program is its SBOM, for example `rekey-scan.cdx.json`: every package inside it with version and license, the .NET runtime included,
and the program's SHA-256, as [CycloneDX](https://cyclonedx.org) JSON. The Docker scripts write one for [every image](docs/docker.md#whats-inside-the-images-sbom).

```sh
rekey setup --dir C:\rekey --mode local --provider Sqlite --public-host intake.example.com
#   Postgres/SqlServer you already run: --provider Postgres --postgres-connection-file pg.txt (or --sqlserver-connection-file)
rekey serve --config C:\rekey\config\intake.json         # runs while it is open
```

Type `gui` in its window to open the web viewer (it is started if it wasn't running), `gui desktop` for the desktop viewer, `logs` for the log viewer (Seq, if setup was given one), `api help` for a page about the API, or `?` for the list. In Docker, `scripts/docker-up.sh -i` gives you such a window, and `get-viewer` shows the links.

While running, `rekey serve` prints how gatherers connect: this machine's addresses with the port, the certificate
names and SHA-256 fingerprint, the bundle key id, and the `gatherer-config` / `rekey-scan` commands to use.

The images stay useful piecemeal: run only PostgreSQL in Docker, or only the gatherer image on a Linux host, against a
non-Docker intake.

### Gatherer configs

```sh
scripts/rekey.sh gatherer-config --name site-a --url https://intake.example.com:8443   # or: rekey gatherer-config --dir . ...
# -> gatherers/site-a.json : public key + key id, intake URL, intake certificate SHA-256 (pinned), upload-only token, DNS suffixes
scripts/rekey.sh token list                                # or: rekey token list --dir C:\rekey
scripts/rekey.sh token revoke site-a
```

One config can serve many machines. The gatherer identifies each computer by its hardware id, operating system id, system drive serial number and network cards' built-in addresses
(sent as hashes inside the encrypted bundle). The intake remembers them the first time it sees a computer name. A later bundle with that name but other values, or with none, is not loaded:
it goes to `inbox/failed/` and the log says what differs. After a reinstall or new hardware, accept it with `rekey accept <bundle id> --dir <setup folder>`.
The `fingerprint` section of the host metadata lists the version and the parts used, without values. If a later version uses other parts, computers already remembered are compared on the parts both versions share, so updating doesn't hold their bundles.
This stops another server from using a known name. It can't stop someone who has already read those values on that computer, or who uses a name before the real computer has reported.

**Allowed hosts.** The intake loads bundles only from computers you list, on the **Allowed hosts** panel of either viewer or here. A new setup allows none, so add the computers you expect results from:

```sh
rekey hosts add web01 sql02.corp.example.com --dir .     # a short name fits that computer in any domain, a full name only that one
rekey hosts add --file hosts.txt --dir .                 # one per line, # starts a comment; --file - reads what is piped in
rekey hosts allowed --dir .                              # who has reported, and who is still missing
rekey hosts remove web01 --dir .
```

**The gatherer asks first.** Before it reads anything, `rekey-scan` sends the intake only its computer's name and fingerprint. If that computer isn't allowed yet, both viewers show a warning card with a short form of the fingerprint, which `rekey-scan` shows too, so you can compare them.
Press **Add to allowed hosts** on the card and the waiting gatherer goes on by itself: it scans and sends its bundle. It waits 3 minutes (`--wait <minutes>`, or 0 not to wait), then stops with exit code 9, having gathered nothing. Run it again once the host is allowed. Closing the card turns the computer away.
From the first check-in that is let in, the name belongs to that computer's fingerprint. When the intake can't be reached at all, the gatherer still scans and keeps the encrypted bundle, to be carried by hand.

A bundle from any other computer is held, also while the list is empty. Its warning card has **Add to allowed hosts**, too: that adds the host, and the intake loads the copy it held, so nothing has to be sent again.
`rekey accept` adds the host too. (`rekey ingest` and `rekey watch` without `--upload-tokens` work on a database of their own; there the list only counts once it has a name on it.) The list stays when you start a new project. A name is only what the sender says it is, so the list works together with the token and the fingerprint.

**Addresses.** For each bundle it may load, the intake asks DNS for the computer's name and compares the answer, and the address that sent the bundle, with the addresses the computer reported. When they don't fit, the bundle is loaded and a warning card says what differs: address translation, a VPN or an old DNS entry can be the reason.
The answers appear under **Name lookups** (source `intake`) and count when linking by DNS; the `arrival` section of the host metadata has the details. The sender isn't known for bundles copied by hand, or when Docker hides it behind its own address.

Bundles are also signed with the config's upload token, over the whole encrypted file. The header holds a token id, not the token. An upload must be signed with the token that sends it, and bundles copied into the inbox by hand are checked the same way.
Unsigned bundles (`--offline` configs, or `--public-key` without a config) and bundles signed with a token this intake didn't issue are held in `inbox/failed/` until you run `rekey accept`; a wrong signature is never accepted.
Both viewers have a warnings panel, urgent ones first: rotated secrets that a later scan still found, hosts that let in an SSH key from a compromised one, bundles that were not loaded (with the reason), hosts whose latest scan had errors (such as files and folders it wasn't allowed to read), hosts whose latest scan ran without administrator or root rights, and hosts whose address doesn't fit. Select a host to see its own warnings on the Details panel, with up to 200 of the paths that couldn't be read. Close a card with its ×. For a bundle that was not loaded, that **deletes the bundle** (it asks first, and it can't be undone); the others are only hidden, for everyone, until it happens again. The gatherer waits 30 seconds after uploading, or longer while bundles ahead of it are being loaded, to say whether its bundle was loaded or held, and why (exit code 9 when held; the local copy is kept).
WSL has the same host name as Windows, so the gatherer adds the distro there: `PC01-WSL-Ubuntu`. `--host-name` sets another name.
Revoking a token blocks both routes: uploads with it are refused, bundles it signed are not loaded from the inbox, and `rekey accept` can't override that. Gather again with a new config. Uploads received before the token was revoked still load.
`rekey ingest` and `rekey watch` check signatures when given `--upload-tokens <setup folder>/config/upload-tokens.json`.

The intake also checks each bundle's date. Without a timestamp, an upload must be dated within 15 minutes of the intake's own clock; bundles dated in the future are never loaded.
To know the date for certain, also for bundles carried by hand, a new setup uses free public time servers on the internet: DigiCert, GlobalSign or Sectigo, whichever answers first.
`rekey setup --no-timestamp` leaves them out, also later (then restart the intake and build your gatherers again). An existing setup keeps what it has when setup runs again.
That choice is the default for the gatherers. For one run, `rekey-scan --no-timestamp` contacts no time server, and `rekey-scan --timestamp` uses one although the config doesn't ask for it. You can use any RFC 3161 time server on your own network instead:

```sh
rekey timestamp --dir . --url http://time.corp.example.com/tsa     # shows and trusts its certificate; --certificate-sha256 to insist on one, --off to stop
rekey timestamp --dir . --public                                   # the public ones, for a setup from before they were the default; in Docker: docker compose exec intake rekey timestamp --dir / --public
rekey gatherer-config --dir . --name site-b                        # new configs include the time server; restart the intake too
```

The gatherer then gets two timestamps: one for the bundle's id before it reads the first file, and one over the finished bundle. The intake uses the second as the bundle's date, whatever the scanned machine's clock said and however late the bundle arrives. A hand-carried bundle without both, valid and from that server, is held. The `dates` section of the host metadata shows both times, whether they were confirmed, the name and certificate of the time server that did, and otherwise the reason (`notConfirmedBecause`).
The public time servers are the one exception to the private-network rule, and work the same on Windows, Linux and WSL. The gatherer asks DigiCert first, then GlobalSign, then Sectigo, until one answers.
They get two hashes per scan and see your network's public address; bundles, logs and uploads never go there. The intake accepts a timestamp when an authority its own system trusts vouches for the signer, as browsers do, so their yearly new certificates need no care.
Scanned computers must be able to reach one of them on port 80 without a proxy. Those that can't wait up to 10 seconds twice, then still gather and upload, but their hand-carried bundles are held. All other internet addresses stay refused.
(Ubuntu's own time service, like Windows', only sets the clock. Its answers aren't signed proof that the intake could check later.)
The time server sees only hashes. The two times show that the bundle was made between them; someone who changes the gatherer could still put in files read earlier. Without a time server, the dates of hand-carried bundles are not confirmed.

On a target: `rekey-scan --config site-a.json` scans, encrypts and uploads. Once the intake has loaded the bundle, the local copy is deleted; `--no-delete-after-upload` keeps it.
It also stays when the intake hasn't said in time that it loaded it (30 seconds, or longer while bundles ahead of it are being loaded), when the intake holds it (exit code 9), and when the upload fails (exit code 4), for carrying by hand.
`rekey-scan --resend` scans nothing and sends the bundles still in the `bundles` folder once more; give a bundle or another folder to send that instead. One the intake has loaded in the meantime isn't sent again, only deleted here. Use it when an upload failed, or when a held bundle was deleted at the intake. Without a timestamp, the intake refuses bundles older than 15 minutes that it doesn't have a held copy of: gather again, or copy them to the inbox.
`--offline` makes a config with only the public key; its bundles are unsigned, so each needs `rekey accept`.

A Linux target can also run it in a container: see [Gatherers](docs/docker.md#gatherers).

#### Exit codes of the gatherer

| Code | Means |
| --- | --- |
| 0 | Done. With an intake: the findings are loaded, or it hasn't said yet |
| 2 | Something in the command, the config or the folder is missing or wrong |
| 3 | The public key is too small, or not the one that was expected |
| 4 | The bundle was written, but not sent; or the intake refused the question whether this computer may send, and nothing was gathered |
| 7 | The intake is on the internet, or `--out` is on another computer. Nothing was gathered |
| 8 | The built-in config was changed. Nothing was gathered |
| 9 | This computer isn't allowed yet or the intake is too busy (nothing was gathered), or the intake holds the bundle |

IIS servers are Windows: use the single-file `rekey-scan.exe` (`scripts/publish.ps1`) with the same `--config`.

#### A gatherer with its config built in

```powershell
rekey gatherer-config --dir C:\rekey --name site-a
rekey build-gatherer --dir C:\rekey --name site-a      # needs the .NET SDK and the source code; writes C:\rekey\gatherers\site-a\rekey-scan.exe
```

**Get gatherer ▾** at the top of either viewer does both steps for the setup it was started from: it uses the intake's present address, port, certificate and time server, and builds
`gatherers/<name>/rekey-scan.exe` (or `rekey-scan` for Linux). An existing name keeps its token. The same from the command line: `rekey build-gatherer --current --dir C:\rekey --name site-a`.
Enter a host name there (or `rekey build-gatherer --host intake.corp.example.com`) when the scanned computers reach the intake under another name than the present one, such as `localhost`. The name is kept for later gatherers; it must be on a private network, and the port stays the same.

**Folders of your own.** If your settings are somewhere the gatherer wouldn't look by itself, such as `C:\Windows\SomeCompanyConfig`, add the folder under **Get gatherer ▾** > **Folders of your own**, or here:

```powershell
rekey folders add "C:\Windows\SomeCompanyConfig" /srv/config --dir C:\rekey     # or --file folders.txt, one per line
rekey folders list --dir C:\rekey
rekey folders remove /srv/config --dir C:\rekey
```

Every gatherer built afterwards scans them besides the [usual places](#where-it-looks); build older ones again. The list is kept in the database as POSIX paths, the way WSL sees them (`/mnt/c/Windows/SomeCompanyConfig`),
so one list serves all computers: on Windows `/mnt/c/...` becomes `C:\...` again, and any other path, such as `/srv/config`, is for Linux only and kept exactly as you type it (`/srv/Config` is another folder).
`/srv/config` never means `C:\srv\config`: add that one too if you need it. A computer that doesn't have a folder skips it.
One it isn't allowed to read is listed in the bundle. Network folders aren't accepted. A new project keeps the list.

That copy needs no `gatherer.json` and ignores `--config`, `--public-key`, `--key-id` and `REKEY_SCAN_CONFIG`. The config is signed with the deployment's own key
(`keys/config-signing.key.pem`), and the gatherer stops before reading anything if the config was changed, such as where bundles are sent.
`rekey setup` shows the signing key's id ("Config key id"), and each copy shows the id of the key that signed its config when it starts. Compare the two: the id stays the same
however often you rebuild the gatherer. It shows the config came from your setup, not that the program is unmodified: a rebuilt fake could print any id. `build-gatherer` also prints the SHA-256 of that one build.
The upload token can still be read out of the exe: treat the exe like the config file, and revoke the token if a copy leaks.

### Who can open the deployment folder (Windows)

A new folder under `C:\` can be read and changed by every account on the computer. `rekey setup` removes that access before it writes any key: only you, Administrators and SYSTEM can open the deployment.
`serve` warns when a deployment is still open, for example one made by an older version. Lock it from an administrator terminal:

```powershell
rekey protect --dir C:\rekey
rekey protect --dir C:\rekey --allow DOMAIN\svc-rekey   # when another account runs the intake
```

### Backing up keys

**Back up `secrets/` and `keys/` off the machine.** Without `db_key`, `key_password` and the private key nothing can be decrypted.
`setup --force` makes a new certificate and compose file, but never a new `db_key`, `key_password` or key pair. `docker compose down` touches none of them, but `down -v` deletes them all ([more](docs/docker.md#backup-and-restore)).

`rekey setup --port <intake> --gui-port <viewer>` changes the ports; running setup again keeps them. Gatherers have the intake's port built in: build them again after changing it.

## Linking findings that are the same account

Each credential is identified by service + host + port/instance + login + secret, so `orders_app @ 10.20.30.40,1433` and
`orders_app @ somesql.corp.example.com` start as two rows. Linking groups them; marking one rotated marks the group.

* `rekey link-dns` links rows that reach the same login on the same server, using: lookups the gatherer made on each host
  (that host's view of DNS), each host's DNS search suffixes, saved suffixes (`rekey dns-suffix add corp.example.com`),
  manual aliases (`rekey alias add somesql.corp.example.com 10.20.30.40`, or name to name), the gathered machines' own
  names and IPs (for `.`, `(local)`, `localhost`), and with `--live` lookups from your workstation. `--dry-run` shows the plan.
* `rekey link-secret` links rows with the same secret **and** the same login, server or setting name (`Stripe:ApiKey` in JSON and `Stripe--ApiKey` in Key Vault are the same name).
  An equal value alone is never enough: it is reported as possible reuse, here and in the viewers' details panel, for you to judge. Different logins are never linked. Common names such as `ApiKey` or `Password` don't count as a match.
* `rekey link-setting` finds the same setting on different hosts **whatever its value**: the same key in the same file, in a web farm or not. In another folder it only counts when the name says what it is
  (`Stripe:SecretKey`, not just `Password`) or the hosts are in one web farm. Settings with another login or server are other accounts; the same server under several names is what `link-dns` is for.
  Paths are compared in one POSIX form, so `C:\inetpub\shop\web.config` and `/mnt/c/inetpub/shop/web.config` in WSL are the same file. Other Linux paths are never translated, and upper and lower case count there: `/srv/App.json` and `/srv/app.json` are two files. What is stored and shown stays the path as the host has it.
  Those with different secrets are proposed with a warning, and only linked when you check them or give `--different-secrets`.
* Ingest follows the same rule: findings with no login or server are one credential only when the value and setting name match (and the file, for common names). A database from an older version is split up this way as machines are gathered again; links already made stay until you unlink them.
* `rekey link 3 14 --note "same service account"` / `rekey unlink 3` / `rekey groups`.
* `ingest` and the intake only count possible links after loading bundles; you approve them in the viewers' DNS and linking panel (or run the commands above). To link without asking, use `ingest --auto-link` or `"autoLink": true` in intake.json.
* **Same login, different secrets:** one side is out of date, or a computer lies about its settings to be sent the next password. Such a match has a warning that names the hosts. It is never linked automatically, *Check all* skips it, and `link-dns` and `link-setting` only link it with `--different-secrets`.

Ports: a missing port means the service default (1433 for SQL Server). Named instances match by instance name, not port.

* **Machine keys** are kept per site and per machine level (the .NET Framework's own `web.config` and `machine.config`, 32-bit and 64-bit together), on each host. In a web farm it is one site or machine level for all its hosts. All keys of one are linked automatically, also when they differ, because one new pair has to go everywhere. That follows when you change a farm. The same key for another site or on a host outside the farm is a credential of its own. Unlink one and it stays unlinked. The lists name each after what it is for, and *Group by what a machine key is for* puts them together.

## Compromised hosts: what needs rotation

Not every credential that was found was stolen. Note which hosts someone got into, and Rekey works out the rest:

* **Mark hosts:** on the Hosts tab, pick them and answer **Compromised?** with *Yes*, *No* or *Not judged*. Or on the command line: `rekey judge-host web01 --compromised yes`.
* **Compromised:** every credential that was ever found on the host gets `needs_rotation`, on all hosts that use it. So does the same secret under another name, and a login that is linked with one of them.
* **Not compromised:** a credential found only on such hosts gets `not_exposed`: nothing to do.
* **Not judged** is how each host starts. Its credentials count as needing rotation, so nothing is called safe because nobody looked.
* **SSH keys:** a host that lets in a key from a compromised one gets a warning, since whoever has the key can have been there too. Rekey doesn't mark that host by itself: look at its logins and decide.
* **Colors:** in both viewers a compromised host is red, one that isn't is green, and one that nobody judged has no color.
* **Causes changes in:** the details of a host list the other hosts where something has to change because of it, and why: they use the same secret, have a login that is linked with one there, or let in one of its SSH keys. For a host that isn't compromised it shows what would follow.
* The details of a credential say why it is exposed. The filter on the status `needs_rotation` is the list of what to do.
* What you set yourself stays: `false_positive`, `accepted_risk`, and `needs_rotation`. So do `in_progress` and `rotated`. When a host is marked as compromised *after* a rotation, its new values need rotation again.
* **After cleaning a host up**, rotate its credentials first, and only then change it to *No*. Changing it earlier would call secrets safe that were taken.

The marks belong to the project: an export takes them along, and a new project starts without.

## Web farms: hosts that should have the same settings

Link the hosts that run the same sites, and rekey tells you when a setting has another secret on one of them, for example because a password was only changed on two of three servers.

* **Link:** on the Hosts tab, pick the hosts (check them in the web viewer, Ctrl or Shift+click in the desktop viewer), type a name if you like, and **Link as web farm**. Without a name they join the farm one of them is already in, or become "Web farm 1". Change the name later with the box above the list. A host is in one farm at most.
* **Alerts:** the details of a credential and of a host have a warning section with a card for each setting that differs: which hosts agree on a value, with the credential, its status and the file. The Hosts tab says how many settings differ. The same is in the Markdown of a credential and in the full report, which also has a section about web farms. No secret is shown; hosts with the same value number have the same secret.
* **What is compared:** the secret at the same place in the file of the same name, as each host had it in its latest scan. The site may be in another folder on each host. When one host has several files of that name, only files with the same path are compared.
* **Machine keys** are compared per ASP.NET Framework site, not per file. A site uses its own `machineKey`, or else that of a site above it, the .NET Framework's root `web.config` or its `machine.config`, or else keys that ASP.NET makes itself.
  In WSL the gatherer reads those of the Windows around it, under `/mnt/c/Windows`. IIS's list of sites may need WSL to be started from a terminal that runs as administrator: when it can't be read, the bundle says so and sites are matched by folder. On a Linux that only has a copy or a share of a site, a missing key counts as unknown, and nothing is said about that site.
  You get a warning when a site's keys or algorithms aren't the same on every host. Keys that ASP.NET makes always differ, so a site that relies on them on several hosts gets one too; a site with its own `machineKey` doesn't.
  The same site is found by its folder, then by its IIS name when the folders differ, never by site number. A site that only one host has isn't compared, nor are ASP.NET Core sites and those without a `system.web` section. A credential's details say which sites use a machine key.
* **What isn't:** a setting that a host doesn't have, settings without a secret (or a connection string where only the server or login differs), names of secrets in vaults, whole login files, and settings marked `false_positive` on all hosts.
* Farms belong to the project: an export takes them along, and a new project starts without.

```sh
rekey farm link web01 web02 web03 --name shop
rekey farm rename shop webshop
rekey farm list                    # the farms, and what differs
rekey farm unlink web03
```

## Secrets in Azure and AWS vaults

A config file often only names a secret that is kept in Azure Key Vault, AWS Secrets Manager or AWS Parameter Store. Rekey can find those names and follow when the secret behind them was changed. **It never reads the secret itself**, only names, versions and dates.

* The gatherer finds the names when you add the analyzers `AzureVaults` and `AwsVaults` from [`src/Analyzers/3rdParty`](src/Analyzers/3rdParty/README.md). It doesn't contact a cloud.
* Looking them up needs [Rekey in Docker](docs/docker.md#secrets-in-cloud-vaults): two containers do it, one for each cloud, with your own sign-in. Nothing else in Rekey can reach a vault.
* A warning says when secrets were found that are kept there. The **Azure** and **AWS** panels in both viewers show whether you are signed in, and how to. They list what is in a vault and when it was last changed, and after you change a secret, **Check again** shows whether it really was. You can also link a secret found in a file to the item where it is kept. Rekey suggests items with the same name.
* **Replace a server's own access first.** A server that reads secrets from a vault has a way in: an access key, an app registration's secret, a sign-in that a command line tool left behind, or an identity without any key. An app counts too when it was built to read its settings from Parameter Store, Secrets Manager or Key Vault. Someone who was on that server can still read the vault with it, also the new secrets. The panels list what was found of it, and servers that name secrets in a vault where nothing was found. For a compromised host the panel and a warning say that its access is compromised. [The right order](docs/docker.md#the-servers-own-access).
* **Put the names of your own Key Vaults and AWS regions in `.env` first**: [Your own vaults](docs/docker.md#your-own-vaults) says how, what your account needs, and how to try it with the demo.
* A newer version marks a name in a vault as `rotated`. For a secret in a file you decide, because the file may still have the old one.

## Detecting rotated secrets

Run the gatherer again and ingest the new bundle. Each place (file and setting) is compared with the previous gather of the same place:

| What the new gather shows | The credential becomes |
|---|---|
| New value, and the old one is found nowhere else | `rotated` |
| New value, but another place was last seen with the old one | `in_progress`, naming the hosts |
| New value, but a linked credential, or the same setting on another host of the [web farm](#web-farms-hosts-that-should-have-the-same-settings), has not changed to it yet | `in_progress`, naming the hosts. `rotated` once new bundles show that all of them have |
| A value already marked `rotated` is found again | `needs_rotation` |

* The new value gets no entry in the list and isn't counted. Its hash is stored, so that the next change is noticed; the credential's **Value changes** lead to it, and the status filter `current` lists such values.
* A new value that was already known as another finding keeps that entry, and still needs rotation.
* The comparison happens at ingest. Gatherers leave no secrets or hashes behind on the target.
* A secret in a cloud vault isn't read, so a scan can't tell that it changed. [Rekey asks the vault for the date instead](#secrets-in-azure-and-aws-vaults).
* A different server or login is a repointed setting, not a rotation. A setting that was deleted is not treated as rotated either.
* The details panel lists **Value changes**, and each status change is in the history. Statuses `false_positive` and `accepted_risk` are never overridden. `not_exposed` comes from [the hosts](#compromised-hosts-what-needs-rotation).
* A changed setting shows that the new value is deployed, not that the old one was disabled. Check that at the server or provider.

## Remediation scripts

Both viewers have a **Remediation** panel (**Remediation...** on the details shows it; see [Panels](#panels) for moving it). Enter the new
secret, and it makes one script per host that puts it where the old one was found: `.ps1` for Windows (Windows PowerShell 5.1 or later),
`.sh` for Linux (needs `python3`). Save them where you like.

> **Never apply a script you haven't checked.** Back up the files first, do a dry run, read the difference, and only then apply it.

```
powershell -ExecutionPolicy Bypass -File .\remediate-WEB01-5.ps1            # dry run: changes nothing
powershell -ExecutionPolicy Bypass -File .\remediate-WEB01-5.ps1 -Apply
sudo sh ./remediate-lin01-5.sh                                              # dry run
sudo sh ./remediate-lin01-5.sh --apply
```

* **Which rows:** with several rows checked (web) or selected (desktop), pick those rows or only the open one. The section lists what the
  scripts are for. Each item has its own new value; an empty one is skipped. Linked credentials with the
  same old secret share a value. **Linked ones with another secret are left out** and listed with their hosts: tick one to include it, and it gets a value of its own. So a new secret only reaches hosts that had the old one, unless you enter it for another.
* **Collecting:** *Add to collection* keeps what you entered while you select other rows and add more. *Generate* then makes one script per
  host for everything collected. Entering a credential again replaces its value. The collection is in memory only.
* **The dry run** makes the changes to a copy in memory, checks that the new value reads back, shows what differs with the old and new
  secrets left out, and says when a file couldn't be written.
* **Machine keys:** the two keys of a `machineKey` come together, with a *Machine key* box: pick the validation and decryption algorithm and the compatibility mode, or keep what each file has, and **Generate new keys**. There is one box, and one new pair, for each site or machine level, on all hosts of its web farm.
  The scripts set the keys and those attributes in the same element, on every host that had the old ones. New keys sign everybody out, and all hosts of a farm need them at the same time. Passwords that a membership provider stored *encrypted* can't be read with a new `decryptionKey`: check that first.
  Scripts replace keys; they don't add a `machineKey` where there is none.
* **Which files:** any text file the scan recorded a line for: `web.config` and other XML, `appsettings.json` and other JSON, YAML, `.env` and `.ini`
  files, shell, PowerShell and batch scripts, SQL, PHP, `.netrc`, Docker's sign-ins and notes. When lines were added since the scan, it looks for the setting's name.
* **Only the old secret is replaced,** and only in the setting where it was found. A setting that holds something else is left alone and
  reported. Comments, layout, encoding and permissions stay. The exit code is 1 when anything needs attention.
* **Quoting** is done for you: type the secret as it is. The script holds it as base64 and writes it as the XML, JSON, YAML, connection string,
  URL, shell or SQL text needs it. Where the right quoting isn't certain, such as a quote in a batch file, the file is left alone and the script says so. A new secret
  of letters, digits, `.`, `-` and `_` fits everywhere.
* **Only on its own host:** the computer's name must match, and the operating system's id when the scan recorded one. `-AnyHost` /
  `--any-host` skips that, for example after a rename.
* **User secrets** of the account running the script are set with `dotnet user-secrets set --id <id>`. That command writes the file again
  with flat keys and without comments. Another account's, or without the .NET SDK, the file itself is edited.
* **Secrets in a cloud vault** aren't changed by a script. It says which vault and which secret; change it there, then press **Check again** in a viewer.
* **By hand:** encrypted config sections, private keys, archives, secrets in a cloud vault, and secrets that couldn't be read. The script lists those on its host with
  what to do, a `cd` to the folder, and commands for the editors it finds there, such as `code`, Notepad++, `nano` or `vim`. It opens nothing itself.
  For an SSH key it shows each step with the commands: make a new pair, find where the old one is trusted, let the new one in, try it, swap the files, and take the old one out. It names the scanned servers that [trust the key](#who-trusts-an-ssh-key), with a command for each. A server's own host key has its own steps.

A script knows the old secret only by its hash. It holds the new secrets (base64 hides nothing), so keep it private and delete it afterwards, or tick *Keep the new values out of
the scripts* and it asks when it runs. Its backup folder, beside the script, holds the old files with the old secrets. Scripts don't change the secret where
it is issued, and don't mark anything rotated: the next scan does that.

## Projects: new, export and import

The database holds one project at a time (an engagement, a client, a trial run): its findings, statuses, links, hosts, web farms and DNS settings. Use the **Project** panel in either viewer, or:

```sh
rekey project --db data/findings.db                          # what is open, and the exported projects
rekey project new --db data/findings.db --name "Contoso"     # saves the current one, then starts empty
rekey project export --db data/findings.db                   # one encrypted file in data/projects/
rekey project export --db data/findings.db --password        # same, with a password, for another computer or person
rekey project import --db data/findings.db Contoso-20260105-101500.credproj
```

* **Works with every database**, and an export from one opens in another: a project from PostgreSQL can be imported into SQLite and back.
* **Nothing is lost by default:** `new` and `import` first export the current project to `data/projects/` of the setup folder (with only `--db`: `projects/` beside the SQLite file, or in the current folder for a server). If that fails, nothing is replaced. To skip it, untick the box (or `--discard-current`) and type DISCARD.
* **Who can open an export:** without a password, only a database with the same key (as it was at the time; `rekey reset-db-key` doesn't change old exports). With a password (12 characters or more), any rekey database.
* **An export holds the hashes of the secrets**, encrypted, not the secrets. Host names, logins and paths are in it too, and a weak password can be guessed from its hash. Store it like the database, and delete it when it is no longer needed.
* **Not part of a project:** the database key, key pair, tokens, `config/` and bundle files (`bundles/`, `inbox/processed/`). Delete old bundle files yourself.
* **Intake:** uploads go into whichever project is open. A bundle already in `inbox/processed/` is refused as a duplicate even in a new project; move it back to `inbox/` to load it again.
* A new project keeps your DNS suffixes and aliases unless you untick it (`--clear-dns`). An imported one brings its own.
* **Hashes fit one key pair.** After setting up again with new keys, or after importing a project from a deployment with other keys, bundles for the current keys are refused: start a new project for them.
* **Meanwhile** nothing else can write: uploads wait until an export or import is done.
* **In Docker** the files are in the `rekey_config` volume. Use **Download** in the viewers to get one out, and **From this computer** (web) or **Browse for a file** (desktop) to bring one in.

**Setup script.** To start over with the same settings but new keys and no findings, make a script of them first: project name, allowed hosts, folders, DNS names, time server and gatherers. Either viewer makes one (**Project** > **Setup script**), or `rekey setup-script --dir C:\rekey --out known-good.ps1`. Keep it outside the deployment's folder.

The script runs where `rekey` runs, so a deployment on Windows gets a PowerShell script (`known-good.ps1`), and one on Linux or in Docker gets `known-good.sh`. For Docker, see [Back to a known good state](docs/docker.md#back-to-a-known-good-state). Without Docker, close `rekey serve`, delete the deployment's folder, and run it:

```powershell
powershell -ExecutionPolicy Bypass -File .\known-good.ps1        # -Folder and -Program if they moved
```

It runs `rekey setup` with the same names and ports, puts the settings back, and builds each gatherer for Windows and Linux, which needs the .NET SDK and the source code. With PostgreSQL or SQL Server, run `rekey setup` with the connection file first, because the script holds no secrets.

## Analyzers

Each analyzer finds credentials in one kind of file and knows only `Rekey.Core`, not the other analyzers or the rest of the gatherer. The ones it
comes with are separate projects (`src/Analyzers/Rekey.Analyzers.*`), and MEF (`System.Composition`) loads them the same way as any you add.

**To make Rekey understand your own way of doing things**, such as a config format only your company has, write an analyzer. You don't change Rekey's code for that: [`src/Analyzers/3rdParty`](src/Analyzers/3rdParty/README.md) is the place for analyzers of your own, with an example that has a test and two that are ready to use, for Azure and AWS vaults.
Rekey tests and builds yours separately. A gatherer never includes that folder by itself: only the finished DLLs of what you add go into the next one you build. With Docker, `scripts/docker-up.sh --analyzers` starts the container that does so; see [Your own analyzers](docs/docker.md#your-own-analyzers).
An analyzer is a public class that implements `IFileAnalyzer`, in a class library that references `Rekey.Core`. It needs no attributes:

```csharp
public sealed class LicenseAnalyzer : IFileAnalyzer
{
    public string Name => "acme-license";
    public bool CanAnalyze(string filePath) => Path.GetExtension(filePath).Equals(".acmelic", StringComparison.OrdinalIgnoreCase);
    public IEnumerable<Finding> Analyze(FileAnalysisContext ctx) =>
        ctx.Content.Split('\n').Select(l => l.Split('=', 2)).Where(p => p.Length == 2)
           .SelectMany(p => FindingFactory.FromSetting(Name, ctx, p[0].Trim(), p[0].Trim(), p[1].Trim()));
}
```

Then add it in a viewer: **Get gatherer** > **Extra analyzers** lists the projects in `src/Analyzers/3rdParty`, and takes the name and version of a NuGet package. Build the gatherer again. Or on the command line:

```
rekey analyzers add Acme.Analyzers --dir <setup folder>                    # a project in 3rdParty, or a path to one elsewhere; --all adds every one there
rekey analyzers add Acme.License.dll --dir <setup folder>                  # one built elsewhere, with the DLLs it needs, if any, in the same command
rekey analyzers add Acme.Packs --version 1.2.0 --dir <setup folder>       # a NuGet package, at exactly that version
rekey analyzers remove Rekey.Analyzers.UserSecrets --dir <setup folder>   # leave out one it comes with; 'add' puts it back
rekey analyzers list --dir <setup folder>
rekey build-gatherer --dir <setup folder>
rekey-scan --list-analyzers                                                 # what this copy has, and from which pack
```

* **They are compiled into the gatherer**, never picked up from a folder on the scanned server: someone who can put a DLL there gets nothing run.
* **Add only what you trust.** An analyzer runs with the gatherer's rights on every server and sees the files it reads.
* `rekey` and the viewers read what is in a DLL without loading it. Only a project's own tests and build run beforehand: in Docker in a container without your keys and findings, otherwise on this computer as you. Of a package, no code runs when it is added.
* The viewers don't take DLLs or paths. Someone who only has a viewer can add what is in `src/Analyzers/3rdParty`, or a package. `REKEY_ANALYZERS` names another folder.
* Every DLL, also one from a project or a package, is copied to `config/analyzers` with its SHA-256; the build stops if it was changed since.
* The gatherer config is signed, the added code is not. A NuGet package is downloaded once, when you add it, from the sources set up for your account or in a `nuget.config` in `src/Analyzers/3rdParty`.

To have more folders scanned, such as where your software keeps its settings, an analyzer names them in `Folders`; see [Folders to scan](src/Analyzers/3rdParty/README.md#folders-to-scan).
For files over 10 MB to be given to it in pieces, an analyzer sets `ReadsPieces` to true. It then runs for several pieces at once, so it must not keep anything in fields.
Use `FindingFactory`, `SettingList` (a list of settings) and `TextSecrets` (free text), so connection-string parsing, endpoint extraction, placeholder skipping and masking stay consistent.
Write to `context.Log` (Serilog) for anything someone should know: the gatherer shows it, and from level Information up it goes into the bundle and from there to Seq, marked with the analyzer and the file. Secrets found in the file are masked.
Throw `FormatException` for unparsable files: the gatherer records it and carries on. Any other failure is recorded too, without its message.

Built in:

* `web.config`: web/app/machine/exe/dll `.config`, `applicationHost.config`, `nuget.config`, `nlog.config`, `log4net.config`. Adds the files of `configSource` and `appSettings file=`, and from `applicationHost.config` the folder of every IIS site, application and virtual directory.
* `web-server`: finds nothing itself, but adds what the configuration of nginx, Apache, Caddy and Tomcat names, also in WampServer, XAMPP and the like: the folders of sites (`root`, `DocumentRoot`, `Alias`, `appBase`, `docBase`), included configuration, private keys and password files.
* `appsettings.json`: `appsettings*.json`, user-secrets `secrets.json`, `launchSettings.json`, `local.settings.json`. Findings are named by the full key, as in `dotnet user-secrets`: `Smtp:Password`, `Clients:0:ApiKey`.
* `sql`: scripts for SQL Server, PostgreSQL, MySQL and Oracle. Logins, users and roles with a password or password hash (`CREATE LOGIN`, `IDENTIFIED BY`, `sp_addlogin`...), credentials,
  linked servers, database mail, key passwords, password variables, and commands in job steps. Also in comments and dynamic SQL. It reads files; it doesn't connect to a database server.
* `script`: PowerShell, batch, shell, VBScript and Dockerfiles. Password variables and parameters, `ConvertTo-SecureString`, and passwords on command lines (`sqlcmd -P`, `net use`, `schtasks /rp`, `curl -u`...).
* `ini`: `.ini` files, and the answer files of older Windows versions (`sysprep.inf`, `winnt.sif`, `unattend.txt`). Findings are named `section:name`. A `[password]` with only the value on the line below it is read too. A comment behind a value, after a space and `;` or `#`, isn't taken for part of the password.
* `key-value`: `.env`, `.properties`, `.cnf`, `.conf`, `.toml`, `.tfvars`, `.udl`, `.dsn`, `.npmrc`, `.pypirc`, `.aws/credentials`, systemd units.
* `yaml`: compose files, Kubernetes (a Secret's values are decoded), pipelines, `application.yml`. Files a YAML parser refuses, such as Helm templates, are read by their indentation.
* `xml`: SSIS packages and `.dtsConfig`, report data sources, publish profiles, Windows answer files, group policy preferences, Tomcat, Maven, Hibernate.
* `login-file`: `.pgpass`, `.netrc`, `.git-credentials`, `.docker/config.json`, `.htpasswd`, private keys (PEM, SSH, PuTTY). A `.pfx` is reported, not opened.
* `web-code`: settings in the code of websites: PHP (WordPress, phpMyAdmin, Laravel and others), and Python, Ruby and JavaScript files named for settings, such as `settings.py`. Packages of others (`vendor`, `site-packages`) are left out.
* `text`: any text that no other analyzer takes, whatever its name: source code, web pages, notes, logs. Keys with a known format, connection strings, addresses with a password, passwords on command lines,
  and what is named a password or key: `password = "x"`, `Password: x`, `the password is x`. The last kind is a guess: labels, variables and versions are left out, and what remains has *low* confidence,
  or *medium* when it has the mix of characters of a real password. In other people's packages (`vendor`, `site-packages`) names alone don't count.
* `user-secrets`: `.csproj`/`.vbproj`/`.fsproj`/`Directory.Build.props` with `<UserSecretsId>`. Adds that id's `secrets.json`
  in every user profile to the scan. Before analyzing, the gatherer runs `dotnet --list-sdks`; when an SDK is present it also uses
  `dotnet user-secrets list --id <id> --json` for the current user (by id, so no project code is evaluated).
  `--dotnet-user-secrets On|Off` overrides. On Windows the default scan also covers every profile's UserSecrets folder.

How they decide:

* **By content, not only by name.** A file with a name an analyzer knows goes to that analyzer. Every other file is opened, and its first 4 KB tell whether it is text. Text goes to the analyzer
  that recognizes it, by the name it had before somebody copied it (`web.config.bak`) or by how it starts (JSON, a `<configuration>`, `#!/bin/sh`, `name = value` lines), and otherwise to `text`.
* **Archives are opened.** Zip, gzip and tar, also inside each other, and files that are zip inside, such as `.docx`, `.xlsx`, `.jar` and `.nupkg`. A finding's file is then `C:\backup\site.zip!/app/web.config`.
  Nothing is unpacked to the disk. Because an archive can be made to fill a computer (a zip bomb), each one on the disk is stopped at 4 archives inside each other (`--archive-depth`; 0 opens none),
  1024 MB unpacked (`--archive-mb`) or 100,000 files (`--archive-files`). What counts is what really comes out, not what the archive says. One that is stopped, damaged or password-protected
  is listed among the scan's errors, so somebody can look at it. Remediation scripts don't change archives.
* **What is left out is said.** Programs, pictures and other files that aren't text, formats it can't open (7z, RAR, PDF, older Office files), files in use, files that are only in the cloud (OneDrive; reading would download them),
  links that aren't followed, and folders such as `node_modules`. The host's metadata has their number per kind under `skipped`, with examples; `--skipped <file>` lists every one on the scanned computer.
* **By name and by format.** A name such as `DB_PASS` or `ClientSecret`, or one of about 50 key formats (AWS, GitHub, Slack, Stripe, Azure SAS...). Some formats count only beside a keyword, such as `datadog`,
  and only when the value looks random. Placeholders, variables (`$pw`, `%PW%`, `${TOKEN}`) and samples from manuals are left out.
* **Any depth.** Folders have no limit, settings can be nested 1000 deep, and JSON or base64 inside a setting is opened, up to 8 layers.
* **The login and server** come from the settings beside a password: `DB_HOST` and `DB_USER` for `DB_PASSWORD`.
* **One queue for everything.** When a file names another file or a folder, the analyzer that reads it adds that to the same queue as the folders of the scan, wherever it is. What was scanned already is passed over, however many files name it.
  The details of a credential show which file led to it (**Linked from**), and the host's details list the added folders with the others. Never added: places on other computers, a whole drive, home or system folder, and what a file inside an archive names.
  `--no-follow-links` turns it off.
* **Links are followed once.** A symbolic link or junction puts the place it leads to in the queue, so nothing is read twice and a loop ends by itself. Findings there are listed by their real place, with the link as **Linked from**.
  A folder that you, IIS or a configuration names keeps that name, also when it is a link: a site's `current` leads to another release after an update, and Rekey still sees that it is the same site.
  Links to other computers, whole drives, home and system folders, folders that are left out, and links that lead nowhere are only counted under `skipped`. A drive that is mounted in a folder is scanned like any folder.
  A file with two names (a hard link) is listed under both, as one credential. `--no-follow-links` leaves links out too, except one that you name with `--root`.
* **Read once.** All the analyzers that take a file get the same text. Files over 10 MB are read in overlapping pieces, so memory use doesn't grow with the file;
  up to four pieces are analyzed at once, on at most half of the processors. JSON, XML and YAML need their structure: over 10 MB they are only searched for
  `name: "value"` pairs and known formats, and the file is listed under the errors. Files over 2 GB are skipped (`--max-file-mb`), and listed too.
* **Encodings:** UTF-8, UTF-16 and UTF-32 with or without a byte order mark, and the computer's older ("ANSI") encoding.
* **Nothing is tried out.** The gatherer never uses a key or password it finds, and sends nothing to the service it belongs to.

### Where it looks

Without `--root`, the gatherer scans what this computer has:

| | Windows | Linux |
|---|---|---|
| Always | IIS configuration and the folder of every IIS site, .NET Framework configuration, user-secrets of every profile | user-secrets of every profile |
| Web servers, if installed | Apache, nginx, Tomcat, WampServer, XAMPP, Laragon, Bitnami: found by their service or their usual folder on the system drive | nginx, Apache, Caddy, Tomcat, LAMPP, Bitnami: found by their configuration folders |
| Sites | The folders that the configuration of those servers names | The same, plus `/var/www` and similar, and the folders and environment files that systemd and supervisor services name |
| By port | Programs that listen on a usual web port (80, 443, 3000, 5000, 8000-8999 and similar), if they are one of those web servers or have .NET settings beside them | The folder such a program works in, and the scripts on its command line |

* **Ports** are read from the system's own list. Nothing is connected to, and only programs running at that moment are seen.
* **Run it as administrator or root.** Without that, other accounts' files and programs can be out of reach. The gatherer says so, and the viewers show a warning for that host.
* A folder such as `/`, `/etc`, `/opt` or someone's whole home folder is never scanned because a configuration names it.
* **Environment variables that Windows keeps in the registry** are read too: those of the computer, of users who are signed in, and of services. On Linux they are in files; of running programs only the *names* of their variables are looked at.
* On Linux, the current folder is scanned when no website or service is found.
* **Analyzers can add folders**: one that you [add](src/Analyzers/3rdParty/README.md#folders-to-scan) can name where its files usually are. `rekey-scan --list-analyzers` shows them.
* For scripts and SQL files elsewhere, add [folders of your own](#a-gatherer-with-its-config-built-in): they are scanned besides everything above. Or name a folder with `--root` for one run, which replaces everything above.

### Who trusts an SSH key

A stolen SSH key is as bad as the servers that let it in. So the gatherer also notes which keys may log in to its computer, for every account: `~/.ssh/authorized_keys`, `authorized_keys2`, Windows' `administrators_authorized_keys`, and
where else `sshd_config` says they are. It does so whatever folders are scanned. Rekey compares them with the private keys it found:

* The details of a private key and the Markdown report show its public fingerprint, and **Gets in**: each account and server that trusts it.
* After you replaced a key, they warn while a server still lets the old one in. That server has to be scanned again before it shows that the old key is gone.
* **Only fingerprints are taken**, the same as `ssh-keygen -l` shows, with the comment behind the key. Of options in front of it, only that there are some: a command there can hold a password. The keys are never tried.
* **Not known:** computers that weren't scanned, Git servers and other services, accounts the gatherer couldn't read (the host's warnings name them), keys that a program hands out (`AuthorizedKeysCommand`, also a warning), and logins by certificate.
  An old-style PEM key with a passphrase needs its `.pub` file beside it.

[Remediation scripts](#remediation-scripts) change nearly all of these; private keys, archives and encrypted sections are listed with what to do by hand.

## Host metadata

Before scanning, metadata providers record facts about the machine and the run in the bundle: host name, FQDN (from the computer's domain, DNS, or else the network connection's DNS suffix; `fqdnSource` says which), domain,
OS, architecture, uptime, time zone, user and elevation, every network interface (addresses and prefixes, MAC, gateways,
DNS servers, DNS suffix, DHCP, like `ipconfig /all`), the DNS search list, installed .NET SDKs, and the gatherer's version
and exact arguments. The `gatherer` section also says who ran it on which computer (`runBy`: user, machine, FQDN; with `sudo`, also the person behind root) and who made its config (`configCreatedBy`).
The intake adds its own `intake` section when it stores the bundle: its user, machine and FQDN, and when. `config/intake.json` holds who set it up (`setUpBy`). Environment variables are not collected (they often hold secrets).

The open TCP ports are recorded too, each with its address and the program behind it, from the system's own list (nothing is connected to). A program's command line isn't, since it can hold a password.
Host details in both viewers have them in a section of their own, beside the metadata: `443 (https)`, `465 (urd, submissions)`, whether the network can reach it, and the program. The names say what a port is usually for, and pointing at them shows the descriptions.
They come from [IANA's registry](https://www.iana.org/assignments/service-names-port-numbers), kept word for word in `src/Rekey.Store/ports.tsv`, with corrections in `HostPorts.cs` where another program is what people
really meet there (1521 is Oracle's, though registered to nCube). Without administrator or root rights, the programs of other accounts can show as unknown.
To get the registry's newest version, run `dotnet run scripts/ports.cs` in the source folder. It shows what changed, and publishing puts the new file in the programs.

```sh
rekey host-info --db findings.db WEB01          # newest bundle; --all for every bundle from that machine
```

Add a provider like an analyzer: a public class implementing `IMetadataProvider` (in `Rekey.Core/Metadata`)
is discovered automatically; its section appears under its `Name`.

## Viewing findings (web and desktop)

Two viewers get everything from one API of `rekey serve`, so they behave the same: three tabs (Credentials, Groups, Hosts), Project, Allowed hosts, and DNS and linking panels (on the left), a Details panel about the credential or host picked last (where a credential was found, linked logins and status history; or a host's warnings and what the gatherer recorded about it), a Remediation panel, a Getting started panel, set status for one, several or a whole linked group, link and unlink, DNS suffixes and aliases, and preview or apply linking.

A small cloud marks what has to do with Azure (blue, with a keyhole) or AWS (orange, with a list). **About** at the top says which version this is and who made it.

**Getting started** lists the steps from an empty project to replaced credentials. It ticks off what the open project already has, and its buttons go to the place each step is about. When servers get secrets from AWS or Azure, the order is: replace their access first, look which secrets it could read, then rotate the secrets. It is in front on the right while a project has no bundles yet. Picking a row brings Details to the front. The title of the window or browser tab names the open project and how many credentials are left to rotate.

The credentials list can be grouped by credential type, host it was found on, server it logs in to, or status; click a heading to collapse it. By host, a credential found on several machines is listed under each one, and it still counts once when you set a status or link.

Linked groups can be managed in both viewers:

* On the Credentials tab, pick two or more rows and **Link**; **Unlink** takes the picked rows out of their groups. Click a row's colored group number to pick every row in that group.
* On the **DNS and linking** panel, preview matches by DNS, by same secret or by same setting, check the ones you want, and **Apply checked**.
* On the Groups tab, name a group, merge several, set a status on all of a group, remove one credential, or dissolve the group.
* **Undo** steps back through the last 20 linking changes made since the viewer started (not status changes).
* Ingest never links on its own, unless automatic linking is turned on. With it on, a pair you unlink is linked again by the next ingest if it still matches.

```sh
rekey serve --config config/intake.json --gui            # web viewer (Blazor) in your browser
rekey serve --config config/intake.json --gui desktop    # desktop viewer (Avalonia), Windows, macOS or Linux
rekey serve --config config/intake.json --gui none       # intake and API only
rekey-desktop --config viewers/desktop.json              # desktop viewer on its own, while 'rekey serve' runs
rekey viewer-config --dir . --name laptop                # a config for one more viewer, for 90 days (--days); 'rekey api-token revoke laptop' takes it back
rekey viewer-config --dir . --name auditor --read-only   # one that can look and change nothing
```

* No viewer opens the database itself. They ask the API over HTTPS on 127.0.0.1 only (port 8445; `--api-port` or `apiPort` in intake.json changes it), so `rekey serve` must be running. The API answers only a viewer with a valid **viewer config**: its address, its certificate's SHA-256 and a token. Setup makes `viewers/desktop.json`, and `rekey serve` hands it to the viewer it opens. **It opens every finding: keep it as private as the keys.** [More on this, also about antivirus that opens HTTPS](docs/docker.md#how-viewers-get-the-findings).
* **For developers:** `api help` in the window of a running `rekey serve` opens a page ([Scalar](https://scalar.com), dark) that lists every call of the API and can try them. It needs a token: make one with `rekey viewer-config --name <you>`, and revoke it afterwards. The calls work on the real findings. It is a REST API: `GET` and `QUERY` only read, and `POST`, `PUT`, `PATCH` and `DELETE` change something. [`QUERY`](https://www.rfc-editor.org/rfc/rfc10008) is a `GET` with a JSON body, for example `QUERY /api/v1/credentials` with a filter. Nothing on the page is loaded from or sent to the internet. In Docker, start with `scripts/docker-up.sh -i` and type it there.
* The default comes from `"gui"` in intake.json (`none`, `web` or `desktop`); `--gui` overrides it. `--gui-port` (default 8444, or 8445 when the intake has 8444; never the same port as the intake), `--gui-bind` (default 127.0.0.1) and `--no-browser` tune the web viewer. `--desktop-path` or `REKEY_DESKTOP` points to rekey-desktop when it isn't next to rekey.
* The web viewer listens on 127.0.0.1 only, on its own port, separate from the intake port gatherers use. Its link holds only a random id that works once, for 15 minutes; the browser gets an HttpOnly, SameSite=Strict cookie for it, which stops working when nobody clicks or types there for an hour. For another browser, or after a restart, type `gui` in the window of `rekey serve`, or run `get-viewer` in Docker, for a new link. Other sites can't call it (Origin check, strict Content-Security-Policy, no framing). Binding anything other than loopback switches it to HTTPS with the intake certificate.
* When the program behind the web viewer stops, the page shows the command that started it, with a button to copy it. Run it and open the new link it prints. In Docker it shows the `docker compose` command instead.
* In Docker the intake, the API, the web viewer and the builder of gatherers each have their own container. Compose publishes the web viewer on the host's 127.0.0.1:8544 only. `docker compose exec intake get-viewer` shows the link. Set `INTAKE_GUI=none` in `.env` to turn it off.

### Panels

Getting started, Allowed hosts, Details, DNS and linking, Azure, AWS, Remediation and Project are panels you can put where you want, in both viewers. At the start Details is open on the right with Remediation and Getting started as tabs behind it, and Allowed hosts, DNS and linking, Azure, AWS and Project are hidden at the left edge: click a name to show it. In the desktop viewer it slides out over the list, and the pin in its title bar keeps it open. Drag one by its title or tab, or use its ▾ menu:

* **Pop out** gives it a window of its own (desktop) or a browser tab of its own (web). It keeps showing what you select in the list. Double-clicking a row pops out Details. **Put back**, or closing it, returns it to where it was. The browser may ask to allow pop-ups for the viewer.
* **Open as tab** puts it among Credentials, Groups and Hosts; **Put beside the list** undoes that.
* **Hide at the edge** leaves only its name there (the pin in the desktop viewer does the same).
* The web viewer also has **Float here**: over the list, in the same page.

**Layout ▾** at the top puts all panels in tabs, beside the list, or at the edges, or just those of one side in tabs. **All panels as tabs** puts them in the order of the work, so you can go through them from left to right: Getting started, Allowed hosts, Hosts, Credentials, Details, DNS and linking, Groups, Azure, AWS, Remediation, Project. It also closes everything you popped out, which puts those panels back, and resets the layout. The web viewer remembers the layout in the browser; the desktop viewer starts with the usual one. On a narrow screen the web viewer makes every panel a tab.

With several rows selected (desktop) or checked (web), Details shows one credential, and says that a new status goes to all of them. What you typed on a panel stays when you move it; on Remediation it is cleared when you pick other credentials.

### Markdown

* **Show Markdown** on the details panel (both viewers) shows the credential as a formatted report; switch to **Markdown text** to see or select the source. It stays on as you pick other credentials.
* **Copy as Markdown** copies one credential.
* **Confidence filter** (both viewers, or `rekey list --confidence medium`) leaves out findings that may only look like a password. They stay in the project. One that later turns up in a settings file becomes more certain.
* **Export Markdown report** (both viewers, or `rekey export --format markdown -o report.md`) writes every credential: summary, counts by status, a table of all credentials, linked groups, hosts, web farms, then each credential's details, where it was found and history.
* No secret is in a report, and host-supplied text is escaped so it can't add links, images or HTML. A report is safe to attach to a ticket.

## Security

* Private networks only, with no option to turn it off. (Only hashes go out, to public time servers; `rekey setup --no-timestamp` stops that too.) For a remote site, use a VPN or carry the encrypted bundle by hand.
* Bundles are always encrypted to the analyst's public key; the gatherer can't open its own output.
* Secrets never leave the computer they are on. Bundles and the database hold a [slow, salted hash](docs/security-plan.md#hashes-instead-of-secrets) and the length; the database encrypts the hash too. Neither is shown or logged.
* Keep a firewall in front of the intake, and never publish its port.

The [security plan](docs/security-plan.md) has the threat model, every protection, an operator checklist and the known limits.

## Layout

```
src/Rekey.Core             models, scanner, bundle encryption, what analyzers build on
src/Analyzers/             one project per analyzer that comes with Rekey
src/Analyzers/3rdParty/    analyzers of your own, an example to start from, and two for cloud vaults; not in a gatherer until you add them
src/Rekey.Store            Dapper storage: SQLite/SQLCipher, PostgreSQL, SQL Server; linking; remediation scripts
src/Rekey.Gatherer         the gatherer (rekey-scan)
src/Rekey.Tool             rekey (CLI, setup, HTTPS intake, API, gatherer builder, Blazor web viewer)
src/Rekey.Desktop          rekey-desktop (Avalonia desktop viewer)
tests/Rekey.Tests          xUnit tests (all secrets are fake). Change the files in Samples as you like: no test expects a value from them
tests/Rekey.Desktop.Tests  headless render of the desktop viewer (REKEY_SCREENSHOTS=dir keeps PNGs)
docs/                      Docker guide, security plan
scripts/                   Docker, setup, publishing
Dockerfile, docker-compose.yml, docker/    the images, the containers, and what runs in them
```

Tests run on SQLite always; set `REKEY_TEST_POSTGRES` (or `REKEY_TEST_SQLSERVER`) to a connection string to run the store tests on that server too.

Avalonia's build tasks try to send anonymous build telemetry; set `AVALONIA_TELEMETRY_OPTOUT=1` (the publish scripts do) to turn that off. `DOTNET_CLI_TELEMETRY_OPTOUT=1` does the same for the .NET CLI.
