# Running with Docker

Designed by [Jay Asbury](https://github.com/vbjay) with [Claude](https://claude.com/claude-code).

One command builds everything, sets up a deployment and starts it. Nothing else has to be installed: the .NET SDK is inside the image.

* [First start](#first-start)
* [What runs](#what-runs)
* [Ports and settings](#ports-and-settings)
* [The deployment folder](#the-deployment-folder)
* [Letting other servers send bundles](#letting-other-servers-send-bundles)
* [Gatherers](#gatherers)
* [Viewers](#viewers)
* [Logs and traces](#logs-and-traces)
* [Choosing a database](#choosing-a-database)
* [Everyday commands](#everyday-commands)
* [Updating](#updating)
* [Backup and restore](#backup-and-restore)
* [Starting over](#starting-over)
* [How the containers are locked down](#how-the-containers-are-locked-down)
* [When something goes wrong](#when-something-goes-wrong)

## First start

You need Docker Engine with the compose plugin, on Linux or in WSL. In an Ubuntu or Debian WSL without Docker, `scripts/setup-wsl-docker.sh` installs both from Docker's own
repository. It does nothing when they already work, and `--check` only reports. From Windows:

```powershell
wsl -d Ubuntu -- bash scripts/setup-wsl-docker.sh
```

Then, in the source folder:

```sh
scripts/docker-up.sh           # build, set up, start, and show the links
scripts/docker-up.sh --open    # the same, then open the web viewer, the log viewer and the desktop viewer
```

The first run takes some minutes: it builds the image and makes a default gatherer. It creates `~/credrem` with new keys and secrets, a PostgreSQL database in Docker, and an intake that only this computer can
reach. **Back up `~/credrem/secrets` and `~/credrem/keys` now**; without them nothing can be decrypted.

By hand it is `docker compose up -d --build`, then `docker compose exec intake get-viewer` for the links.

After the first run, run `docker compose` in the deployment folder (`~/credrem`), which has its own `docker-compose.yml` and `.env`. `scripts/docker-up.sh` always runs from the source folder and finds
the deployment itself.

In WSL, keep a window open while the intake runs: Windows can shut WSL down, containers included, soon after the last one closes.

## What runs

| Service | Runs | What it does |
| --- | --- | --- |
| `setup` | first, then stops | Creates the deployment when there is none, otherwise checks it. Has no network. |
| `intake` | always | Receives bundles over HTTPS, watches the inbox, decrypts and stores. Also serves the web viewer and builds gatherers. |
| `seq` | always, unless turned off | [Seq](https://datalust.co/seq), to search logs and traces. |
| `seq-key` | once per start | Gives Seq the API key that setup made. That key can only add logs. |
| `db` | always, unless another database was chosen | PostgreSQL, for the findings. It can't reach the internet. |
| `gatherer` | when you ask for it | Scans a folder of this computer: see [Gatherers](#gatherers). |

`setup` and `seq-key` showing as *exited (0)* is normal.

## Ports and settings

| Port | For | Reachable from |
| --- | --- | --- |
| 8543 | intake (HTTPS) | your private network |
| 8544 | web viewer | this computer only |
| 8545 | Seq | this computer only |
| 8550 | PostgreSQL, for the desktop viewer | this computer only, with its password |

They differ from the ports used without Docker (8443 and 8444) and from the usual ones of Seq (5341) and PostgreSQL (5432), so all of them can run side by side.

Settings are variables. For the first run, put them in front of the command; afterwards they are in `.env` in the deployment folder.

| Variable | Default | Meaning |
| --- | --- | --- |
| `CREDREM_DIR` | `~/credrem` | Deployment folder. A full path, not on a Windows drive (`/mnt/c`). |
| `CREDREM_PUBLIC_HOST` | `localhost` | Name gatherers use for this computer. First run only. |
| `CREDREM_UID`, `CREDREM_GID` | `1000` | The user the containers run as, who owns the files. |
| `INTAKE_PORT`, `GUI_PORT`, `SEQ_PORT`, `DB_PORT` | 8543, 8544, 8545, 8550 | Ports on this computer. |
| `INTAKE_GUI` | `web` | `none` turns the web viewer off. |
| `SEQ_REPLICAS`, `DB_REPLICAS` | `1` | Set by setup when Seq or PostgreSQL isn't wanted; don't change them by hand. |
| `CREDREM_LOG_LEVEL` | (empty) | `Debug` or `Verbose` shows more in `docker compose logs`. A deployment made before this setting needs setup run again once. |

```sh
CREDREM_DIR=/opt/credrem CREDREM_PUBLIC_HOST=intake.example.com scripts/docker-up.sh
```

To change ports, database or names of an existing deployment, run setup again with only what should change; it keeps the rest. Then recreate the containers:

```sh
scripts/setup.sh ~/credrem --port 9543 --gui-port 9544 --seq-port 9545 --db-port 9550
cd ~/credrem && docker compose up -d --force-recreate
```

Gatherers have the intake's address and port inside. Build them again after changing either.

To choose everything before the first run, build the image and run setup yourself:

```sh
docker build --target intake -t credrem/intake:latest .
scripts/setup.sh /opt/credrem --provider Sqlite --public-host intake.example.com --dns-suffix corp.example.com
cd /opt/credrem && docker compose up -d
```

Add `--no-timestamp` if the gatherers must not contact the [public time servers](security-plan.md#on-the-target-machine), which get hashes only. It works on an existing deployment too.

With the .NET SDK, `credrem setup --dir /opt/credrem --mode docker` does the same without the image. On Windows with Docker Desktop, use `scripts\setup.ps1 -Dir C:\credrem` for that step. It also locks the folders to your account.

## The deployment folder

| Folder | Holds | In the intake |
| --- | --- | --- |
| `secrets/` | database key, key and certificate passwords, the passwords of PostgreSQL and Seq | read-only |
| `keys/` | the private key that opens bundles, and the key that signs gatherer configs | read-only |
| `tls/` | the intake's certificate | read-only |
| `config/` | `intake.json`, upload tokens (only their hashes) | writable |
| `inbox/` | arriving bundles, then `processed/` and `failed/` | writable |
| `data/` | the SQLite database, if you chose that | writable |
| `gatherers/` | gatherer configs and finished programs. **They hold upload tokens.** | writable |

Beside them are `docker-compose.yml` and `.env`. Setup replaces the compose file when it is run again and keeps the old one as `docker-compose.yml.old`.

Two things live in Docker volumes instead: **the findings, in PostgreSQL (`credrem_pgdata`)**, and Seq's logs (`credrem_seqdata`).

## Intake and gatherer on different sides

The intake and the gatherer can each run in Docker, in WSL or in Windows on the same computer. Use the config as it is: when its address means "this computer" (`localhost`, or the computer's own name), the gatherer
also looks on the other side, and says which address it used. It sends only to the intake whose certificate is in its config, so another program on that port gets nothing.

| Intake | Gatherer | How it gets there |
| --- | --- | --- |
| Docker in WSL | Windows | `localhost:8543`, which Windows passes on to WSL |
| Docker | WSL, Linux, or the `gatherer` container | `localhost:8543` |
| `credrem serve` in Windows | WSL, or the `gatherer` container there | Windows' address as WSL sees it (the default gateway) |
| `credrem serve` in WSL or Linux | the `gatherer` container | `localhost:8443` |

* For an intake in Windows, Windows' firewall must let WSL in. If the gatherer can't connect, run this once in an administrator PowerShell: `New-NetFirewallRule -DisplayName 'credrem intake (WSL)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8443 -RemoteAddress 172.16.0.0/12`
* Antivirus in Windows that scans HTTPS replaces the intake's certificate, also on `localhost`, and the gatherer then refuses to send. Add the intake's address (such as `https://localhost:8543`) to its exceptions.
* The compose file runs the gatherer on the host's network. A container you start yourself on Docker's own network finds an intake in Docker, but one in Windows only by its name or address, not by `localhost`.

## Letting other servers send bundles

A default deployment answers to `localhost`. For other servers, give it the name or address they use:

```sh
scripts/setup.sh ~/credrem --public-host intake.example.com
cd ~/credrem && docker compose up -d --force-recreate
```

The name must lead to a private address, and port 8543 must be open in this computer's firewall for those servers only. Never publish it to the internet: the intake refuses internet addresses, but behind
Docker Desktop or a proxy it sees the forwarder's private address instead of the sender's. In WSL, other computers can only reach the intake when Windows forwards the port
(or with WSL's mirrored networking).

## Gatherers

Setup makes `gatherers/default/credgather.exe` with the config inside. Copy that one file to a server and run it as administrator. For a Linux server, build one with `--runtime linux-x64` (below) and run it with `sudo`.

For another one, use **Get gatherer** in either viewer, or:

```sh
docker compose exec intake dotnet /app/credrem.dll build-gatherer --dir / --name site-a --runtime win-x64 --current
```

It needs no internet access: the image holds the source and every package. Builds happen in memory (about 500 MB each), so the container's disk stays read-only.

To scan folders of this Linux host in a container instead (it only sees `SCAN_PATH`, so it can't find websites by itself):

```sh
GATHER_CONFIG=./gatherers/default.json SCAN_PATH=/var/www GATHER_HOST=$(hostname) docker compose --profile gather run --rm gatherer
```

`docker-up.sh` passes on your user name and this computer's full name, which new gatherers and received bundles record. With plain `docker compose up`, set `CREDREM_HOST_USER` and `CREDREM_HOST_NAME`
yourself, or the container's own made-up names are recorded.

## Viewers

```sh
docker compose exec intake get-viewer     # links of the web viewer and Seq, and Seq's password
scripts/desktop-wsl.sh                    # desktop viewer in WSL or on a Linux desktop
```

The web viewer's link holds an access token that changes on every start. Without it, every request is refused.

`desktop-wsl.sh` builds the desktop viewer in Docker, opens it and returns. It needs WSLg for the window (`wsl --update`), and says which libraries are missing. It reaches the bundled
PostgreSQL on port 8550 of this computer, so the containers must be running. A deployment with PostgreSQL from before that port existed needs `scripts/setup.sh ~/credrem` and `docker compose up -d` once.

`scripts/docker-up.sh --open` opens all three. When one can't open, the others still do, and the script ends with exit code 1.

## Logs and traces

```sh
docker compose logs -f intake       # as they happen
docker compose logs setup           # what the first run did
```

Seq has more: http://localhost:8545, user `admin`, password in `secrets/seq/admin_password.txt` (`get-viewer` shows it). Besides log lines it gets **traces**: every upload is one tree of timed steps, from the request
through decrypting and storing to finding rotated secrets. Useful searches:

| Search | Finds |
| --- | --- |
| `BundleId = '<id>'` | everything about one bundle |
| `Outcome = 'Refused'` | uploads and connections that were turned away |
| `Outcome = 'NotLoaded'` | held bundles, with the reason |
| `@Level = 'Error'` | failed steps |
| `has(@Start) and @Elapsed > 1s` | slow steps |

How much is kept is set in `config/intake.json`; restart the intake afterwards:

* `logLevel` for Seq: `Debug` by default. `Verbose` adds every viewer refresh and every SQL statement (without its values), which is a lot.
* `consoleLogLevel` for the console: `Information` by default. `CREDREM_LOG_LEVEL` in `.env` wins over it.

Gathered secrets, tokens and keys are never logged, at any level. The gatherer never talks to Seq, because it runs on servers that may be compromised. Use `credgather --verbose` to see its steps; how long each part of a scan took is
in the host's metadata under `timings`.

To do without Seq: `scripts/setup.sh ~/credrem --no-seq`. To use one you already have on your private network, add `--seq-url http://seq.corp.example:5341 --seq-api-key-file key.txt` instead.
Uploads and the viewers work while Seq is down, and what is logged meanwhile is sent when it is back, if that isn't too long. Compose accepts [Seq's license](https://datalust.co/doc/eula-current.pdf) for you; the free one
is for one user.

## Choosing a database

| `--provider` | What runs |
| --- | --- |
| `Postgres` (default) | A PostgreSQL container, with its data in the volume `credrem_pgdata`. |
| `Sqlite` | One encrypted file, `data/findings.db`. |
| `Postgres` with `--postgres-connection-file` | A PostgreSQL server you already run. |
| `SqlServer` with `--sqlserver-connection-file` | A SQL Server you already run. |

Secret values are encrypted by credrem in all of them. With SQLite the whole file is encrypted; the others hold host names, logins and paths in clear.
Only SQLite has the viewers' export and import of projects. A new project works with all of them; with PostgreSQL, [make a backup](#backup-and-restore) first.

An existing deployment keeps its database. Running setup with another `--provider` starts an empty one: the findings are not copied.

## Everyday commands

In the deployment folder:

```sh
docker compose ps                      # what is running
docker compose up -d                   # start
docker compose stop                    # stop, keep everything
docker compose restart intake          # after editing config/intake.json
docker compose down                    # remove the containers; your data stays
docker compose exec intake dotnet /app/credrem.dll token list --dir /
docker compose exec intake dotnet /app/credrem.dll token revoke site-a --dir /
docker compose exec intake dotnet /app/credrem.dll accept <bundle id> --dir /
```

A bundle carried by hand goes in `inbox/`. Copy it under another name and rename it to `.credbundle` when it is complete.

## Updating

After getting new source code, run `scripts/docker-up.sh` again. It rebuilds the image, brings the deployment's files up to date, and restarts. By hand:

```sh
docker compose build intake                          # in the source folder
docker compose up -d                                 # in the deployment folder
```

`up` also looks for the newest Seq and the newest PostgreSQL 19 once a day (`pull_policy: daily`), and restarts them when there is one. To look right now, use `docker compose up -d --pull always`. When that look is due and you are offline, plain `up` stops with an error: add `--pull missing`. `scripts/docker-up.sh` does that by itself.

 Build gatherers again when you want them to have the new version too.

An older deployment gets this version's compose file on the next `scripts/docker-up.sh`, or after running `docker compose up -d` twice; yours is kept as `docker-compose.yml.old`. `setup --force` makes a new certificate and compose file, but never new keys or passwords for your data.

### A newer PostgreSQL

Fixes for version 19 come by themselves. A new major version can't open the data of an older one: the `db` container then stops, changes nothing, and says so in `docker compose logs db`.
Move the data once, with the earlier compose file that setup kept:

```sh
cd ~/credrem && docker compose down
docker compose -f docker-compose.yml.old --profile postgres up -d --wait db
(umask 077; docker compose -f docker-compose.yml.old exec -T db pg_dump -U credrem credrem > credrem.sql)
docker compose -f docker-compose.yml.old --profile postgres down
```

Check that `credrem.sql` ends with `PostgreSQL database dump complete`. Only then delete the old data with `docker volume rm credrem_pgdata`, and load the file as in [Backup and restore](#backup-and-restore).

Behind a proxy that opens HTTPS, give the build its certificate: `docker build --secret id=extra_ca,src=proxy-ca.crt --target intake -t credrem/intake:latest .`

## Backup and restore

Stop the intake first, so nothing changes meanwhile. The database is in a Docker volume, so save it into the folder (not with SQLite, whose file is already there):

```sh
cd ~/credrem && docker compose stop intake
(umask 077; docker compose exec -T db pg_dump -U credrem credrem > credrem.sql)
sudo tar czpf /safe/place/credrem-$(date +%F).tgz -C ~ credrem
docker compose start intake
```

That archive opens everything: store it encrypted, off this computer. Then delete `credrem.sql`.

To restore, unpack it in the same place. With PostgreSQL, load the database before the intake starts, into a new volume:

```sh
cd ~/credrem && docker volume create credrem_pgdata
docker compose up -d --wait db
docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -U credrem credrem < credrem.sql
```

Then run `scripts/docker-up.sh` in the source folder.

## Starting over

`docker compose down -v` removes the containers and Seq's logs. It does **not** touch the deployment folder or the Postgres volume, so your findings and keys survive it.
One exception: when the first start was a plain `docker compose up` instead of `scripts/docker-up.sh`, `down -v` in the source folder deletes the PostgreSQL volume too.

`scripts/docker-up.sh` never replaces a database that is there. Only when the volume is missing does it make an empty one, and it says so; keys, settings and gatherers stay the same.

To delete everything, as if it had never run:

```sh
scripts/docker-reset.sh                  # in the source folder; CREDREM_DIR=<folder> before it for another deployment
```

It lists what it found and asks you to type `reset` (`--yes` skips that). Then it deletes the containers, their networks and volumes (Seq's logs, the bundled Postgres), the credrem and Seq images, the desktop viewer built by `desktop-wsl.sh`, and the deployment folder. The next `scripts/docker-up.sh` sets everything up as if for the first time.
It leaves other Docker projects alone, and stops without deleting anything when the folder isn't a deployment or the containers belong to another one. Docker's build cache and the `postgres` image stay, since other projects can use them.

**There is no way back.** Bundles made for that deployment can never be opened again, and its gatherers stop working. Make a backup first if you may need them.

## How the containers are locked down

* The intake, Seq and the gatherer run with a read-only disk, without extra rights, and can't gain any. The intake and Seq run as your user, not root.
* `setup` runs as root because Docker creates missing folders as root. It has no network, and hands what it makes to your user.
* The web viewer, Seq and PostgreSQL are published on 127.0.0.1 only. PostgreSQL asks for its random password there.
* The database has no way out to other computers, and Seq can't reach the database.
* Passwords and keys are files, not variables, so `docker inspect` doesn't show them.

Anyone in the `docker` group can do whatever root can on this computer, including reading `secrets/`. The [security plan](security-plan.md) covers the rest.

## When something goes wrong

Start with `docker compose ps -a` and `docker compose logs setup intake`.

| What you see | What to do |
| --- | --- |
| `belongs to user X, not Y` | Run compose in the deployment folder, where `.env` has the right user, or set `CREDREM_UID` and `CREDREM_GID`. |
| `was set up for port X, not Y` | The same: run compose in the deployment folder. |
| `is on a Windows drive` | Choose a `CREDREM_DIR` inside WSL. File permissions don't protect the keys on `/mnt/c`. |
| `port is already allocated` | Another program has it. Choose another port with `scripts/setup.sh`, see above. |
| The viewer says 401 | The link is from an earlier start. Get the new one with `get-viewer`. |
| `The intake has not started its web viewer` | It is still starting or has stopped: `docker compose logs intake`. |
| `external volume "credrem_pgdata" not found` | The database's volume was deleted. `scripts/docker-up.sh` makes an empty one; or restore a [backup](#backup-and-restore). |
| `this database was made with PostgreSQL ...` | See [A newer PostgreSQL](#a-newer-postgresql). |
| `password authentication failed for user "credrem"`, or `Docker still has the database of an earlier one` | The volume `credrem_pgdata` is from an earlier deployment. Put that one's folder back, or start over with `scripts/docker-reset.sh`. |
| `Seq doesn't accept the password` | Seq still has data from an earlier setup. The message says which volume to remove. |
| Logs only on the console | `docker compose logs seq seq-key`. The intake works without Seq. |
| `the certificate does not match` on a gatherer | It was built before the certificate changed (build it again), or antivirus on that computer opens HTTPS (exclude the intake there). |
| `Also tried https://...` on a gatherer | It found no intake on either side: see [Intake and gatherer on different sides](#intake-and-gatherer-on-different-sides). |
| A bundle was uploaded but isn't in the viewer | It is held. The warnings panel and `inbox/failed/` say why; `accept` loads it. |
| The desktop viewer doesn't open | `~/.local/share/credrem/desktop.log`. In WSL: `wsl --update`, then `wsl --shutdown`, which stops everything in WSL. |
