# Running with Docker

Designed by [Jay Asbury](https://github.com/vbjay) with [Claude](https://claude.com/claude-code).

One command builds everything, sets up a deployment and starts it. Nothing else has to be installed: the .NET SDK is inside the image.

* [First start](#first-start)
* [What runs](#what-runs)
* [Ports and settings](#ports-and-settings)
* [Where everything is kept](#where-everything-is-kept)
* [Without compose: docker run](#without-compose-docker-run)
* [Publishing the image](#publishing-the-image)
* [Intake and gatherer on different sides](#intake-and-gatherer-on-different-sides)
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

The first run takes some minutes: it builds the image and makes a default gatherer. It creates new keys, secrets and config in the Docker volume `credrem_config`, a PostgreSQL database in Docker, and an intake that only this
computer can reach. **[Back up the keys](#backup-and-restore) now**; without them nothing can be decrypted.

By hand it is `docker compose up -d --build`, then `docker compose exec intake get-viewer` for the links. Run `docker compose` in the source folder; `docker-up.sh` writes the ports and other settings to `.env` there.

To have the keys and config in a folder instead, put `CREDREM_DIR=/opt/credrem` in front of the scripts. That folder then gets its own `docker-compose.yml` and `.env`, and you run `docker compose` there.

In WSL, keep a window open while the intake runs: Windows can shut WSL down, containers included, soon after the last one closes.

## What runs

```mermaid
%%{init: {"flowchart": {"subGraphTitleMargin": {"top": 6, "bottom": 26}}}}%%
flowchart LR
  G["Gatherer<br/>on a server"]
  B["Browser"]
  DW["Desktop viewer<br/>outside Docker (optional),<br/>such as in Windows"]

  subgraph Docker
    subgraph SC["setup container<br/>image: credrem/intake"]
      S["credrem setup<br/>runs first, then stops"]
    end
    subgraph IC["intake container<br/>image: credrem/intake"]
      I["Intake<br/>port 8543"]
      W["Web viewer<br/>port 8544"]
      GB["Gatherer builder<br/>.NET 10 SDK"]
    end
    subgraph DC["desktop container<br/>image: credrem/desktop"]
      DV["Desktop viewer<br/>opens a window"]
    end
    subgraph PC["db container<br/>image: postgres:19-alpine"]
      P["PostgreSQL 19 server<br/>serves the database credrem<br/>port 8550"]
    end
    subgraph QC["seq container<br/>image: datalust/seq"]
      Q["Seq server<br/>log search website<br/>port 8545"]
    end
    CV[("Storage volume<br/>credrem_config<br/><br/>keys, secrets, config,<br/>inbox, gatherers")]
    PV[("Storage volume<br/>credrem_pgdata<br/><br/>files of the database<br/>credrem: the findings")]
    SV[("Storage volume<br/>credrem_seqdata<br/><br/>Seq's files:<br/>logs and traces")]
  end

  G -->|"encrypted bundles"| I
  B -->|"findings"| W
  B -->|"logs"| Q
  I -->|"adds findings (SQL)"| P
  W -->|"SQL"| P
  DV -->|"SQL"| P
  DW -.->|"SQL, port 8550"| P
  I -->|"sends logs"| Q
  P ==>|"reads and writes<br/>/var/lib/postgresql"| PV
  Q ==>|"reads and writes<br/>/data"| SV
  S ==>|"makes keys and config"| CV
  I ==>|"keys, config, inbox"| CV
  GB ==>|"finished gatherers"| CV
  DV ==>|"keys, config"| CV

  classDef program fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef viewer fill:#047857,stroke:#6ee7b7,color:#ffffff
  classDef storage fill:#b45309,stroke:#fcd34d,color:#ffffff
  classDef outside fill:#4b5563,stroke:#d1d5db,color:#ffffff
  class S,I,GB,P,Q program
  class W,DV,DW viewer
  class CV,PV,SV storage
  class G,B outside
```

Blue is a running program and green a viewer, each inside its container. Orange is storage on disk. Thin arrows are connections; thick arrows read or write files in a volume. The dotted one is optional: see [Viewers](#viewers).

**The database, step by step:** the image `postgres:19-alpine` holds only the PostgreSQL 19 program. The `db` container runs that program, which serves the database `credrem`. The intake and the viewers ask it over the network and never
touch its files. It keeps those files in the volume `credrem_pgdata`. So the image can be updated and the container removed, and the findings stay. Seq works the same way: program from the image `datalust/seq`, files in `credrem_seqdata`.

Not drawn: `seq-key`, which gives Seq its API key once per start, and that `db`, `seq` and `seq-key` can read their own password in `credrem_config`, and nothing else there.

| Service | Runs | What it does |
| --- | --- | --- |
| `setup` | first, then stops | Creates the deployment when there is none, otherwise checks it. Has no network. |
| `intake` | always | Receives bundles over HTTPS, watches the inbox, decrypts and stores. Also serves the web viewer and builds gatherers. |
| `seq` | always, unless turned off | [Seq](https://datalust.co/seq), to search logs and traces. |
| `seq-key` | once per start | Gives Seq the API key that setup made. That key can only add logs. |
| `db` | always, unless another database was chosen | PostgreSQL, for the findings. It can't reach the internet. |
| `desktop` | when you ask for it | The desktop viewer, in a window: see [Viewers](#viewers). |
| `gatherer` | when you ask for it | Scans a folder of this computer: see [Gatherers](#gatherers). |

`setup` and `seq-key` showing as *exited (0)* is normal.

## Ports and settings

| Port | For | Reachable from |
| --- | --- | --- |
| 8543 | intake (HTTPS) | your private network |
| 8544 | web viewer | this computer only |
| 8545 | Seq | this computer only |
| 8550 | PostgreSQL, for tools on this computer | this computer only, with its password |

They differ from the ports used without Docker (8443 and 8444) and from the usual ones of Seq (5341) and PostgreSQL (5432), so all of them can run side by side.

Settings are variables. For the first run, put them in front of the command; afterwards they are in `.env` beside `docker-compose.yml`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `CREDREM_DIR` | (empty: a Docker volume) | Keep keys and config in this folder instead. For the scripts. A full path, not on a Windows drive (`/mnt/c`). |
| `CREDREM_PUBLIC_HOST` | `localhost` | Name gatherers use for this computer. First run only. |
| `CREDREM_UID`, `CREDREM_GID` | `1000` | The user the containers run as, who owns the files. |
| `INTAKE_PORT`, `GUI_PORT`, `SEQ_PORT`, `DB_PORT` | 8543, 8544, 8545, 8550 | Ports on this computer. |
| `CREDREM_IMAGE`, `CREDREM_PULL_POLICY` | `credrem/intake:latest`, `never` | Use a [published image](#publishing-the-image) instead of building one: its name, and `missing`. |
| `INTAKE_GUI` | `web` | `none` turns the web viewer off. |
| `SEQ_REPLICAS`, `DB_REPLICAS` | `1` | Set by setup when Seq or PostgreSQL isn't wanted; don't change them by hand. |
| `CREDREM_LOG_LEVEL` | (empty) | `Debug` or `Verbose` shows more in `docker compose logs`. A deployment made before this setting needs setup run again once. |

```sh
CREDREM_PUBLIC_HOST=intake.example.com scripts/docker-up.sh
```

To change ports, database or names of an existing deployment, run setup again with only what should change; it keeps the rest. Then recreate the containers:

```sh
scripts/setup.sh --port 9543 --gui-port 9544 --seq-port 9545 --db-port 9550
docker compose up -d --force-recreate
```

Gatherers have the intake's address and port inside. Build them again after changing either.

To choose everything before the first run, build the image and run setup yourself:

```sh
docker compose build intake
scripts/setup.sh --provider Sqlite --public-host intake.example.com --dns-suffix corp.example.com
docker compose up -d
```

Add `--no-timestamp` if the gatherers must not contact the [public time servers](security-plan.md#on-the-target-machine), which get hashes only. It works on an existing deployment too.

In Windows with Docker Desktop, use `scripts\setup.ps1` with the same options. For a deployment in a folder, name it first: `scripts/setup.sh /opt/credrem --port 9543`, or `scripts\setup.ps1 -Dir C:\credrem ...`, which also locks
the folders to your account.

## Where everything is kept

| Docker volume | Holds | `docker compose down` | `docker compose down -v` |
| --- | --- | --- | --- |
| `credrem_config` | keys, secrets, certificate, config, inbox, gatherers | stays | **deleted** |
| `credrem_pgdata` | the findings, in PostgreSQL | stays | **deleted** |
| `credrem_seqdata` | Seq's logs | stays | deleted |

So `down` is safe, and `down -v` deletes everything: make a [backup](#backup-and-restore) first if you may need it. The one exception is a deployment in a folder (`CREDREM_DIR`): its keys are in that folder, so `down -v` there leaves the findings too, and deletes only the logs.

`credrem_config` has these folders:

| Folder | Holds | In the intake |
| --- | --- | --- |
| `secrets/` | database key, key and certificate passwords, the passwords of PostgreSQL and Seq | read-only |
| `keys/` | the private key that opens bundles, and the key that signs gatherer configs | read-only |
| `tls/` | the intake's certificate | read-only |
| `config/` | `intake.json`, upload tokens (only their hashes) | writable |
| `inbox/` | arriving bundles, then `processed/` and `failed/` | writable |
| `data/` | the SQLite database, if you chose that | writable |
| `gatherers/` | gatherer configs and finished programs. **They hold upload tokens.** | writable |

To look at or change something in it, copy it out and back. In the intake each folder is at `/`:

```sh
docker compose cp intake:/config/intake.json .
docker compose cp intake.json intake:/config/
docker compose restart intake
```

Settings that setup knows are better changed with `scripts/setup.sh`. With `CREDREM_DIR`, the same folders are in that folder, beside its `docker-compose.yml` and `.env`. Setup replaces the compose file there when it is run
again and keeps the old one as `docker-compose.yml.old`.

## Without compose: docker run

The normal setup is compose: separate containers that each do one thing, with PostgreSQL for the findings and Seq for the logs. Use this instead when you want just the intake, as one container and one command. It then keeps the findings
in an encrypted SQLite file in its volume, and its logs are in `docker logs credrem`. The first start sets up the volume with defaults and new keys; every later start uses them:

```sh
docker run -d --name credrem -p 8443:8443 -p 127.0.0.1:8444:8444 -v credrem:/deploy credrem/intake
docker exec credrem get-viewer
```

```mermaid
%%{init: {"flowchart": {"subGraphTitleMargin": {"top": 6, "bottom": 26}}}}%%
flowchart LR
  G["Gatherer<br/>on a server"]
  B["Browser"]

  subgraph Docker
    subgraph IC["credrem container<br/>image: credrem/intake"]
      I["Intake<br/>port 8443"]
      W["Web viewer<br/>port 8444"]
      GB["Gatherer builder<br/>.NET 10 SDK"]
    end
    V[("Storage volume<br/>credrem<br/><br/>keys, secrets, config,<br/>inbox, gatherers,<br/>SQLite database file:<br/>the findings")]
  end

  G -->|"encrypted bundles"| I
  B -->|"findings"| W
  I ==>|"keys, config, inbox,<br/>adds findings"| V
  W ==>|"reads findings"| V
  GB ==>|"finished gatherers"| V

  classDef program fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef viewer fill:#047857,stroke:#6ee7b7,color:#ffffff
  classDef storage fill:#b45309,stroke:#fcd34d,color:#ffffff
  classDef outside fill:#4b5563,stroke:#d1d5db,color:#ffffff
  class I,GB program
  class W viewer
  class V storage
  class G,B outside
```

You can still connect it to a PostgreSQL or Seq that runs elsewhere (below). The web viewer is the one to use here: `desktop-wsl.sh` is for compose.

To choose for yourself, run setup first, or again later to change something. It takes every option of `credrem setup`:

```sh
docker run --rm -v credrem:/deploy credrem/intake setup --public-host intake.example.com
docker run --rm -v credrem:/deploy credrem/intake setup --help
```

* Another port must be the same on both sides: `setup --port 9443 --gui-port 9444`, then `-p 9443:9443 -p 127.0.0.1:9444:9444`.
* A database or Seq you already run: `--postgres-connection-file`, `--sqlserver-connection-file`, `--seq-url`. Give the file with `-v /path/db.txt:/tmp/db.txt:ro`; setup copies it into the volume.
* Any credrem command: `docker exec credrem credrem token list`.
* A gatherer: `docker exec credrem credrem build-gatherer --name site-a --runtime win-x64 --current`, then `docker cp credrem:/deploy/gatherers/site-a .`. Or **Get gatherer** in the web viewer.
* Always keep `127.0.0.1:` in front of the viewer's port, or other computers can reach it.

Without a volume it doesn't start, since the keys would be lost with the container.

## Publishing the image

An image never holds anything from a volume, so nobody gets your keys, config, gatherers or findings. Everyone's own volume starts empty, and their first start fills it with their own.

| In the image | Not in it |
| --- | --- |
| credrem with the web viewer | keys, secrets, certificates, config, upload tokens |
| the .NET SDK, the gatherer's source code and the packages it needs, to build gatherers offline | gatherers that were built, bundles, findings |
| `docker-compose.yml`, as setup writes it into a folder | `.env`, the tests, git history |

**Whoever gets the image can read the source code in it.** `.dockerignore` keeps local deployments out of the build.

```sh
docker compose build intake
docker tag credrem/intake:latest registry.example.com/credrem/intake:latest
docker push registry.example.com/credrem/intake:latest
```

Others then use `docker run` as above. For PostgreSQL and Seq too, they need only `docker-compose.yml`, with this `.env` beside it, and `docker compose up -d`:

```
CREDREM_IMAGE=registry.example.com/credrem/intake:latest
CREDREM_PULL_POLICY=missing
```

Never publish your volume, or a container saved with `docker commit`.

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
scripts/setup.sh --public-host intake.example.com
docker compose up -d --force-recreate
```

The name must lead to a private address, and port 8543 must be open in this computer's firewall for those servers only. Never publish it to the internet: the intake refuses internet addresses, but behind
Docker Desktop or a proxy it sees the forwarder's private address instead of the sender's. In WSL, other computers can only reach the intake when Windows forwards the port
(or with WSL's mirrored networking).

## Gatherers

Setup makes `credgather.exe` with the config inside. Get it out of the volume, copy that one file to a server and run it as administrator:

```sh
docker compose cp intake:/gatherers/default/credgather.exe .
```

For a Linux server, build one with `--runtime linux-x64` (below) and run it with `sudo`.

For another one, use **Get gatherer** in either viewer, or:

```sh
docker compose exec intake credrem build-gatherer --name site-a --runtime win-x64 --current
docker compose cp intake:/gatherers/site-a .
```

It needs no internet access: the image holds the source and every package. The build works on a copy in memory (about 500 MB each), so the container's disk stays read-only. Only the config, its upload token and the finished program are written to the volume.

To scan folders of this Linux host in a container instead (it only sees `SCAN_PATH`, so it can't find websites by itself):

```sh
GATHER_NAME=default SCAN_PATH=/var/www GATHER_HOST=$(hostname) docker compose --profile gather run --rm gatherer
```

On another Linux server, which has no deployment, give the container a gatherer config as a file. Copy that from here first (`docker compose cp intake:/gatherers/site-a.json .`), and the image:

```sh
docker run --rm --network host --cap-drop ALL --cap-add DAC_READ_SEARCH -v /etc/machine-id:/etc/machine-id:ro \
  -v ./site-a.json:/config/gatherer.json:ro -v /var/www:/scan:ro -v ./outbox:/out \
  credrem/gatherer --config=/config/gatherer.json --root=/scan --host-name=$(hostname) --out=/out/$(hostname).credbundle
```

`docker-up.sh` passes on your user name and this computer's full name, which new gatherers and received bundles record. With plain `docker compose up`, set `CREDREM_HOST_USER` and `CREDREM_HOST_NAME`
yourself, or the container's own made-up names are recorded.

## Viewers

```sh
docker compose exec intake get-viewer     # links of the web viewer and Seq, and Seq's password
scripts/desktop-wsl.sh                    # desktop viewer in WSL or on a Linux desktop
```

The web viewer's link holds an access token that changes on every start. Without it, every request is refused.

`desktop-wsl.sh` builds the desktop viewer, opens it and returns. It runs in a container, so the keys stay in Docker and nothing has to be installed. It needs WSLg for the window (`wsl --update`) and can read and save files
in your home folder only. A gatherer it builds is in the volume: **Save a copy...** puts it in your home folder. Close it before `docker compose down`, which otherwise can't remove the network and volumes it uses.

**A viewer outside Docker.** The desktop viewer can also run in Windows, or anywhere on this computer, while the containers run. No volume is shared for that: it asks the PostgreSQL server on `127.0.0.1:8550`. It needs a copy of these
files from the volume, in a folder with the same subfolders:

```
config/intake.json
secrets/db_connection.txt
secrets/db_key.txt
secrets/seq/api_key.txt       (only so its logs go to Seq too)
```

Then `credrem-desktop.exe --config <folder>\config\intake.json`. Those files open every finding: keep the folder readable by you alone, and delete it afterwards. **Get gatherer** doesn't work there. With SQLite it isn't possible, because
there is no server to ask.

Windows can't open Docker's volumes in WSL: their files belong to root. A deployment in a WSL folder (`CREDREM_DIR`) it can open without copies, and then every program that runs as you in Windows can read those keys too:
`credrem-desktop.exe --config \\wsl.localhost\Ubuntu\opt\credrem\config\intake.json`

The web viewer is part of the intake (`credrem serve`), so it always runs where the intake does. Your browser is what runs outside: its link also works in Windows.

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

To do without Seq: `scripts/setup.sh --no-seq`. To use one you already have on your private network, add `--seq-url http://seq.corp.example:5341 --seq-api-key-file key.txt` instead.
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

In the source folder, or in the folder of `CREDREM_DIR`:

```sh
docker compose ps                      # what is running
docker compose up -d                   # start
docker compose stop                    # stop, keep everything
docker compose restart intake          # after editing config/intake.json
docker compose down                    # remove the containers; your data stays
docker compose exec intake credrem token list
docker compose exec intake credrem token revoke site-a
docker compose exec intake credrem accept <bundle id>
```

A bundle carried by hand goes in the inbox. Copy it under another name and rename it when it is complete:

```sh
docker compose cp site-a.credbundle intake:/inbox/site-a.part
docker compose exec intake mv /inbox/site-a.part /inbox/site-a.credbundle
```

## Updating

After getting new source code, run `scripts/docker-up.sh` again. It rebuilds the image and restarts what changed. By hand: `docker compose up -d --build`.

`up` also looks for the newest Seq and the newest PostgreSQL 19 once a day (`pull_policy: daily`), and restarts them when there is one. To look right now, use `docker compose up -d --pull always`. When that look is due and you are offline, plain `up` stops with an error: add `--pull missing`. `scripts/docker-up.sh` does that by itself.

Build gatherers again when you want them to have the new version too.

A deployment in a folder gets this version's compose file on the next `CREDREM_DIR=<folder> scripts/docker-up.sh`; the old one is kept as `docker-compose.yml.old`. `setup --force` makes a new certificate and compose file, but
never new keys or passwords for your data.

### From ~/credrem to the volume

Earlier versions kept the keys and config in `~/credrem`. `docker-up.sh` now makes a new deployment in the volume and leaves that folder alone. To go on with the old one, either put `CREDREM_DIR=~/credrem` in front of the scripts,
or move it, before the first start with this version:

```sh
cd ~/credrem && docker compose down
docker compose run --rm --no-deps -v ~/credrem:/from:ro --entrypoint sh setup -c 'cp -a /from/. /deploy/'     # in the source folder
```

The findings stay in the volume `credrem_pgdata`. The earlier scripts made that one, so `down -v` doesn't delete it; `scripts/docker-reset.sh` does.

### A newer PostgreSQL

Fixes for version 19 come by themselves. A new major version can't open the data of an older one: the `db` container then stops, changes nothing, and says so in `docker compose logs db`.
Move the data once, with the earlier `docker-compose.yml`. A deployment in a folder keeps it as `docker-compose.yml.old`; otherwise take it from git:

```sh
docker compose down
docker compose -f docker-compose.yml.old --profile postgres up -d --wait db
(umask 077; docker compose -f docker-compose.yml.old exec -T db pg_dump -U credrem credrem > credrem.sql)
docker compose -f docker-compose.yml.old --profile postgres down
```

Check that `credrem.sql` ends with `PostgreSQL database dump complete`. Only then delete the old data with `docker volume rm credrem_pgdata`, and load the file as in [Backup and restore](#backup-and-restore).

Behind a proxy that opens HTTPS, give the build its certificate: `docker build --secret id=extra_ca,src=proxy-ca.crt --target intake -t credrem/intake:latest .`

## Backup and restore

Two things belong together: the volume with the keys and config, and the findings. Stop the intake first, so nothing changes meanwhile:

```sh
docker compose stop intake
umask 077
docker compose exec -T db pg_dump -U credrem credrem > credrem.sql
docker run --rm --user 0 --entrypoint tar -v credrem_config:/deploy:ro credrem/intake czpf - -C /deploy . > credrem-config.tgz
docker compose start intake
```

These two files open everything: store them encrypted, off this computer, and delete them here. With SQLite, the findings are already in the second one. For a deployment in a folder, save that folder instead of the volume.

To restore, on a computer without a deployment (see [Starting over](#starting-over)), after `docker compose build intake`:

```sh
docker compose run --rm -T --no-deps --entrypoint tar setup xzpf - -C /deploy < credrem-config.tgz
docker compose up -d --wait db
docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -U credrem credrem < credrem.sql
```

Then run `scripts/docker-up.sh`.

With `docker run`, stop the container and save its one volume the same way: `-v credrem:/deploy`.

## Starting over

`docker compose down -v` deletes the containers and all their volumes: keys, secrets, config, findings and logs. The next `scripts/docker-up.sh` makes a new deployment, with the ports still in `.env`.

To delete the images, the settings in `.env` and leftovers too, as if it had never run:

```sh
scripts/docker-reset.sh                  # CREDREM_DIR=<folder> before it for a deployment in a folder
```

It lists what it found and asks you to type `reset` (`--yes` skips that). Then it deletes the containers, their networks and volumes (keys, findings, logs), the credrem and Seq images, the settings in `.env`, and with `CREDREM_DIR` that
folder. The next `scripts/docker-up.sh` sets everything up as if for the first time. It leaves other Docker projects alone, and stops without deleting anything when the containers or the folder aren't the ones you named. Docker's build
cache and the `postgres` image stay, since other projects can use them.

With `docker run`: `docker rm -f credrem && docker volume rm credrem`.

**There is no way back.** Bundles made for that deployment can never be opened again, and its gatherers stop working. Make a backup first if you may need them.

## How the containers are locked down

* The intake, Seq and the gatherer run with a read-only disk, without extra rights, and can't gain any. The intake and Seq run as your user, not root.
* `setup` runs as root because Docker makes volumes and missing folders as root. It has no network, and hands what it makes to your user.
* The web viewer, Seq and PostgreSQL are published on 127.0.0.1 only. PostgreSQL asks for its random password there.
* Seq and PostgreSQL get only their own password from the volume with the keys, read-only.
* The database has no way out to other computers, and Seq can't reach the database.
* Passwords and keys are files, not variables, so `docker inspect` doesn't show them.

Anyone in the `docker` group can do whatever root can on this computer, including reading that volume. The [security plan](security-plan.md) covers the rest.

## When something goes wrong

Start with `docker compose ps -a` and `docker compose logs setup intake`.

| What you see | What to do |
| --- | --- |
| `belongs to user X, not Y` | Use `scripts/docker-up.sh`, which writes the right user to `.env`, or set `CREDREM_UID` and `CREDREM_GID`. |
| `was set up for port X, not Y` | `.env` has other settings than the deployment. Delete it and run `scripts/docker-up.sh`, which writes it again. For a folder, run compose in that folder. |
| `is on a Windows drive` | Leave `CREDREM_DIR` out, or choose a folder inside WSL. File permissions don't protect the keys on `/mnt/c`. |
| `port is already allocated` | Another program has it. Choose another port with `scripts/setup.sh`, see above. |
| The viewer says 401 | The link is from an earlier start. Get the new one with `get-viewer`. |
| `The intake has not started its web viewer` | It is still starting or has stopped: `docker compose logs intake`. |
| `external volume "credrem_pgdata" not found` | The database's volume was deleted. `scripts/docker-up.sh` makes an empty one; or restore a [backup](#backup-and-restore). |
| `this database was made with PostgreSQL ...` | See [A newer PostgreSQL](#a-newer-postgresql). |
| `there is a database from an earlier setup, but its keys are gone` | The volume with the keys was deleted by itself. Restore the keys from a [backup](#backup-and-restore), or start over with `scripts/docker-reset.sh`. |
| `password authentication failed for user "credrem"` | The volume `credrem_pgdata` is from another deployment: the same. |
| `the keys would be lost with this container` | `docker run` needs `-v credrem:/deploy`. |
| `Seq doesn't accept the password` | Seq still has data from an earlier setup. The message says which volume to remove. |
| Logs only on the console | `docker compose logs seq seq-key`. The intake works without Seq. |
| `the certificate does not match` on a gatherer | It was built before the certificate changed (build it again), or antivirus on that computer opens HTTPS (exclude the intake there). |
| `Also tried https://...` on a gatherer | It found no intake on either side: see [Intake and gatherer on different sides](#intake-and-gatherer-on-different-sides). |
| A bundle was uploaded but isn't in the viewer | It is held. The warnings panel and `inbox/failed/` say why; `accept` loads it. |
| The desktop viewer doesn't open | `~/.local/share/credrem/desktop.log`. In WSL: `wsl --update`, then `wsl --shutdown`, which stops everything in WSL. |
