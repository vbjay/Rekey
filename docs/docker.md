# Running Rekey with Docker

Designed by [Jay Asbury](https://github.com/vbjay) with [Claude](https://claude.com/claude-code).

One command builds everything, sets up a deployment and starts it. Nothing else has to be installed: the .NET SDK is inside the builder's image.

* [First start](#first-start)
* [What runs](#what-runs)
* [Ports and settings](#ports-and-settings)
* [Where everything is kept](#where-everything-is-kept)
* [Without compose: docker run](#without-compose-docker-run)
* [Publishing the image](#publishing-the-image)
* [Intake and gatherer on different sides](#intake-and-gatherer-on-different-sides)
* [Letting other servers send bundles](#letting-other-servers-send-bundles)
* [Gatherers](#gatherers)
  * [Your own analyzers](#your-own-analyzers)
* [Viewers](#viewers)
* [Logs and traces](#logs-and-traces)
* [Choosing a database](#choosing-a-database)
* [Everyday commands](#everyday-commands)
* [Updating](#updating)
* [Encrypted volumes](#encrypted-volumes)
* [Backup and restore](#backup-and-restore)
* [Starting over](#starting-over)
* [How the containers are locked down](#how-the-containers-are-locked-down)
* [Recommendations for WSL](#recommendations-for-wsl)
* [When something goes wrong](#when-something-goes-wrong)

## First start

You need Docker Engine 28 or newer with the compose plugin, on Linux or in WSL. In an Ubuntu or Debian WSL without Docker, `scripts/setup-wsl-docker.sh` installs both from Docker's own
repository. It does nothing when they already work, and `--check` only reports. From Windows:

```powershell
wsl -d Ubuntu -- bash scripts/setup-wsl-docker.sh
```

The volumes are [encrypted](#encrypted-volumes). That needs systemd and one more package:

```sh
sudo apt install cryptsetup-bin
```

Then, in the source folder, as yourself. The first run asks for your `sudo` password. Whenever a script needs `sudo`, it first says what for, for which system (yours or the demo's), what it changes, and whether it will ask again:

```sh
scripts/docker-up.sh           # build, set up, start, and show the links
scripts/docker-up.sh --open    # open the web viewer, the log viewer and the desktop viewer, then show the links
scripts/docker-up.sh -i        # show the links, then stay in this terminal and take commands (--interactive)
scripts/docker-up.sh --analyzers   # also start the container that builds analyzers of your own
scripts/docker-up.sh --azure --aws # also start the containers that look up when secrets in cloud vaults changed; one of the two is fine too
scripts/docker-up.sh --full    # everything: the same as --analyzers --azure --aws
scripts/docker-up.sh --demo    # a second system beside yours, to try things in; see the demo below
```

With `-i` the terminal works like the window of `rekey serve`: it shows what the intake, the API and the web viewer report, and you can type `gui`, `gui desktop`, `logs`, `analyzers`, `analyzers add`, `azure`, `azure sign-in`, `api help` or `?` whenever you like. `exit` leaves
everything running in the background. Ctrl+C stops the containers; keys and findings stay. `-i` and `--open` can be used together.

The first run takes some minutes: it builds the images and makes a default gatherer. It creates new keys, secrets and config in the Docker volume `rekey_config`, a PostgreSQL database in Docker, and an intake that only this
computer can reach. **[Back up the keys](#backup-and-restore) now**; without them nothing can be decrypted.

Use `docker compose` for everything else, such as `docker compose stop` and `docker compose logs`. Run it in the source folder; `docker-up.sh` writes the ports and other settings to `.env` there.

### Why not just `docker compose up`?

`docker compose up` only starts containers from the images that are on your computer already. It doesn't prepare anything around them. **Always start Rekey with `scripts/docker-up.sh`**: it does that work, then runs `docker compose up` itself.

| | `scripts/docker-up.sh` | `docker compose up -d` |
|---|---|---|
| Encrypts the volumes of a new deployment | yes | **no**, and they can't be encrypted afterwards |
| Opens the encrypted disk, and gives each container the keys it needs | yes | no: after a restart of the computer or WSL it works only when the disk's own service has opened it |
| Builds the images again when Rekey's source changed | yes | no: it goes on with the old ones. `--build` does this part |
| Looks for newer Seq and PostgreSQL, once a day | yes | yes: these two run as they are, so Compose can see to them |
| Looks for newer .NET images, once a day, and builds on them | yes | **no**: Compose doesn't look at what your own images are built on, so they miss security fixes |
| The same for the Azure and AWS tools, when you use them | yes, with `--azure` or `--aws` | **no** |
| Starts the analyzers, Azure and AWS containers | with `--analyzers`, `--azure`, `--aws` | no: it stops them when they are running |
| Goes on when you are offline and it is time to look | yes | no: it stops with an error, unless you add `--pull never` |
| Records who runs it and on which computer | yes | no |
| Writes the lists of what is in the images (SBOM) | yes | no |

Plain `docker compose up -d` is right in one case: with [published images](#publishing-the-image), where there is no source code to build and no script. Your volumes are then not encrypted.

To have the keys and config in a folder instead, put `REKEY_DIR=/opt/rekey` in front of the scripts. That folder then gets its own `docker-compose.yml` and `.env`, and you run `docker compose` there.

In WSL, keep a window open while the intake runs: Windows can shut WSL down, containers included, soon after the last one closes.

### Try it with made-up credentials

```sh
bash scripts/demo.sh
```

This starts a second Rekey beside yours, opens the desktop viewer for it, and shows the links of the web viewer and the log viewer. Then it goes through a whole round on three made-up servers, each a small container:

| Server | What it is |
|---|---|
| `demo-1`, `demo-2` | A web farm: both have the same sites, with at least one sample file for each analyzer (a `web.config`, a `.env`, scripts, a private key, a zip file and more). `warehouse/config` is a symbolic link to `/srv/home/shared/warehouse`, outside the scanned folder: the password there is found too, with the link as **Linked from**. Only the machine keys of `demo-2` are different, as a mistake to find. Each has its own SSH key, and lets in the other's. |
| `demo-3` | On its own, with other sites, logins and machine keys. It trusts no SSH key of the others. |

1. It writes the sample files. Every secret in them is made up.
2. It builds the Linux gatherer once and copies it to the three servers.
3. It allows the three servers to send, and runs the gatherer on all of them at the same time.
4. It links `demo-1` and `demo-2` as the web farm `demo-farm`, and shows the warning about their machine keys, and where their SSH keys get in. Then it waits, so you can look around in the viewers.
5. It marks `demo-1` as compromised and the other two as not. That decides what needs rotation: all that was on `demo-1`, also where `demo-2` uses it, and nothing on `demo-3`. `demo-2` gets a warning, because an SSH key from `demo-1` gets in there.
6. When you say so, it makes up a new value for each credential that needs rotation and a remediation script for `demo-1` and `demo-2`, and does a dry run on each.
7. When you say so, it runs the scripts for real. A script can't change the private key and the zip file, so the demo does those as you would by hand.
8. It scans all three again, shows each credential's status before and now, and what still differs in the web farm: nothing.

| Option | What it does |
|---|---|
| `--yes` | Asks nothing and does the whole round. |
| `--no-approve` | Waits until you allow the three servers in a viewer. Otherwise it allows them itself. |
| `--no-desktop` | Doesn't open the desktop viewer. |
| `--analyzers` | Also builds the example of [an analyzer of your own](#your-own-analyzers) and the two that find [secrets in cloud vaults](#secrets-in-cloud-vaults), and puts them in the demo's gatherer. Without it nothing is found in `sync/nightly.acmelogin`, `cloud/azure-settings.json` and `cloud/aws.env` on `demo-1` and `demo-2`; with it, each file has its finding. That shows that the analyzers in `3rdParty` work. |
| `--azure`, `--aws` | Also starts the containers that look into vaults. The demo's vaults don't exist, so a lookup finds nothing, unless you [name your own](#your-own-vaults). |
| `--full` | Everything on: the same as `--analyzers --azure --aws`. It still asks before each step; add `--yes` for no questions. |
| `--remove` | Only deletes the last demo, with everything it found. |

While the servers run, it also [draws all containers](#draw-what-runs-now) and adds that diagram to `demo-diagram.md`, in the folder of the source code, with the date and a few words about what it shows. Each demo adds one below the last. Git leaves the file out. This needs Python 3; without it there is no diagram.

While it waits for your answer, you can look at the files on a server from another window:

```sh
docker exec rekey-demo-demo-2 cat /srv/samples/intranet/web.config
```

* Each server sees only its own folder. None of the demo's containers has a way out to the internet.
* The servers, their image and files, the gatherer and its upload token are gone when it ends. The rest of the demo's system keeps running, so you can look at what it found.

### A system of its own

The demo never touches your own Rekey, and you can run it while yours is at work. `demo.sh` calls `docker-up.sh --demo`, which uses the same `docker-compose.yml` for a second Compose project, `rekey-demo`:

| | Yours | The demo's |
|---|---|---|
| Compose project, and the start of every container's name | `rekey` | `rekey-demo` |
| Intake: who can send bundles | Your gatherers, on port 8543 | Only the demo's made-up servers, inside Docker. It has no port, so nothing on this computer, Windows included, or on your network can send to it |
| Ports of the web viewer, Seq and the API, on this computer only | 8544 to 8546, or what you chose | 8554 to 8556. When one is taken or in your `.env`, 8564 to 8566, and so on. `REKEY_DEMO_PORT=8653` makes it 8654 to 8656 |
| Settings | `.env` | `.env.demo`, made by the script |
| Compose files | `docker-compose.yml` | The same, and `docker-compose.demo.yml`, which closes the intake |
| Keys, certificate, upload tokens, database, logs, networks | its own | its own |
| Encrypted disk | `rekey-unlock-rekey.img` | `rekey-unlock-rekey-demo.img`. It asks for `sudo` the first time only |

* **You can see which one you look at.** Both viewers have an orange bar on top that says DEMO, and `DEMO` in the title of the window. The Markdown report says it too.
* **The next demo starts empty.** It first deletes the last one with its database. `scripts/demo.sh --remove` does only that. `scripts/docker-reset.sh --demo` also deletes the empty encrypted disk that is kept for the next demo.
* **Commands need `--env-file .env.demo`**, or they are about your own system: `docker compose --env-file .env.demo logs intake`. That file also names the project and the Compose files. What `demo.sh` shows at the end has it already. For the desktop viewer: `scripts/desktop-wsl.sh --demo`.
* **The images are shared**, so a second system takes little disk space. It does take memory of its own, for a second PostgreSQL and Seq and the rest. When the source code changed, the demo builds new images; your system keeps running on the ones it has until your next `scripts/docker-up.sh`.
* Docker has room for about 30 networks, and each system uses up to 14. When it says that all address pools are used up, other projects on this computer have the rest: `docker network prune` deletes networks that nothing uses.
* A port that a program in Windows uses can't always be seen from WSL. Docker then says that the port is in use.

## What runs

```mermaid
%%{init: {"flowchart": {"subGraphTitleMargin": {"top": 6, "bottom": 26}}}}%%
flowchart LR
  G["Gatherer<br/>on a server"]
  B["Browser"]
  DW["Desktop viewer<br/>outside Docker (optional),<br/>such as in Windows"]
  AF["src/Analyzers/3rdParty<br/>on this computer"]
  NU["NuGet servers<br/>you allow"]
  AZ["Azure<br/>sign-in and Key Vault"]
  AM["AWS<br/>sign-in and vaults"]

  subgraph Docker
    subgraph SC["setup container<br/>image: rekey/intake"]
      S["rekey setup<br/>runs first, then stops"]
    end
    subgraph RC["receiver container<br/>image: rekey/intake"]
      R["Receiver<br/>takes bundles in, can't open them<br/>port 8543"]
    end
    subgraph IC["intake container<br/>image: rekey/intake"]
      I["Intake<br/>opens bundles and loads them<br/>not reachable from outside"]
    end
    subgraph AC["api container<br/>image: rekey/intake"]
      A["API for the viewers<br/>port 8546"]
    end
    subgraph BC["builder container<br/>image: rekey/builder"]
      GB["Gatherer builder<br/>.NET 10 SDK<br/>not reachable from outside"]
    end
    subgraph XC["analyzers container<br/>image: rekey/analyzers"]
      X["Analyzer builder (optional)<br/>tests and builds your own<br/>only its own key, no data<br/>not reachable from outside"]
    end
    subgraph FC["firewall container<br/>image: ubuntu/squid"]
      FW["Firewall (optional)<br/>one list of allowed servers<br/>for each of the three;<br/>refuses everything else"]
    end
    subgraph LC["log-sender container<br/>image: timberio/vector"]
      FL["Vector: sends the logs of the receiver,<br/>firewall, analyzers, azure and aws<br/>to Seq<br/>no way out"]
    end
    subgraph ZC["azure container<br/>image: rekey/azure"]
      Z["Azure lookup (optional)<br/>names, versions, dates<br/>has your sign-in,<br/>only its own key, no data"]
    end
    subgraph MC["aws container<br/>image: rekey/aws"]
      M["AWS lookup (optional)<br/>names, versions, dates<br/>has your sign-in,<br/>only its own key, no data"]
    end
    subgraph SG["setup-gatherer container<br/>image: rekey/intake"]
      S2["last step of setup:<br/>the default gatherer,<br/>then stops"]
    end
    subgraph WC["web container<br/>image: rekey/intake"]
      W["Web viewer<br/>port 8544"]
    end
    subgraph DC["desktop container<br/>image: rekey/desktop"]
      DV["Desktop viewer<br/>opens a window"]
    end
    subgraph PC["db container<br/>image: postgres:19-alpine"]
      P["PostgreSQL 19 server<br/>serves the database rekey<br/>not reachable from outside"]
    end
    subgraph QC["seq container<br/>image: datalust/seq"]
      Q["Seq server<br/>log search website<br/>port 8545"]
    end
    CV[("Storage volume<br/>rekey_config<br/><br/>keys, secrets, config,<br/>inbox, gatherers,<br/>viewer configs")]
    PV[("Storage volume<br/>rekey_pgdata<br/><br/>files of the database<br/>rekey: the findings")]
    SV[("Storage volume<br/>rekey_seqdata<br/><br/>Seq's files:<br/>logs and traces")]
  end

  AF ===>|"source code"| X
  G -->|"encrypted bundles"| R
  R ==>|"puts them in the inbox"| CV
  B -->|"findings"| W
  B -->|"logs"| Q
  I -->|"adds findings (SQL)"| P
  W -->|"HTTPS + token"| A
  DV -->|"HTTPS + token"| A
  DW -.->|"HTTPS + token,<br/>port 8546"| A
  A -->|"reads and changes<br/>findings (SQL)"| P
  A <-->|"signed config in,<br/>finished gatherer back"| GB
  S2 <-->|"the same, once"| GB
  R ==>|"its log, in memory"| FL
  I -->|"sends logs"| Q
  A -->|"sends logs"| Q
  GB -->|"sends logs"| Q
  P ==>|"reads and writes<br/>/var/lib/postgresql"| PV
  Q ==>|"reads and writes<br/>/data"| SV
  S ==>|"makes keys and config"| CV
  I ==>|"keys, config,<br/>bundles from the inbox"| CV
  A ==>|"config, signing key,<br/>finished gatherers"| CV
  S2 ==>|"the default gatherer"| CV
  A <-.->|"a name in,<br/>finished DLLs back"| X
  X -.->|"list for NuGet"| FW
  FW -.->|"HTTPS"| NU
  A <-.->|"a name in,<br/>version and date back"| Z
  Z -.->|"list for Azure"| FW
  FW -.->|"HTTPS"| AZ
  A <-.->|"a name in,<br/>version and date back"| M
  M -.->|"list for AWS"| FW
  FW -.->|"HTTPS"| AM
  FW ==>|"its log, in memory"| FL
  FL -->|"sends logs"| Q

  classDef program fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef viewer fill:#047857,stroke:#6ee7b7,color:#ffffff
  classDef storage fill:#b45309,stroke:#fcd34d,color:#ffffff
  classDef outside fill:#4b5563,stroke:#d1d5db,color:#ffffff
  class S,S2,R,I,A,GB,FW,FL,P,Q,X,Z,M program
  class W,DV,DW viewer
  class CV,PV,SV storage
  class G,B,AF,NU,AZ,AM outside
```

The ports are the defaults; [you can choose others](#ports-and-settings). Blue is a program and green a viewer, most inside a container of their own. Orange is storage on disk, and gray is what is outside Docker. Not drawn: `analyzers`, `azure` and `aws` hand `log-sender` their logs in the same way as the receiver and the firewall. Thin arrows are connections; thick arrows read or write files. The dotted ones are optional: see [Viewers](#viewers), [Your own analyzers](#your-own-analyzers) and [Secrets in cloud vaults](#secrets-in-cloud-vaults).

**The database, step by step:** the image `postgres:19-alpine` holds only the PostgreSQL 19 program. The `db` container runs that program, which serves the database `rekey`. The intake and the API ask it over the network and never
touch its files. The viewers never ask it: they ask the API. It keeps those files in the volume `rekey_pgdata`. So the image can be updated and the container removed, and the findings stay. Seq works the same way: program from the image `datalust/seq`, files in `rekey_seqdata`.

**What waits for what.** An arrow points to what starts next:

```mermaid
flowchart LR
  setup["setup<br/>makes keys and config"] --> open["open-keys<br/>opens the passwords of<br/>db, seq and log-sender"]
  open -->|"ready"| db["db"]
  open -->|"ready"| seq
  setup --> seqkey["seq-key<br/>gives Seq its key"]
  seq["seq"] -.->|"waits until<br/>it answers"| seqkey
  seqkey --> builder["builder"]
  builder -->|"ready"| first["setup-gatherer<br/>builds the default gatherer"]
  builder -->|"ready"| intake["intake"]
  db -->|"ready"| intake
  intake --> api["api"]
  intake --> receiver["receiver"]
  builder -->|"ready"| api
  api --> web["web"]

  classDef once fill:#7e22ce,stroke:#d8b4fe,color:#ffffff
  classDef program fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  class setup,seqkey,first once
  class open,db,seq,builder,receiver,intake,api,web program
```

Purple runs once and stops, blue keeps running. The dotted arrow isn't a dependency: `seq-key` itself waits up to 90 seconds for Seq. Not drawn: what follows from other arrows, and `analyzers`, `azure` and `aws`, which wait for `setup` and `firewall` and which no other container waits for. The builder comes after setup because it logs to Seq with the key that setup makes. That is why the default gatherer is setup's last step, in a container of its own. Nothing waits for that build, which takes a minute or two.
These are plain `depends_on` lines in `docker-compose.yml`: when a part fails, what depends on it doesn't start, and `docker compose ps -a` shows which part it was.

**How a gatherer is built:** the API signs the config and sends it to the builder, with the DLLs of the analyzers you added. The builder compiles a program with that inside, sends it back and deletes its copy. The API saves it in the volume. The builder does one build at a time; the next one waits.

Not drawn: `seq-key`, `open-keys`, and which keys each part reads: see [Who can open which key](#who-can-open-which-key).

| Service | Runs | What it does |
| --- | --- | --- |
| `setup` | first, then stops | Creates the deployment when there is none, otherwise checks it. Has no network. |
| `open-keys` | always | Opens the locked passwords of `db`, `seq` and `log-sender` for them, into memory: those programs [can't do that themselves](#who-can-open-which-key). Has no network. |
| `receiver` | always | Takes bundles in over HTTPS, checks who signed them, and puts them in the inbox. The only one that other computers can reach, and the one that is trusted least. It can't open a bundle, has no database, and can't connect to any of the others. |
| `intake` | always | Watches the inbox, decrypts the bundles and stores the findings. It has no port, and no way out. `docker compose exec intake rekey ...` runs commands in it. |
| `api` | always | Gives the viewers the findings, over HTTPS, and has the builder make gatherers for them. Answers only a viewer with a valid config. |
| `builder` | always | Compiles gatherers: of the containers that keep running, the only one with the .NET SDK. It has no port on this computer and no way out. |
| `analyzers` | when you ask for it | Tests and builds [analyzers of your own](#your-own-analyzers) when the API asks. Nothing waits for it. Of the deployment it has only [its own key](#how-the-containers-are-locked-down): no data, no database. Its only way out is `firewall`. |
| `firewall` | with `analyzers`, `azure` or `aws` | [The only way out](#the-firewall) for those three: [Squid](https://www.squid-cache.org), with a list of allowed servers for each. It refuses everything else. |
| `log-sender` | always, unless Seq is off | [Vector](https://vector.dev). It sends the logs of the receiver, `firewall`, `analyzers`, `azure` and `aws` to Seq, which [can't reach Seq themselves](#logs-and-traces). Nothing waits for it. |
| `azure`, `aws` | when you ask for it | Look up names, versions and dates in [cloud vaults](#secrets-in-cloud-vaults) when the API asks, never a value. The only containers with your sign-in there. Of the deployment each has only [its own key](#how-the-containers-are-locked-down). |
| `setup-gatherer` | once per start | The last step of setup: has the builder make the default gatherer when there is none. |
| `web` | always | The web viewer. It idles with `INTAKE_GUI=none`. |
| `seq` | always, unless turned off | [Seq](https://datalust.co/seq), to search logs and traces. |
| `seq-key` | once per start | Gives Seq the API key that setup made, and a [filter for each part](#logs-and-traces). That key can only add logs. Also makes sure that Seq refuses logs without a key, and that its login can only read. The builder, the receiver and the intake, and after them the API and the web viewer, wait for this. With Seq turned off it does nothing. If it fails, they don't start: `docker compose logs seq-key` says why. |
| `db` | always, unless another database was chosen | PostgreSQL, for the findings. It can't reach the internet. |
| `desktop` | when you ask for it | The desktop viewer, in a window: see [Viewers](#viewers). |
| `gatherer` | when you ask for it | Scans a folder of this computer: see [Gatherers](#gatherers). |

`setup`, `seq-key` and `setup-gatherer` showing as *exited (0)* is normal.

### Draw what runs now

The diagram above is drawn by hand and explains the parts. This one is made from the containers that run at that moment, with their images, ports, addresses, networks and volumes, and how big those images and volumes are:

```sh
python3 scripts/docker-diagram.py                         # this deployment
python3 scripts/docker-diagram.py api                     # only one container; several names work too
python3 scripts/docker-diagram.py --no-volumes            # without the volumes
python3 scripts/docker-diagram.py --direction LR          # from left to right instead of top to bottom (TD)
python3 scripts/docker-diagram.py --all                   # everything that runs in Docker on this computer, and the images that nothing uses or is built on
python3 scripts/docker-diagram.py --no-images             # without the images; --no-sizes leaves out only the sizes
python3 scripts/docker-diagram.py > now.md                # in a file, for a Markdown preview
```

**A page to click through** has the same, for when the drawing gets too full:

```sh
python3 scripts/docker-diagram.py --html                  # writes docker-map.html in the source folder; open it in a browser
```

* Click a container to see only what belongs to it: networks and addresses, who it calls, the keys it can open, volumes, image and limits. The panel beside the map says it in words. Clicking a key shows which containers can open it, and a network who is in it.
* **What can this one reach?** follows a container's networks: which others it can connect to, which only through another one that somebody took over first, and whether there is a way to the internet. It shows where a connection is possible, not that it gets an answer: Rekey's own services ask for a key or token. Shared volumes and this computer itself aren't followed.
* The boxes at the top hide images, volumes, keys, ports, or what ran once. The names on the map leave out the name of the project.
* `--output <file>` writes it elsewhere. The options above work too, except `--direction` and `--plain`.
* **Keep the file private.** It is a map of your system: names, private addresses, ports, versions, limits, and which container holds which key. It has only the names of keys, and no environment variables. Git ignores `docker-map.html`, but not a file you name yourself. To show somebody an example, make one of the [demo](#try-it-with-made-up-credentials).
* It is one file that works offline. The browser lets it connect to nothing, and run nothing but its own script and [Cytoscape.js](https://js.cytoscape.org), which is in the source (`scripts/diagram`). The script makes no page when that file was changed. It isn't part of the web viewer, and no container gets access to Docker for it.

About the Mermaid drawing:

* The legend shows what each kind of box and line means. The rest of this list says more.
* Each network is a box in its own color with the containers in it, so containers in the same box can reach each other. Beside each container is a network socket with its address in that network. Its title has the type (`bridge`) and the address range. `internal` means that it has no way out, and `no NAT` that its containers can't get out by themselves but can have a port on this computer.
* At the top are the volumes, below them the ports of "This computer" that lead into the containers, also drawn as network sockets, with who uses them. In WSL they work from Windows too, as `localhost`. "On all addresses of WSL" is for gatherers on other computers, which also need Windows to [pass the port on](#letting-other-servers-send-bundles).
* A container in several networks is drawn in each. It is dark once, with the lines to its image and volumes, in the network where it does its work: where others call it or its port comes in. In the others it has a dashed border.
* A yellow line with long dashes goes to a volume. It names the parts of it that the container gets, and whether it can write them: `reads secrets/seq` is only that folder.
* Each container that can open keys has its own key store right beside it, light green with a safe: `rekey-api-1` has `rekey-api-1-KeyStore`. It names every key that this container can open, worked out from the parts of the config volume it gets and [the encryption keys it has](#who-can-open-which-key). The one beside `setup`, which makes the keys, has them all and says what each is for. PostgreSQL, Seq and Vector have theirs in memory: a thick pink line shows that `open-keys` puts the keys in. Only names are shown: the script never opens a key.
* A dotted line goes from a container to one it calls, in the network it uses for that and in its color, and says what for. Docker doesn't know who calls whom, so for Rekey this is a list in the script (`CALLS`): change it together with the diagram above. Who goes out through the firewall is read from the containers, and the globe is where the firewall lets them out: only to the [addresses you allow](#the-firewall). Nothing comes in from the internet there. For other Compose projects, "needs" is what Compose says one service needs of another (`depends_on`).
* Run it in WSL or Linux. It needs Python 3, which Ubuntu has.
* A name is that of the service (`api`) or of the container (`rekey-api-1`). `--project <name>` draws another Compose project.
* It prints a Mermaid code block, ready to paste in a Markdown file. `--plain` leaves those lines out, for [mermaid.live](https://mermaid.live) for example. That is a website, so look at what you paste there. The program that shows it needs Mermaid 11.3 or newer. A very large drawing has a plug instead of the pictures of sockets, because Mermaid only takes 50,000 characters.
* Volumes on an [encrypted disk](#encrypted-volumes) are together in one green box. It looks at where each volume really is, so without such a disk there is no box. With Docker Desktop the volumes are out of its sight, and it draws them all as ordinary volumes. Folders of this computer are text in the container. A volume that is only in memory is a yellow line with long dashes from who writes it to who reads it: that is how Vector, in `log-sender`, gets the logs of the firewall, `analyzers`, `azure` and `aws`, which have no network with Seq.
* The box "Ran once and stopped" has the containers that did their work, such as `setup`, which makes the keys, and `seq-key`, which gives Seq its key. The [demo's](#try-it-with-made-up-credentials) servers are there only while a demo runs.
* At the top, next to the volumes, are the images that the containers run, drawn as stacks, because an image is a stack of layers. Each is there once, however many containers use it. In a lighter color are the images that those are built on, such as the .NET SDK. Don't add up their sizes: images share layers, and Docker keeps those only once. A thick solid line goes from an image to one that is built on it, with how much that adds: `rekey/builder` is the .NET SDK "plus 497 MB", and `rekey/analyzers` is that and a little more. A thin one goes to each container that runs it. These lines are cyan, which no network is. An image that you deleted from this computer isn't drawn there, though its layers are still in use. "Older build, still in use" means that the container started before the image was built again.
* Docker doesn't know the size of volumes on an encrypted disk. For those the script starts a container for a moment, from an image that is in use already. It can only read the volumes, has no network, and is gone right after. `--no-sizes` skips it.
* It changes nothing. Environment variables are left out, because they can hold secrets: it only looks up which container a proxy address belongs to. And your home folder is shown as `~`. The diagram does have names, ports and private addresses: remove what others shouldn't see before you share it.

## Ports and settings

These ports are defaults. Each has a variable to choose another. Everywhere else in these pages, and in the diagrams, the defaults are shown.

| Default port | Variable | For | Reachable from |
| --- | --- | --- | --- |
| 8543 | `INTAKE_PORT` | receiver (HTTPS) | your private network |
| 8544 | `GUI_PORT` | web viewer | this computer only |
| 8545 | `SEQ_PORT` | Seq | this computer only |
| 8546 | `API_PORT` | API for the viewers (HTTPS) | this computer only (Windows and WSL included), with a viewer config |

PostgreSQL has no port outside Docker. The others differ from the ports used without Docker (8443, 8444 and 8445) and from Seq's usual one (5341), so all of them can run side by side.

Settings are variables. For the first run, put them in front of the command; afterwards they are in `.env` beside `docker-compose.yml`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `REKEY_DIR` | (empty: a Docker volume) | Keep keys and config in this folder instead. For the scripts. A full path, not on a Windows drive (`/mnt/c`). |
| `REKEY_PUBLIC_HOST` | `localhost` | Name gatherers use for this computer. First run only. |
| `REKEY_UID`, `REKEY_GID` | `1000` | The user the containers run as, who owns the files. |
| `INTAKE_PORT`, `GUI_PORT`, `SEQ_PORT`, `API_PORT` | 8543, 8544, 8545, 8546 | Ports on this computer. |
| `REKEY_IMAGE`, `REKEY_BUILDER_IMAGE`, `REKEY_PULL_POLICY` | `rekey/intake:latest`, `rekey/builder:latest`, `never` | Use [published images](#publishing-the-image) instead of building them: their names, and `missing`. |
| `REKEY_ANALYZERS` | `./src/Analyzers/3rdParty` | The folder with [analyzers of your own](#your-own-analyzers). |
| `REKEY_NUGET_HOSTS` | `api.nuget.org` | More servers that the container that builds them can reach, besides the [feeds in its `nuget.config`](#nuget-feeds-of-your-own), with commas between: `api.nuget.org,nuget.corp.example:8443`. `*.example.com` is every name below example.com. `none` is no server at all. The default counts only when neither names a server. |
| `REKEY_AZURE_VAULTS` | (any) | The only Key Vaults that [the firewall](#the-firewall) lets through, by name with commas between: `shop-prod,shop-test`. |
| `REKEY_AWS_REGIONS` | (any) | The only AWS regions it lets through: `eu-west-1,us-east-1`. Include the one you sign in to. [Your own vaults](#your-own-vaults) says more about both. |
| `REKEY_DEMO_AZURE_VAULTS`, `REKEY_DEMO_AWS_REGIONS` | the two above | Others for the demo. |
| `REKEY_DEMO_AZURE_SECRETS`, `REKEY_DEMO_AWS_SECRETS` | (empty) | Names of secrets that exist there, for the [demo](#your-own-vaults) to use, with commas between. Never their values. |
| `INTAKE_GUI` | `web` | `none` turns the web viewer off. |
| `SEQ_REPLICAS`, `DB_REPLICAS` | `1` | Set by setup when Seq or PostgreSQL isn't wanted; don't change them by hand. |
| `REKEY_MEMORY`, `REKEY_DB_MEMORY`, `REKEY_SEQ_MEMORY` | `3g`, `2g`, `2g` | The most memory the intake, the API and the builder (each), PostgreSQL and Seq may use. |
| `REKEY_LOCK` | (empty) | `off`: don't [encrypt the volumes](#encrypted-volumes) or lock the keys. |
| `REKEY_DISK_SIZE` | `64G` | The most the encrypted disk may hold. First run only. |
| `REKEY_UNLOCK` | set by `scripts/docker-up.sh` | The folder in memory with the unlock key, and for each container [its own encryption keys](#who-can-open-which-key). |
| `REKEY_DNS` | (empty) | The DNS server that the receiver and the API ask, instead of this computer's. `127.0.0.1` turns looking up names off. |
| `REKEY_DESKTOP_FILES` | `~/rekey-files` | The only folder of yours that the desktop viewer in Docker sees, for the files it saves. A full path; made when it isn't there. |
| `REKEY_LOG_LEVEL` | (empty) | `Debug` or `Verbose` shows more in `docker compose logs`. A deployment made before this setting needs setup run again once. |

```sh
REKEY_PUBLIC_HOST=intake.example.com scripts/docker-up.sh
```

To change ports, database or names of an existing deployment, run setup again with only what should change; it keeps the rest. Then recreate the containers:

```sh
scripts/setup.sh --port 9543 --gui-port 9544 --seq-port 9545 --api-port 9546
scripts/docker-up.sh --force-recreate
```

Gatherers have the intake's address and port inside. Build them again after changing either.

To choose more than that, start once with the defaults, then run setup with your choices and start again:

```sh
scripts/docker-up.sh
scripts/setup.sh --provider Sqlite --public-host intake.example.com --dns-suffix corp.example.com
scripts/docker-up.sh --force-recreate
```

Add `--no-timestamp` if the gatherers must not contact the [public time servers](security-plan.md#on-the-target-machine), which get hashes only. It works on an existing deployment too.

In Windows with Docker Desktop, use `scripts\setup.ps1` with the same options. For a deployment in a folder, name it first: `scripts/setup.sh /opt/rekey --port 9543`, or `scripts\setup.ps1 -Dir C:\rekey ...`, which also locks
the folders to your account.

## Where everything is kept

| Docker volume | Holds | `docker compose down` | `docker compose down -v` |
| --- | --- | --- | --- |
| `rekey_config` | keys, secrets, certificate, config, inbox, gatherers | stays | **deleted** |
| `rekey_pgdata` | the findings, in PostgreSQL | stays | **deleted** |
| `rekey_seqdata` | Seq's logs | stays | deleted |

So `down` is safe, and `down -v` deletes everything: make a [backup](#backup-and-restore) first if you may need it. The one exception is a deployment in a folder (`REKEY_DIR`): its keys are in that folder, so `down -v` there leaves the findings too, and deletes only the logs.

`rekey_config` has these folders:

| Folder | Holds | In the intake |
| --- | --- | --- |
| `secrets/` | database key, key and certificate passwords, the passwords of PostgreSQL and Seq, and the keys of `builder`, `analyzers`, `azure` and `aws` | read-only |
| `keys/` | the private key that opens bundles, and the key that signs gatherer configs | read-only |
| `tls/` | the certificates of the intake and the API | read-only |
| `config/` | `intake.json`, upload and API tokens (only their hashes) and `analyzers/` (the DLLs you added) | writable |
| `inbox/` | bundles waiting to be loaded, in order of arrival (`.pending`: still being uploaded), then `processing/` and `processed/`, or `failed/` | writable |
| `data/` | the SQLite database, if you chose that | writable |
| `gatherers/` | gatherer configs and finished programs. **They hold upload tokens.** | writable |
| `viewers/` | the configs of the viewers. **Each opens every finding.** | writable |
| `run/` | the web viewer's link | read-only |

To look at or change something in it, copy it out and back. In the intake each folder is at `/`:

```sh
docker compose cp intake:/config/intake.json .
docker compose cp intake.json intake:/config/
docker compose restart receiver intake api
```

Settings that setup knows are better changed with `scripts/setup.sh`. With `REKEY_DIR`, the same folders are in that folder, beside its `docker-compose.yml` and `.env`. Setup replaces the compose file there when it is run
again and keeps the old one as `docker-compose.yml.old`.

## Without compose: docker run

The normal setup is compose: separate containers that each do one thing, with PostgreSQL for the findings and Seq for the logs. Use this instead when you want just the intake, as one container and one command. It then keeps the findings
in an encrypted SQLite file in its volume, and its logs are in `docker logs rekey`. It uses the builder's image, which has all of Rekey and the .NET SDK, so this one container also builds gatherers. The first start sets up the volume with defaults and new keys; every later start uses them:

```sh
docker run -d --name rekey -p 8443:8443 -p 127.0.0.1:8444:8444 -p 127.0.0.1:8445:8445 -v rekey:/deploy rekey/builder
docker exec rekey get-viewer
```

```mermaid
%%{init: {"flowchart": {"subGraphTitleMargin": {"top": 6, "bottom": 26}}}}%%
flowchart LR
  G["Gatherer<br/>on a server"]
  B["Browser"]

  subgraph Docker
    subgraph IC["rekey container<br/>image: rekey/builder"]
      I["Intake<br/>port 8443"]
      W["Web viewer<br/>port 8444"]
      A["API<br/>port 8445"]
      GB["Gatherer builder<br/>.NET 10 SDK"]
    end
    V[("Storage volume<br/>rekey<br/><br/>keys, secrets, config,<br/>inbox, gatherers,<br/>SQLite database file:<br/>the findings")]
  end

  G -->|"encrypted bundles"| I
  B -->|"findings"| W
  I ==>|"keys, config, inbox,<br/>adds findings"| V
  W -->|"HTTPS + token"| A
  A ==>|"reads and changes findings"| V
  GB ==>|"finished gatherers"| V

  classDef program fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef viewer fill:#047857,stroke:#6ee7b7,color:#ffffff
  classDef storage fill:#b45309,stroke:#fcd34d,color:#ffffff
  classDef outside fill:#4b5563,stroke:#d1d5db,color:#ffffff
  class I,A,GB program
  class W viewer
  class V storage
  class G,B outside
```

You can still connect it to a PostgreSQL or Seq that runs elsewhere (below). The web viewer is the one to use here: `desktop-wsl.sh` is for compose.

To choose for yourself, run setup first, or again later to change something. It takes every option of `rekey setup`:

```sh
docker run --rm -v rekey:/deploy rekey/builder setup --public-host intake.example.com
docker run --rm -v rekey:/deploy rekey/builder setup --help
```

* Another port must be the same on both sides: `setup --port 9443 --gui-port 9444 --api-port 9445`, then `-p 9443:9443 -p 127.0.0.1:9444:9444 -p 127.0.0.1:9445:9445`. Port 8445 is only for a desktop viewer outside the container; leave it out if you don't use one.
* A database or Seq you already run: `--postgres-connection-file`, `--sqlserver-connection-file`, `--seq-url`. Give the file with `-v /path/db.txt:/tmp/db.txt:ro`; setup copies it into the volume.
* Any rekey command: `docker exec rekey rekey token list`.
* A gatherer: `docker exec rekey rekey build-gatherer --name site-a --runtime win-x64 --current`, then `docker cp rekey:/deploy/gatherers/site-a .`. Or **Get gatherer** in the web viewer.
* Always keep `127.0.0.1:` in front of the ports of the viewer and the API, or other computers can reach them.

Without a volume it doesn't start, since the keys would be lost with the container.

## Publishing the image

An image never holds anything from a volume, so nobody gets your keys, config, gatherers or findings. Everyone's own volume starts empty, and their first start fills it with their own.

There are two images to publish. `rekey/intake` is the small one, about 320 MB: the intake, the API, the web viewer and setup run from it. `rekey/builder`, about 1.4 GB, is the same with the .NET SDK, and is only for the builder, or for `docker run`.

| In the images | Not in them |
| --- | --- |
| rekey with the web viewer | keys, secrets, certificates, config, upload tokens |
| only in `rekey/builder`: the .NET SDK, the gatherer's source code and the packages it needs, to build gatherers offline | gatherers that were built, bundles, findings |
| `docker-compose.yml`, as setup writes it into a folder | `.env`, the tests, git history |

**Whoever gets the builder's image can read the source code in it.** `.dockerignore` keeps local deployments out of the build.

```sh
docker compose build --pull intake builder   # on the newest .NET images
for i in intake builder; do
  docker tag rekey/$i:latest registry.example.com/rekey/$i:latest
  docker push registry.example.com/rekey/$i:latest
done
```

Others then use `docker run` as above. For PostgreSQL and Seq too, they need only `docker-compose.yml`, with this `.env` beside it, and `docker compose up -d`:

```
REKEY_IMAGE=registry.example.com/rekey/intake:latest
REKEY_BUILDER_IMAGE=registry.example.com/rekey/builder:latest
REKEY_PULL_POLICY=missing
```

Never publish your volume, or a container saved with `docker commit`.

## Intake and gatherer on different sides

The intake and the gatherer can each run in Docker, in WSL or in Windows on the same computer. Use the config as it is: when its address means "this computer" (`localhost`, or the computer's own name), the gatherer
also looks on the other side, and says which address it used. It sends only to the intake whose certificate is in its config, so another program on that port gets nothing.

| Intake | Gatherer | How it gets there |
| --- | --- | --- |
| Docker in WSL | Windows | `localhost:8543`, which Windows passes on to WSL |
| Docker | WSL, Linux, or the `gatherer` container | `localhost:8543` |
| `rekey serve` in Windows | WSL, or the `gatherer` container there | Windows' address as WSL sees it (the default gateway) |
| `rekey serve` in WSL or Linux | the `gatherer` container | `localhost:8443` |

* For an intake in Windows, Windows' firewall must let WSL in. If the gatherer can't connect, run this once in an administrator PowerShell: `New-NetFirewallRule -DisplayName 'rekey intake (WSL)' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8443 -RemoteAddress 172.16.0.0/12`
* Antivirus in Windows that scans HTTPS replaces the intake's certificate, also on `localhost`, and the gatherer then refuses to send. Add the intake's address (such as `https://localhost:8543`) to its exceptions.
* The compose file runs the gatherer on the host's network. A container you start yourself on Docker's own network finds an intake in Docker, but one in Windows only by its name or address, not by `localhost`.

## Letting other servers send bundles

A default deployment answers to `localhost`. For other servers, give it the name or address they use:

```sh
scripts/setup.sh --public-host intake.example.com
scripts/docker-up.sh --force-recreate
```

The name must lead to a private address, and port 8543 must be open in this computer's firewall for those servers only. Never publish it to the internet: the intake refuses internet addresses, but behind
Docker Desktop or a proxy it sees the forwarder's private address instead of the sender's. In WSL, other computers can only reach the intake when Windows forwards the port
(or with WSL's mirrored networking).

## Gatherers

Setup makes `rekey-scan.exe` with the config inside, a minute or two after the first start. Get it out of the volume, copy that one file to a server and run it as administrator:

```sh
docker compose cp intake:/gatherers/default/rekey-scan.exe .
```

For a Linux server, build one with `--runtime linux-x64` (below) and run it with `sudo`.

For another one, use **Get gatherer** in either viewer, or:

```sh
docker compose exec intake rekey build-gatherer --name site-a --runtime win-x64 --current
docker compose cp intake:/gatherers/site-a .
```

The builder container compiles it. It needs no internet access: its image holds the source and every package. The build works on a copy in memory (about 500 MB), so the container's disk stays read-only. Only the config, its upload token and the finished program are written to the volume.
The source in the image is from when the image was built: after changing code, run `scripts/docker-up.sh`, then build gatherers again.

To scan folders of this Linux host in a container instead (it only sees `SCAN_PATH`, so it can't find websites by itself):

```sh
GATHER_NAME=default SCAN_PATH=/var/www GATHER_HOST=$(hostname) docker compose --profile gather run --rm gatherer
```

On another Linux server, which has no deployment, give the container a gatherer config as a file. Copy that from here first (`docker compose cp intake:/gatherers/site-a.json .`), and the image:

```sh
docker run --rm --network host --cap-drop ALL --cap-add DAC_READ_SEARCH -v /etc/machine-id:/etc/machine-id:ro \
  -v ./site-a.json:/config/gatherer.json:ro -v /var/www:/scan:ro -v ./outbox:/out \
  rekey/gatherer --config=/config/gatherer.json --root=/scan --host-name=$(hostname) --out=/out/$(hostname).credbundle
```

`docker-up.sh` passes on your user name and this computer's full name, which new gatherers and received bundles record. Plain `docker compose up` doesn't: the container's own made-up names are then recorded,
unless you set `REKEY_HOST_USER` and `REKEY_HOST_NAME` yourself.

### Your own analyzers

An analyzer finds credentials in one kind of file. With one of your own, Rekey understands files that only your company has. It can come from source code in `src/Analyzers/3rdParty`, which has an example to change or copy, or from a NuGet package. The analyzers that come with Rekey are beside that folder, and stay separate. No .NET is needed on this computer: a container of its own tests and builds it.

```mermaid
flowchart LR
  F["project in<br/>src/Analyzers/3rdParty"] --> C["you add it<br/>in a viewer"]
  P["NuGet package,<br/>exact version"] --> C
  C --> X["analyzers container<br/>tests and builds the project,<br/>or downloads the package"]
  X -->|"only the DLLs"| L["on the list for<br/>new gatherers"]
  L -->|"Build gatherer"| N["new gatherer<br/>with your analyzers"]

  classDef step fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef you fill:#047857,stroke:#6ee7b7,color:#ffffff
  class X,L,N step
  class F,P,C you
```

1. Start the container. Everything else starts first and doesn't wait for this:

   ```sh
   scripts/docker-up.sh --analyzers
   ```

2. Change the example, or add a project beside it. [Its README](../src/Analyzers/3rdParty/README.md) shows how. Skip this for a NuGet package.
3. In a viewer, open **Get gatherer** > **Extra analyzers**. Press **build and add** beside your project, or give a package's name and version. Or here:

   ```sh
   docker compose exec api rekey analyzers add Acme.Analyzers --dir /                 # --all adds every project in the folder
   docker compose exec api rekey analyzers add Acme.Packs --version 1.2.0 --dir /     # a NuGet package
   ```

4. Build the gatherer again: **Build gatherer** in the same panel. Gatherers built before stay as they are.

* **An added analyzer runs on every scanned computer** with the gatherer's rights, usually administrator. Add only code you trust.
* `AzureVaults` and `AwsVaults` in that folder are ready to add: they find [references to cloud vaults](#secrets-in-cloud-vaults).
* When a project's tests fail, it isn't added, and the viewer says which test.
* After a change to the source, the viewers show *added, and its source changed since*. Build it again to use the change.
* The container runs until the next `scripts/docker-up.sh` or `docker compose up` without `--analyzers`. What you added stays.
* In the window of `docker-up.sh -i`, `analyzers` starts the container and `analyzers add` adds every project.
* Your own code is never copied into an image, and a new gatherer gets only the finished DLLs.
* The container reaches only the NuGet servers you allow, by default `api.nuget.org`. `docker compose logs firewall` shows what it connected to and what was refused. `REKEY_NUGET_HOSTS=none` allows none; projects then build with the packages the image has.

#### NuGet feeds of your own

```sh
scripts/nuget-feeds.sh                      # reads your user's NuGet.Config, in WSL the one in Windows
scripts/nuget-feeds.sh /path/NuGet.Config   # or another one
scripts/docker-up.sh --analyzers
```

This takes only the names and addresses of your feeds, and which packages come from which feed. It writes them to `src/Analyzers/3rdParty/nuget.config`, which Git ignores. It shows what it left out: feeds that are turned off, folders, and feeds without `https`.

You can also write or change that `nuget.config` yourself. Every `scripts/docker-up.sh --analyzers` reads it and has [the firewall](#the-firewall) let through the servers of its feeds. They may be on your own network, with a private address. A feed you take out is refused from the next start on.

**Logins are never copied.** The script lists the feeds that need one. Give it in the variable that NuGet uses for it, in the same terminal:

```sh
read -rs PASSWORD   # type or paste it; it isn't shown
export NuGetPackageSourceCredentials_Acme_Feed="Username=you;Password=$PASSWORD"
scripts/docker-up.sh --analyzers
```

* Use a token that can only read packages. It is in the container's settings until that is removed, so whoever can use Docker on this computer can see it.
* Only the step that downloads packages gets the login. The tests and the build of a project don't, and can't read it from the program that has it. For that, Rekey reads the packages and versions from the project file as text: with a login, give the versions there, not in a variable.
* Some servers send downloads on to another name, such as Azure DevOps and GitHub Packages. `docker compose logs firewall` shows it as `TCP_DENIED`; add it to `REKEY_NUGET_HOSTS` in `.env`.
* **What an analyzer logs** is shown by the gatherer, goes along in the bundle and ends up in [Seq](#logs-and-traces): search for `Analyzer = 'acme-login'`.

### Secrets in cloud vaults

Config files often don't have the secret itself, but the name of one in Azure Key Vault, AWS Secrets Manager or AWS Parameter Store. When it leaked, it has to be changed there. Rekey can tell you which ones, and follow whether they were changed.

**It never reads a secret in a vault.** It sees names, versions and dates.

```mermaid
flowchart LR
  F["config file on a server<br/>names a secret in a vault"] -->|"gatherer with<br/>AzureVaults or AwsVaults"| R["finding:<br/>the name only"]
  R --> V["you press Look it up on the<br/>Azure or AWS panel"]
  V --> A["API"]
  A -->|"name"| C["azure or aws container<br/>has your sign-in"]
  C -->|"through the firewall"| K["cloud vault"]
  C -->|"version and date"| A

  classDef step fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef you fill:#047857,stroke:#6ee7b7,color:#ffffff
  classDef outside fill:#4b5563,stroke:#d1d5db,color:#ffffff
  class R,A,C step
  class V you
  class F,K outside
```

1. Start the containers you need, and the one that builds analyzers:

   ```sh
   scripts/docker-up.sh --analyzers --azure --aws
   ```

2. Add the analyzers `AzureVaults`, `AwsVaults` or both in a viewer (**Get gatherer** > **Extra analyzers**), and build the gatherer again. They only read the names in files. The gatherer never contacts a cloud.
3. Sign in. The **Azure** and **AWS** panels in both viewers show whether you are, and the steps when you aren't. Until then their buttons are off. The command shows an address and a code; you open that address in your own browser, on any computer:

   ```sh
   docker compose exec azure sign-in      # add --tenant example.com for a certain tenant
   docker compose exec aws sign-in        # asks for your start URL and region the first time, unless they are in .env
   ```

4. A warning says that secrets were found that are kept in Azure or AWS. Open that panel from it, or at the left edge of the viewer. Press **Look up all** to see when each was last changed, before you change anything.
5. Replace [the servers' own access](#the-servers-own-access) to that cloud, if a server may have been entered.
6. Change the secrets in the vault. Then press **Check all again**, or **Check again** at one of them. A version made after the secret needed rotation means that it was changed. The panel also shows which version it was at the first look. The warning goes when all were changed.

| Finding | When the vault has a version made after it needed rotation |
|---|---|
| The name of a secret in a vault | It becomes `rotated`, with the version and date in its history. |
| A secret in a file that you linked to an item in a vault | The details say so. You set the status, because the file may still have the old value. |

* **To see what is in a vault**, give its name (Azure) or the region (AWS) on the panel, and press **Get list**: every name, and when it was last changed.
* **To link a secret in a file** to the item where it is kept, get that list. Names like the setting's come first, with a star and a button **Link**. For any other one, select the credential in the list of credentials first. Rekey knows that `Stripe:ApiKey` is `Stripe--ApiKey` in Key Vault, where `:` isn't allowed, and often `/shop/Stripe/ApiKey` in Parameter Store.
* **A new version isn't proof of a new value.** Someone can save the same value again. Rekey can't see that, because it doesn't read values.
* **Use an account that may only list.** In Azure that is the role *Key Vault Reader*, which can't read values. In AWS allow only `secretsmanager:ListSecrets`, `secretsmanager:ListSecretVersionIds` and `ssm:DescribeParameters`. Then a stolen sign-in can't read a secret either.
* **The sign-in is only in that container's memory.** The API and the viewers never see it. It is gone when the container stops, also at the next `scripts/docker-up.sh` without `--azure` or `--aws`: sign in again then. `docker compose exec azure sign-out` ends it earlier, and `signed-in` shows who it is, as the panel does.
* **Names that don't exist give an error**, and that is right: `There is no answer from the vault rekey-demo-vault`, or `The vault doesn't have it, or your sign-in may not see it`. The demo's made-up names do this. Such a secret keeps its status; it never counts as rotated.
* `docker compose logs firewall` shows what was connected to and what was refused. To allow only your own vaults or regions, set them in `.env`, as in [Your own vaults](#your-own-vaults).
* Azure's and AWS's separate clouds for governments and China aren't supported.

#### The servers' own access

A server that reads its secrets from a vault needs a way in. **Whoever was on that server may have it too, and can read the new secrets with it.** So change things in this order, which is also the one in **Getting started**:

1. **The access**, which the panel lists under **Access to replace first**.
2. **See which secrets it could read**, with the list at the bottom of the panel; in AWS, for every account it gets into. All of those count as exposed.
3. **The secrets in the vault.** One that was changed before the access was replaced has to be changed again.
4. Check who read what in the meantime: CloudTrail in AWS, or the Key Vault's own log in Azure, if that was turned on.

**Build the gatherer with both `AwsVaults` and `AzureVaults`** to find all of these. The keys and client secrets themselves are found without them, but not the ways in that have no key in a file.

| How a server gets into AWS | Where the gatherer sees it | What you do |
|---|---|---|
| An access key | `~/.aws/credentials` of every user, `.env`, systemd units, `docker-compose.yml`, `appsettings.json`, `web.config`, IIS application pools, scripts, and variables set in Windows for the computer, a user or a service | Make a new key in IAM, put it in place, delete the old one |
| A key that only a running program has, such as one from `docker run -e` | The *names* of its variables (Linux, as root) | Find where it is set, and do the same |
| IAM Roles Anywhere | `aws_signing_helper` in `~/.aws/config` | Make a new private key and certificate, revoke the old one, revoke the role's sessions |
| Another program that signs in (`credential_process`), or a token of another identity provider | `~/.aws/config`, `.env` | Replace what that signs in with, revoke the role's sessions |
| An instance or container role | `credential_source` and the variables of containers; else: nothing was found on this host | Revoke the role's sessions, take the role away until the server is clean |
| Registered with Systems Manager from outside AWS | The SSM agent's registration | Deregister it, register it again |
| IAM Identity Center, `aws login`, and the keys that AWS Tools for .NET and PowerShell keep | `~/.aws`, `AWSToolkit` in the user's profile | End the user's sessions; for a kept key, make a new one |

| How a server gets into Azure | Where the gatherer sees it | What you do |
|---|---|---|
| The client secret of an app registration | The same places as an AWS key, when its setting is about Azure or it has the usual format; `az login -p` in a script | Add a new secret, put it in place, delete the old one |
| A certificate of an app registration | Its path or thumbprint in a config file | Add a new certificate, delete the old one |
| A managed identity | Named in code or a config file; else: nothing was found on this host | Take away what it may do in the vault until the server is clean |
| Azure Arc, for a server outside Azure | The Arc agent's config | Disconnect the server, which deletes its identity |
| A token of another identity provider, such as Kubernetes | `AZURE_FEDERATED_TOKEN_FILE` | Delete the federated credential, make a new one |
| The Azure CLI or Azure PowerShell | `~/.azure`: who is signed in, also on Windows, where the token itself is encrypted | Revoke the account's sessions in Entra ID |

* **A login in an unusual place is followed.** When a `web.config`, `appsettings.json`, `.env`, script, code or Windows variable says where the login is, the gatherer reads that file too, wherever it is and whatever it is called: `AWSProfilesLocation`, `ProfilesLocation`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `AZURE_CONFIG_DIR`, `AZURE_CLIENT_CERTIFICATE_PATH`, the private key of Roles Anywhere, and the calls that do the same in .NET, JavaScript and PowerShell. A path that code puts together from parts can't be followed, nor one on the network. The panel then still says that there is a login in a place of its own. `--no-follow-links` turns it off.
* **An app that reads a vault counts too, without any key in its files.** A .NET app that calls `AddSystemsManager`, `AddSecretsManager` or `AddAzureKeyVault` has nothing secret in its config. The two analyzers see it from the packages it was built with (`Shop.deps.json`, `*.csproj`, `packages.config`). The panel then lists, for instance, **access to AWS Parameter Store of WEB01**, and which of the ways above it gets in with.
* **Not only .NET:** Node.js, Python, Java, Go, PHP and Ruby are seen from their package lists and source code, and scripts from commands such as `aws ssm get-parameter`, `az keyvault secret show` and `Get-AzKeyVaultSecret`.
* **Not seen:** an app published as a single file or a packed `.jar`, unless a way in was found; variables of a running program on Windows that aren't set in Windows itself; and accounts the gatherer may not read, so run it as administrator or root. A host with nothing found isn't proof that it has no access: check which roles and identities you gave it.
* **When you mark a host as compromised, its access is too.** The panel says so at the top in red, for example **Compromised: the access of WEB01 to AWS Parameter Store**. After you replaced it, set it to `rotated`; when Rekey found the key that it uses, it counts as replaced once that key was.
* **It is a warning of its own for a compromised host.** It goes when the keys were replaced and a new scan sees that. Where no key was found, only you know when it is done: set the access to `rotated`, or close the warning when only names of secrets were found.
* **Such access may reach more than the files name.** All that it could read counts as exposed. To see what that can be, use **List of a region** (AWS) or **List of a Key Vault** (Azure) at the bottom of the panel: it lists the names of all secrets there. It shows what *your* sign-in can see, so compare that with what the server was allowed to.
* **In AWS, check every account the server had access to.** AWS advises to use several accounts, and a role in one can be allowed to use roles in others (`sts:AssumeRole`). Look at the policies of the server's user or role, and at `role_arn` in its `~/.aws/config`. There is one sign-in at a time, so go through the accounts one by one:
  1. `docker compose exec aws sign-in`, and choose the account when it asks.
  2. **Get list** for Secrets Manager and for Parameter Store, in every region the server uses. The list says which account it is of.
  3. `docker compose exec aws sign-out`, and start again with the next account.
* Rekey never tries a key it found, so it can't say what one may do.

#### Your own vaults

Rekey doesn't know which vaults you have. **Tell it in `.env`**, in the source folder. `scripts/docker-up.sh` puts these lines there, empty; replace the values with vaults that you can sign in to:

```sh
REKEY_AZURE_VAULTS=my-key-vault      # the name only, not https://my-key-vault.vault.azure.net
REKEY_AWS_REGIONS=eu-west-1          # the region your secrets are in, and the one you sign in to if that is another: eu-west-1,us-east-1
```

For AWS, add where you sign in, so it doesn't ask each time. In the AWS console, **IAM Identity Center** > **Dashboard** > **Settings summary** shows both:

```sh
REKEY_AWS_START_URL=https://d-0123456789.awsapps.com/start      # the AWS access portal URL
REKEY_AWS_SSO_REGION=eu-west-1                                  # the region of IAM Identity Center; empty: the first of REKEY_AWS_REGIONS
```

Then start again, so the settings count: `scripts/docker-up.sh --azure --aws`, or only the one you use. From then on:

* The panels have that vault or region filled in.
* The firewall lets nothing through to any other vault or region.
* `scripts/demo.sh --full` uses the first one too, for the names in its sample files. Its own settings are in `.env.demo`: a line for vaults that is empty there takes what `.env` has when a demo starts; one that you filled in stays.

`.env` stays on your computer; Git leaves it out. Leave a line empty when you don't use that cloud, or don't want a limit.

| | What your account needs, to look | What it needs to make the demo's secrets |
|---|---|---|
| Azure | The role *Key Vault Reader* on the vault | The role *Key Vault Secrets Officer*, for a moment, or another person who has it |
| AWS | `secretsmanager:ListSecrets`, `secretsmanager:ListSecretVersionIds`, `ssm:DescribeParameters` | `secretsmanager:CreateSecret`, `secretsmanager:PutSecretValue`, `ssm:PutParameter` |

A Key Vault that uses access policies instead of roles needs the secret permission *List*. One that is closed to public networks has to allow your computer's address.

**To see the whole round work with the demo**, let its sample files name secrets that are really there.

**The easy way:** run `scripts/demo.sh --full` and answer **y** when it offers to sign you in to Azure or AWS. It then shows the names in your vault, the ones changed last on top, and you pick one or two. Nothing has to be in `.env`; without a vault there it asks for the name. It doesn't offer this with `--yes`, or when `.env` names the secrets already.

**With settings**, which count for every demo:

| | Secrets that you have already | Secrets just for the demo |
|---|---|---|
| In `.env` | their names, such as `REKEY_DEMO_AZURE_SECRETS=Test--One,Test--Two` | nothing more than the vault or region |
| Which ones it uses | the first two you name for each cloud | `RekeyDemo--Jwt--SigningKey` and `RekeyDemo--Mail--Password` in Azure, `rekey-demo/orders-db` and `/rekey-demo/Stripe/ApiKey` in AWS |
| What you do before the scan | nothing | make them, once; the demo shows the commands and waits |

```sh
REKEY_DEMO_AZURE_SECRETS=Test--One,Test--Two
REKEY_DEMO_AWS_SECRETS=test/orders,/test/ApiKey      # with a slash in front: in Parameter Store; otherwise in Secrets Manager
```

These are only names; a value never belongs in `.env`. Use secrets that nothing depends on, because you will change them.

1. Run `scripts/demo.sh --full`. For another vault than your own system has, set `REKEY_DEMO_AZURE_VAULTS` or `REKEY_DEMO_AWS_REGIONS` as well.
2. When you use the demo's own names, it stops before the scan and shows the commands to make them, with your vault in them. Run those in your own terminal, with an account that may write: Rekey can't. With `--yes` it doesn't wait, so make them beforehand. A secret made after the scan counts as changed.
3. When it is done, open the **Azure** or **AWS** panel in one of the demo's viewers, sign in as it says, and press **Look up all**. They show as not changed yet.
4. Give them new values in the cloud. For its own names the demo shows the commands.
5. Press **Check all again**. Each becomes `rotated`, with the version it had and the one it has.

**To try the link**, use `cloud/azure/appsettings.json` and `cloud/aws/appsettings.json`, which the demo writes when it uses your vaults. Their settings go by the names of the secrets, such as `Test:One` for `Test--One` in Azure or `/Test/One` in AWS, with a made-up password in each. When both clouds have the same name, the login tells them apart: `azure_app1` or `aws_app1`. The demo doesn't rotate these. Press **Get list** on the panel, and **Link** beside the name. After you change the secret in the vault, **Check again** says so, and you set the status yourself: the file still has its old value.

Afterwards, delete the ones you made in the cloud yourself. In AWS each one in Secrets Manager costs a little every month.

## The firewall

Only three containers may reach anything outside Docker: `analyzers`, `azure` and `aws`. None of them can do it directly. They have to ask the container `firewall`, which runs [Squid](https://www.squid-cache.org), a widely used proxy, with the rules in [docker/firewall/squid.conf](../docker/firewall/squid.conf).

| Asked by | Let through, on port 443 only |
|---|---|
| `analyzers` | The servers of the feeds in its `nuget.config` and those in `REKEY_NUGET_HOSTS`, on another port if you give one. Without any: `api.nuget.org`. |
| `azure` | `login.microsoftonline.com`, `management.azure.com` and `<vault>.vault.azure.net` |
| `aws` | `oidc`, `portal.sso`, `sts`, `secretsmanager` and `ssm`, each followed by `.<region>.amazonaws.com`. Only the region can differ, and it must look like one: `eu-west-1`. |

* **Everything else is refused**, also a bare IP address and any other service of the same cloud, such as `s3.eu-west-1.amazonaws.com`.
* **Each container has a list and a network of its own**, so it can't use another's.
* **Traffic inside Docker doesn't pass through it**, and neither does what gatherers send: they connect straight to the intake.
* **It goes by name.** It doesn't open the encryption, so it can't see what is sent to a server you allow, and can't tell your vault from someone else's unless you name yours in `REKEY_AZURE_VAULTS`.
* `docker compose logs firewall` shows each connection with who asked: `TCP_TUNNEL` was let through, `TCP_DENIED` was refused. The number after it is `200` for connected, `403` for refused and `503` for allowed, but the server can't be reached.
* **In [Seq](#logs-and-traces)** the same is under the signal `firewall`, a few seconds later. Each entry has `Container`, `Server`, `Port` and `Outcome` (`Allowed`, `Refused` or `Unreachable`); the last two are warnings.
* **The firewall itself can't reach Seq**, because it is the one container with a way out. It writes to a small file in memory, and the container `log-sender` reads that and sends it on. When that one or Seq stops, the firewall goes on, and the entries follow later.
* **Not all of it gets to Seq.** A connection that was allowed is logged when it ends. More than 600 entries a minute of one container are left out, and what doesn't fit in the file when nobody reads it. After `log-sender` starts again, some entries can be there twice. `docker compose logs firewall` always has everything.
* To allow another address, add it to `squid.conf`. Then `docker/firewall/test.sh` tries what must be let through and what must be refused, and `docker compose restart firewall` uses it.

## Viewers

`get-viewer` shows how to look around: a link to the web viewer, Seq's address and password, and how to look into the database.

**Your own system and the demo each have their own.** Run these in the source folder. It doesn't matter whether one or both run:

| | Your own system | The demo |
|---|---|---|
| Links and logins | `docker compose exec intake get-viewer` | `docker compose --env-file .env.demo exec intake get-viewer` |
| Desktop viewer, in WSL or on a Linux desktop | `scripts/desktop-wsl.sh` | `scripts/desktop-wsl.sh --demo` |
| Web viewer's port | 8544, or `GUI_PORT` in `.env` | 8554, or `GUI_PORT` in `.env.demo` |
| How you see which one it is | no bar | an orange **DEMO** bar on top |

* The first line of `get-viewer` says whose links they are, and the last one gives the command for the other system.
* Without `--env-file .env.demo` a command is always about your own system. If that isn't running, it says `service "intake" is not running`, also while the demo runs.
* `docker compose ls` shows which ones run: `rekey` is yours, and `rekey-demo` is the demo.

The web viewer's link holds only a random id. It works once and for at most 15 minutes, and signs that browser in until the web viewer restarts, or until nobody has clicked or typed there for an hour. The page then asks for a new link, and shows no findings any more. `get-viewer` always shows an unused link, and the command to get the next one.

`desktop-wsl.sh` builds the desktop viewer, opens it and returns. It runs in a container that has only its viewer config, and nothing has to be installed. It needs WSLg for the window (`wsl --update`) and can read and save files
in one folder only, `~/rekey-files`, which only you can open. For another one, set `REKEY_DESKTOP_FILES` in `.env`. A gatherer it builds is in the volume: **Save it...** puts it in that folder. Close it before `docker compose down`, which otherwise can't remove the network and volumes it uses.

### How viewers get the findings

Every viewer asks the API, at `https://127.0.0.1:8546`. None of them opens the database. The API answers only a viewer that has a **viewer config**: a small file with the API's address, the SHA-256 of its certificate, and a token.
Setup makes two, `viewers/web.json` for the web viewer and `viewers/desktop.json` for the desktop viewer, and the scripts hand them over. Nothing has to be typed.

**The desktop viewer in Windows**, or anywhere else on this computer, while the containers run:

```sh
# in WSL, from the source folder; scripts/publish.ps1 has built dist/win-x64
docker compose exec -T intake rekey viewer-config --name windows --out - > dist/win-x64/desktop.json
dist/win-x64/rekey-desktop.exe
```

`viewers/desktop.json` itself is locked, so this makes a config of its own for Windows, and saves it only there. That config opens every finding. Keep it in a folder only you can read; it works for 90 days, also when the containers are updated. Beside `rekey-desktop.exe` it is found without `--config`, so you can also start that from Explorer. Publishing again empties `dist`: make the config again then, after `docker compose exec intake rekey api-token revoke windows`. When the containers aren't running, the viewer says so and waits.

One more viewer, for another person on this computer, gets its own config, which can be taken back without the others noticing:

```sh
docker compose exec -T intake rekey viewer-config --name laptop --out - > laptop.json    # shown once, and not kept in the volume
docker compose exec intake rekey api-token list
docker compose exec intake rekey api-token revoke laptop        # works at once
```

* **It expires**, after 90 days. `--days 7` makes that shorter, `--days 0` never. `api-token list` shows until when each works. The configs of the two viewers that start with Rekey don't expire.
* **`--read-only`** is for someone who only has to look, such as an auditor. That viewer sees the findings, hosts and warnings. Whatever changes something, makes a gatherer or a remediation script, exports the project or looks into a vault is refused by the API, not just hidden in the viewer.

If you revoke `web` or `desktop` itself, run `scripts/setup.sh` and `scripts/docker-up.sh --force-recreate` for new ones.

**Antivirus that opens HTTPS**, such as Avast's Web Shield, puts its own certificate in place of the API's. The viewer accepts that only when all of this holds: the API is on this computer, an administrator of this computer installed what
the certificate was made with, and the API proved that it has the key of the certificate named in the config. The token is sent only after that proof. The viewer then shows **read along by ...** at the top, because such a program can read what the viewer shows.
To stop that, add `https://127.0.0.1:8546` to its exceptions. Gatherers never accept a replaced certificate.

The web viewer runs in Docker, and its link also works in a browser in Windows.

In WSL the desktop viewer runs in a container and shares only the folder `~/rekey-files`: save files there. Its "Open its folder" buttons then open that folder in Windows Explorer, or in the file manager of a Linux desktop.

`scripts/docker-up.sh --open` opens all three, then shows what `get-viewer` shows. The browser has used up its link by then, so the one you see is a new one that still works. When one can't open, the others still do, and the script ends with exit code 1.

### Look into the database

The viewers show everything there is, but any program for PostgreSQL can look too, such as the PostgreSQL extension of VS Code. `get-viewer` shows what to fill in: the address, port 5432, database `rekey` and user `viewer`. This shows the password:

```sh
docker compose exec db cat /run/secrets/viewer_password.txt
```

* **That login can only read.** It can't change anything, and doesn't see the table `meta`, which has the locked key of the hashes. There are no secrets in the database, only their hashes, and those are encrypted.
* **The database has no port on this computer.** Only WSL or Linux itself reaches the address of its container. So in VS Code, connect from a WSL window (**WSL: Connect to WSL**). From Windows, or with Docker Desktop, it can't be reached.
* The address can change when the containers start again. `get-viewer` shows the new one.
* Without another program: `docker compose exec db psql -U viewer rekey`
* The database makes this login when it is new, and the intake sets what it may read each time it starts. Rekey does this only in the PostgreSQL that runs here, never on a server of yours.

## Logs and traces

```sh
docker compose logs -f intake       # as they happen
docker compose logs setup           # what the first run did
docker compose logs builder         # gatherers that were built, and why one wasn't
```

Seq has more: http://localhost:8545. `get-viewer` shows its **read-only** login: user `viewer`, with the password from `secrets/seq/admin_password.txt`.

There is no `admin` user: Seq's free license has one user, and Rekey renames that and takes its admin rights away. It searches logs and traces, but can't add or delete them, make API keys or change settings. To save searches, make dashboards or set how long logs are kept, give it all rights for a while. This starts the `seq-key` container once more, which tells Seq to do so with a key that only that container has. The next `scripts/docker-up.sh` or `docker compose up -d` takes them away again:

```sh
docker compose run --rm seq-key seq-key --login admin
```

**Filter by part:** under **Signals** in Seq, in the group **Rekey**, there is one for each part: `receiver`, `intake`, `API`, `web viewer`, `desktop viewer`, `builder`, `command line`, `analyzer builder`, `vault lookup`, `firewall` and `gatherer`. Click one to see only its entries, or several to see those of each. They combine with the others there, such as **Errors**. `gatherer` shows what came in bundles. `seq-key` adds the ones that are missing at every start, and leaves those you changed alone.

Besides log lines Seq gets **traces**: every upload is one tree of timed steps, from the request
through decrypting and storing to finding rotated secrets. Useful searches:

| Search | Finds |
| --- | --- |
| `Audit = true` | who did what: uploads, loaded and held bundles, new credentials, details opened, status and link changes, scripts, exports, gatherers, refusals |
| `Audit = true and Viewer = 'laptop'` | what was done with one viewer config |
| `Credentials[?] like '%sql01%'` | what was done with credentials of that name or server |
| `Part = 'web viewer'` | one part, like the signals: `receiver`, `intake`, `API`, `builder`, `web viewer`, `desktop viewer`, `command line`, `analyzer builder`, `vault lookup` or `firewall` |
| `From = 'gatherer'` | what came in bundles |
| `Part = 'firewall' and Outcome = 'Refused'` | what `analyzers`, `azure` and `aws` tried to reach and may not |
| `Action = 'Build'` | gatherers: who asked, for which system, how long it took, and why one failed |
| `Analyzer = 'web.config'` | what one analyzer found, logged or had trouble with, in loaded bundles |
| `BundleId = '<id>'` | everything about one bundle |
| `Outcome = 'Refused'` | uploads and connections that were turned away |
| `Outcome = 'NotLoaded'` | held bundles, with the reason |
| `@Level = 'Error'` | failed steps |
| `has(@Start) and @Elapsed > 1s` | slow steps |

**Who** is the name of the viewer config (`Viewer`), which the API takes from its token. The web viewer has one config for everybody who uses it, so give each person a config of their own (`rekey viewer-config`) when you need to tell people apart.
`rekey` commands are recorded with the user and computer that ran them, and only with arguments that can't be secret. Setup commands aren't recorded.

Every entry also has `MachineName` and `UserName`: the computer that part runs on (its full name, or the short one when it has no domain or DNS doesn't answer) and the account that started it, for example `Part = 'desktop viewer' and MachineName like 'LAPTOP1%'`. WSL has the same full name as the Windows it runs in. For the web viewer, the API and the intake that is whoever started them, not who uses them; the computer a bundle came from is `Host`. In Docker, `docker-up.sh` passes on the real names; with plain `docker compose up` they are the container's. A viewer says this itself, so for who did something go by `Viewer`.

**How each log gets to Seq.** Only what is on this list can add to it:

| From | How |
| --- | --- |
| Intake, API, builder and `rekey` commands | Straight to Seq, with the key that can only add logs. |
| Web viewer and desktop viewer | Through the API. |
| Gatherer | In its encrypted bundle, up to 1000 lines, with secrets masked. The intake logs them when it loads the bundle. What the gatherer says after it wrote the bundle, about sending it, is only in its own window; the intake logs its own side of that. |
| Receiver, firewall, `analyzers`, `azure`, `aws` | Each writes to a file in memory, and `log-sender` checks that and sends it on, a few seconds later. They have no network with Seq and not its key. `log-sender` writes the part itself, so none of them can pass for another. Only the receiver's entries can have `Audit`, and only for an upload or a refusal. More than 600 entries a minute of one container are left out; `docker compose logs <name>` has them all. |
| Setup, `seq-key`, PostgreSQL and Seq itself | Not at all: `docker compose logs <name>`. Setup runs before Seq does, and PostgreSQL can quote data in its errors. |

The viewers can't reach Seq. They hand their logs to the API, which passes them on and writes the part and the config's name itself. So an entry whose part is a viewer is what that viewer said; what the API did is under `Part = 'API'`.

Seq is a log, not a vault: its administrator can delete entries. For an audit trail that must last, keep a copy elsewhere.

How much is kept is set in `config/intake.json`; restart the intake afterwards:

* `logLevel` for Seq: `Debug` by default. `Verbose` adds every viewer refresh and every SQL statement (without its values), which is a lot.
* `consoleLogLevel` for the console: `Information` by default. `REKEY_LOG_LEVEL` in `.env` wins over it.

Gathered secrets, tokens and keys are never logged, at any level. Names of settings, servers, logins and files are. Notes that people type are left out, because they could hold a password. The gatherer never talks to Seq, because it runs on servers that may be compromised, and what came from it can't pass for something the intake says. Use `rekey-scan --verbose` to see its steps; how long each part of a scan took is
in the host's metadata under `timings`.

To do without Seq: `scripts/setup.sh --no-seq`. To use one you already have on your private network, add `--seq-url http://seq.corp.example:5341 --seq-api-key-file key.txt` instead.
Uploads and the viewers work while Seq is down, and what is logged meanwhile is sent when it is back, if that isn't too long. Compose accepts [Seq's license](https://datalust.co/doc/eula-current.pdf) for you; the free one
is for one user.

## Choosing a database

| `--provider` | What runs |
| --- | --- |
| `Postgres` (default) | A PostgreSQL container, with its data in the volume `rekey_pgdata`. |
| `Sqlite` | One encrypted file, `data/findings.db`. |
| `Postgres` with `--postgres-connection-file` | A PostgreSQL server you already run. |
| `SqlServer` with `--sqlserver-connection-file` | A SQL Server you already run. |

None holds a secret that was found: only its [hash](security-plan.md#hashes-instead-of-secrets), which rekey encrypts in all of them. With SQLite the whole file is encrypted; the others hold host names, logins and paths in clear.
Projects can be exported from any of them and imported into any other, in the viewers or with `rekey project`. That is not a full backup: keys, tokens and config aren't in it, see [Backup and restore](#backup-and-restore).

An existing deployment keeps its database. Running setup with another `--provider` starts an empty one. To take the findings along, export the project first and import it afterwards.

## Everyday commands

In the source folder, or in the folder of `REKEY_DIR`. These are about your own system. For the demo, write `docker compose --env-file .env.demo` instead of `docker compose`:

```sh
scripts/docker-up.sh                   # start, in the source folder (REKEY_DIR=<folder> before it for a deployment in a folder)
docker compose ps                      # what is running
docker compose exec intake get-viewer  # links and logins to look around; the demo's: docker compose --env-file .env.demo exec intake get-viewer
docker compose stop                    # stop, keep everything
docker compose restart receiver intake api   # after editing config/intake.json
docker compose down                    # remove the containers; your data stays
docker compose exec intake rekey token list
docker compose exec intake rekey token revoke site-a
docker compose exec intake rekey accept <bundle id>
docker compose exec intake rekey hosts add web01 sql02                  # bundles from computers you didn't add are held
docker compose exec intake rekey hosts allowed                          # who may send, and who is still missing
docker compose exec -T intake rekey hosts add --file - < hosts.txt      # a list from this computer
docker compose exec intake rekey folders add 'C:\Windows\SomeCompanyConfig'   # also scanned by gatherers built from now on
```

A bundle carried by hand goes in the inbox. Copy it under another name and rename it when it is complete:

```sh
docker compose cp site-a.credbundle intake:/inbox/site-a.part
docker compose exec intake mv /inbox/site-a.part /inbox/site-a.credbundle
```

## Updating

After getting new source code, run `scripts/docker-up.sh` again. It rebuilds the images and restarts what changed. [Plain `docker compose up` doesn't](#why-not-just-docker-compose-up).

Newer versions of all the images are looked for once a day, when you start something:

| Image | Looked for by |
|---|---|
| Seq (`datalust/seq:latest`), PostgreSQL (`postgres:19-alpine`), and Vector (`timberio/vector:latest-distroless-static`), which [sends logs to Seq](#logs-and-traces) | `scripts/docker-up.sh`; plain `docker compose up` too |
| Squid (`ubuntu/squid:7.2-26.04`), [the firewall](#the-firewall); see [newer versions of Squid](#newer-versions-of-squid) | `scripts/docker-up.sh --analyzers`, `--azure` and `--aws` only |
| .NET 10 SDK and runtime, which the images here are built on | `scripts/docker-up.sh` and `scripts/desktop-wsl.sh` only |
| The tools of Azure (`mcr.microsoft.com/azure-cli:latest`) and AWS (`amazon/aws-cli:latest`), which `rekey/azure` and `rekey/aws` are built on | `scripts/docker-up.sh --azure` and `--aws` only |
| [Syft](#whats-inside-the-images-sbom) (`anchore/syft:latest`), which lists what is in the images | the same two scripts |

Containers that keep running aren't changed until the next start.

Seq, PostgreSQL, Squid and Vector run as they are, so Compose looks for newer ones itself (`pull_policy: daily`), for Squid only when you use it. The others are what Rekey's own images are built on. Compose doesn't look at those: with plain `docker compose up`, Rekey goes on with the .NET it was built with. To look for a newer Seq and PostgreSQL right now, use `scripts/docker-up.sh --pull always`.

Build gatherers again when you want them to have the new version too.

### Newer versions of Squid

Squid's image has no tag that always is the newest version: its `latest` is an old one. So `docker-compose.yml` names a version. Updates of that version come by themselves, as above, but not the next version. To compare yours with the ten newest on Docker Hub:

```sh
scripts/squid-versions.sh
```

`scripts/docker-up.sh` does the same once a day when it starts the firewall, and shows the list only when there is a newer stable version, or when yours is gone from there. Test builds are in the list but don't count as newer. Nothing changes by itself, because a new version may read the firewall's rules differently: put its tag in `docker-compose.yml` and `scripts/docker-reset.sh`, then try it with `docker/firewall/test.sh`.

A deployment in a folder gets this version's compose file on the next `REKEY_DIR=<folder> scripts/docker-up.sh`; the old one is kept as `docker-compose.yml.old`. `setup --force` makes a new certificate and compose file, but
never new keys or passwords for your data.

### What's inside the images (SBOM)

An SBOM lists every package in an image with its version. When a vulnerability becomes known, search these files to see whether you have it. `docker-up.sh`, `desktop-wsl.sh` and `demo.sh` write one for each image they use to the `sbom` folder in the source folder, as CycloneDX JSON: Rekey's own images, and Seq, PostgreSQL and the .NET images. `docker-map.cdx.json` is for the library in the [interactive diagram](#draw-what-runs-now). An image gets a new one only when it has changed. For all images on this computer at once:

```sh
scripts/sbom.sh
```

`metadata.component.version` in the file says exactly which image it describes: its digest in the registry or, for an image Docker keeps no such digest for, its ID on this computer. [Syft](https://github.com/anchore/syft) makes the lists. It runs in a container without network, reads the image's files and never starts it. If that fails, Rekey starts anyway.

`sbom/images.log` keeps the digest of each image by others, and since when you use it. To go back to an earlier Seq, for example, after a bad update: `docker pull datalust/seq@<digest>`, `docker tag` that as `datalust/seq:latest`, and `scripts/docker-up.sh --pull never`.

**Look for known vulnerabilities** in all those lists:

```sh
scripts/sbom.sh --check
```

[Grype](https://github.com/anchore/grype) shows what has a vulnerability that a newer version fixes. It downloads the list of vulnerabilities (about 4 GB on disk, in `~/.cache/rekey`) in one container, and compares in another, which has no network. So nothing about your images is sent out. The exit code is 2 when something is high or critical. Such an entry says that the image has that version, not that Rekey uses the part with the mistake. This runs only when you ask for it.

### Is every package the right one

`docker/packages.txt` lists every NuGet package in Rekey with its version and SHA-512. While an image is built, each package that was downloaded is compared with it, before anything in it can run. When one is another file, or isn't on the list, the build stops. After you change a package or version yourself, write the list again and look at the difference before you commit it:

```sh
scripts/packages.sh
git diff docker/packages.txt
```

* Not in the list: the packages of the .NET SDK itself, whose versions change with its image. The build shows which they are. NuGet checks the signature of every package.
* The packages that analyzers of your own bring aren't in it either, nor what `scripts/publish.sh` and `publish.ps1` download outside Docker.
* The images by others are always the newest, so they can't be on such a list: `sbom/images.log` says which ones you had.

### From ~/rekey to the volume

Earlier versions kept the keys and config in `~/rekey`. `docker-up.sh` now makes a new deployment in the volume and leaves that folder alone. To go on with the old one, either put `REKEY_DIR=~/rekey` in front of the scripts,
or move it, before the first start with this version:

```sh
cd ~/rekey && docker compose down
docker compose run --rm --no-deps -v ~/rekey:/from:ro --entrypoint sh setup -c 'cp -a /from/. /deploy/'     # in the source folder
```

The findings stay in the volume `rekey_pgdata`. The earlier scripts made that one, so `down -v` doesn't delete it; `scripts/docker-reset.sh` does.

### A newer PostgreSQL

Fixes for version 19 come by themselves. A new major version can't open the data of an older one: the `db` container then stops, changes nothing, and says so in `docker compose logs db`.
Move the data once, with the earlier `docker-compose.yml`. A deployment in a folder keeps it as `docker-compose.yml.old`; otherwise take it from git:

```sh
docker compose down
docker compose -f docker-compose.yml.old up -d --wait db
(umask 077; docker compose -f docker-compose.yml.old exec -T db pg_dump -U rekey rekey > rekey.sql)
docker compose -f docker-compose.yml.old down
```

Check that `rekey.sql` ends with `PostgreSQL database dump complete`. Only then delete the old data with `docker volume rm rekey_pgdata`, and load the file as in [Backup and restore](#backup-and-restore).

### Building behind a proxy that opens HTTPS

The build then needs that proxy's certificate to download packages. Build the images once by hand; `scripts/docker-up.sh` afterwards takes these steps from Docker's build cache:

```sh
for i in intake builder; do docker build --secret id=extra_ca,src=proxy-ca.crt --target $i -t rekey/$i:latest .; done
```

## Encrypted volumes

`scripts/docker-up.sh` puts the three volumes of a new deployment (keys and config, PostgreSQL, Seq) on an encrypted disk: a LUKS image, `/var/lib/rekey/rekey-unlock-rekey.img`. Docker, `docker compose` and tools that browse volumes see ordinary volumes while it is open.

```mermaid
%%{init: {"flowchart": {"subGraphTitleMargin": {"top": 6, "bottom": 26}}}}%%
flowchart TB
  subgraph START["When Linux or WSL starts, before Docker"]
    CRED["Sealed unlock key, on disk<br/>/etc/rekey/rekey-unlock-rekey.cred"]
    SVC["Service rekey-unlock-rekey<br/>unseals the key with systemd-creds"]
    WIN["Windows DPAPI (only in WSL)<br/>opens only for your Windows account"]
    KEY["Unlock key, only in memory<br/>/run/rekey-unlock-rekey/key"]
    LISTS["A list for each container, in memory:<br/>the encryption keys of the files it needs"]
  end

  subgraph LUKS["Encrypted disk (LUKS): /var/lib/rekey/rekey-unlock-rekey.img"]
    CV[("Volume rekey_config<br/>keys, config, inbox, gatherers<br/><br/>every key file is encrypted<br/>once more, each with its own key")]
    PV[("Volume rekey_pgdata<br/>findings")]
    SV[("Volume rekey_seqdata<br/>logs")]
  end

  subgraph RUN["Containers: they see ordinary volumes"]
    SETUP["setup<br/>makes and encrypts the keys, then stops"]
    APP["receiver, intake, api, builder, web, desktop,<br/>analyzers, azure, aws, seq-key,<br/>setup-gatherer, demo"]
    OPEN["open-keys"]
    DB["db"]
    SEQ["seq"]
  end

  WIPE["Service rekey-unlock-rekey-wipe<br/>empties a volume when Docker deletes it"]

  CRED --> SVC
  SVC <--> WIN
  SVC --> KEY
  KEY ==>|"opens the disk"| LUKS
  KEY --> LISTS
  KEY -->|"the unlock key"| SETUP
  LISTS -->|"each its own"| APP
  LISTS -->|"its own"| OPEN
  CV <==> SETUP
  CV <==>|"only their own part"| APP
  CV ==>|"4 passwords and keys"| OPEN
  OPEN -->|"opened, in memory"| DB
  OPEN -->|"opened, in memory"| SEQ
  PV <==> DB
  SV <==> SEQ
  WIPE -.->|"after down -v"| LUKS

  classDef program fill:#1d4ed8,stroke:#93c5fd,color:#ffffff
  classDef storage fill:#b45309,stroke:#fcd34d,color:#ffffff
  classDef key fill:#047857,stroke:#6ee7b7,color:#ffffff
  classDef service fill:#7e22ce,stroke:#d8b4fe,color:#ffffff
  class SETUP,APP,OPEN,DB,SEQ program
  class CV,PV,SV storage
  class CRED,KEY,LISTS,WIN key
  class SVC,WIPE service
```

Blue is a container, orange is stored data, green belongs to the unlock key, and purple is a service of Linux itself, outside Docker. Not drawn: `log-sender`, which gets its key from `open-keys` too.

* **The unlock key** is random. `systemd-creds` seals it to the computer: with its TPM chip if it has one, otherwise with a key file that only root can read.
* **In WSL only**, which has no TPM, Windows encrypts it first (DPAPI). Only your Windows account on this computer can undo that.
* **A service**, `rekey-unlock-rekey`, unseals it into memory and opens the disk whenever Linux starts, before Docker. There is nothing to type after `wsl --shutdown` or a restart of Windows.
* **Every key in the volume is encrypted once more**, and each container can open only those it needs: see [below](#who-can-open-which-key). So a backup of the volumes is of no use without the unlock key either.

It needs systemd and `cryptsetup` (`sudo apt install cryptsetup-bin`), and asks for `sudo` once. The image grows with what is in it, up to 64 GB; `REKEY_DISK_SIZE=200G` before the first run allows more. `REKEY_LOCK=off` goes on without encryption.

**Save the unlock key with your backup, not on this computer.** Without it nobody can open the findings after a new installation of Linux or Windows, a lost disk, a Windows password that an administrator reset, or (with a TPM) some firmware changes:

```sh
cat /run/rekey-unlock-rekey/key
```

| Someone has | Can they read the deployment? |
| --- | --- |
| a backup of the volumes, made as below | Not the hashes of the secrets that were found, the bundles, or any key or password in `secrets/`. Host names, logins and paths, yes, and the upload tokens in `gatherers/` |
| a copy of the WSL disk, such as from `wsl --export`, on another computer or Windows account | no |
| the disk of a Linux computer with a TPM | no, only in that computer |
| the disk of a Linux computer without a TPM | yes: the key file is on it. Encrypt that disk |
| your Windows account, root, or Docker access on the running computer | yes |

Volumes from before, and those that `docker compose up` makes without the script, are not encrypted, and can't be where they are; the script then encrypts only the key files. To change that, start over with `scripts/docker-reset.sh`, or [move them](#backup-and-restore). A deployment in a
folder (`REKEY_DIR`) and one with plain `docker run` are not encrypted.

`docker compose down -v` deletes the data here too. Docker itself would leave it on the disk, so a second service, `rekey-unlock-rekey-wipe`, deletes a volume's files as soon as Docker deletes the volume. The empty disk and its unlock key stay for the next deployment; `scripts/docker-reset.sh` deletes those as well. If the volumes
are gone but their files aren't, such as after a new installation of Docker, `scripts/docker-up.sh` asks: `delete` (recommended) starts empty, `keep` brings the old findings back.

### Who can open which key

Each key file in `rekey_config` is encrypted with a key of its own, made from the unlock key. The unlock key itself goes only to `setup`, which makes the files and then stops. Every other container gets a list with the encryption keys of the files below, and can't open any other file, even when it sees it:

| Container | Can open |
| --- | --- |
| `receiver` | its certificate's password, the list of upload tokens, the receipt key |
| `intake` | database key and its own login, the password of the key that opens bundles, the receipt key, the key that signs gatherer configs, the list of upload tokens, the builder's key, the log key, and for `get-viewer` Seq's password, which only reads |
| `api` | database key and its own login, its certificate's password, the key that signs gatherer configs, the list of upload tokens, the keys of `builder`, `analyzers`, `azure` and `aws`, the log key |
| `builder` | its own key, the log key |
| `analyzers`, `azure`, `aws` | its own key |
| `web`, `desktop` | its own viewer config |
| `setup-gatherer` | the key that signs gatherer configs, the builder's key |
| `seq-key` | the log key, Seq's password, the key that manages Seq |
| `open-keys` | the three passwords of PostgreSQL, Seq's password, the log key |
| `demo`, while it runs | database key and the intake's login, the key that signs gatherer configs, the list of upload tokens, the keys of `builder` and `analyzers`, the log key |
| `db`, `seq`, `log-sender`, `firewall`, `gatherer` | nothing |

* The list is in `scripts/seal.sh`. The disk's service makes the encryption keys from it when the computer starts, in `/run/rekey-unlock-rekey`, in memory. They can't be turned back into the unlock key.
* **PostgreSQL, Seq and Vector** can't open an encrypted file. `open-keys` does it for them, into memory, one volume for each, which only that one reads. It keeps running because that memory is empty after a restart of the computer.
* **Not encrypted once more:** the private key that opens bundles and the two certificates, which are encrypted already, with passwords from `secrets/`; the finished gatherers and their configs in `gatherers/`, which are made to be copied to servers and hold an upload token; the hashes of the viewers' tokens; and what isn't secret.
* After an update that changes the list, `scripts/docker-up.sh` asks for `sudo` once.
* With `REKEY_LOCK=off`, for a deployment in a folder and with plain `docker run`, the key files aren't encrypted. Each container then still gets only its own part of the volume.

## Backup and restore

Two things belong together: the volume with the keys and config, and the findings. Stop the receiver, the intake and the API first, so nothing changes meanwhile:

```sh
docker compose stop receiver intake api
umask 077
docker compose exec -T db pg_dump -U rekey rekey > rekey.sql
docker run --rm --user 0 --entrypoint tar -v rekey_config:/deploy:ro rekey/intake czpf - -C /deploy . > rekey-config.tgz
docker compose start receiver intake api
```

Save the [unlock key](#encrypted-volumes) as well, in another place than these files. Without encrypted volumes, these two files open everything. Either way, store them encrypted, off this computer, and delete them here. With SQLite, the findings are already in the second one. For a deployment in a folder, save that folder instead of the volume.

To restore, on a computer without a deployment (see [Starting over](#starting-over)), after `docker compose build intake`:

```sh
scripts/docker-up.sh --prepare           # makes encrypted volumes. Give it the unlock key from the backup
docker compose run --rm -T --no-deps --entrypoint tar setup xzpf - -C /deploy < rekey-config.tgz
docker compose up -d --wait db
docker compose exec -T db psql -q -v ON_ERROR_STOP=1 -U rekey rekey < rekey.sql
```

Then run `scripts/docker-up.sh`.

With `docker run`, stop the container and save its one volume the same way: `-v rekey:/deploy`.

## Starting over

```sh
scripts/docker-down.sh         # stops your system and the demo's. The data stays
scripts/docker-down.sh -v      # also deletes the data of both, for good
scripts/docker-down.sh --demo  # only the demo's; also with -v
```

Why a script, when there is `docker compose down`? There can be two systems: yours, and the one of the [demo](#a-system-of-its-own), which keeps running when the demo ends so you can look around. Each is a Compose project of its own, and `docker compose down` only knows one:
yours. The demo would go on using memory, ports and networks, and with `-v` its data would stay. `scripts/docker-down.sh` finds both. It says what it stops, also cleans up an open desktop viewer or a demo that is still busy, and tells you when something is left. When a system isn't there, it says so and goes on.

| | Stops | Deletes data | Deletes images, settings and encrypted disks |
|---|---|---|---|
| `docker compose down`, `down -v` | yours | with `-v` | no |
| `scripts/docker-down.sh`, `-v` | yours and the demo's | with `-v` | no |
| `scripts/demo.sh --remove` | the demo's | yes | no |
| `scripts/docker-reset.sh` | yours; with `--demo` the demo's | yes, asks first | yes; with `--demo` not the images |

With `-v` it doesn't ask, just like `docker compose down -v`. A deployment in a folder (`REKEY_DIR=<folder>` before it) keeps its keys and findings.

`docker compose down -v` deletes the containers and all their volumes: keys, secrets, config, findings and logs, on [encrypted volumes](#encrypted-volumes) too. That includes a desktop viewer that is still open. The next `scripts/docker-up.sh` makes a new deployment, with the ports still in `.env`.

### Back to a known good state

A setup script puts the settings of a deployment back into a new, empty one: project name, allowed hosts, [folders of your own](../README.md#a-gatherer-with-its-config-built-in), DNS suffixes and aliases, and the time server. At the end it builds the gatherers, each for Windows and for Linux.

Make it while the deployment is as you want it: **Project** > **Setup script** in either viewer, where you can change what goes in, or:

```sh
docker compose exec -T intake rekey setup-script > known-good.sh
```

Then, as often as you like:

```sh
docker compose down -v                                        # DELETES keys, findings and logs
scripts/docker-up.sh                                          # new keys, on encrypted volumes
docker compose run --rm -T intake script < known-good.sh
docker compose restart receiver intake api
docker compose cp intake:/gatherers ./new-gatherers           # to copy to your servers. They hold upload tokens
```

* In PowerShell, `<` doesn't work: use `cmd /c "docker compose run --rm -T intake script < known-good.sh"`. It is a `.sh` on Windows too, because it runs inside the container. A deployment [without Docker](../README.md#projects-new-export-and-import) on Windows gets a PowerShell script.
* The script is a list of `rekey` commands without keys, passwords, tokens or findings. It does name your hosts and folders.
* **Setup makes new keys**, so gatherers from before stop working and earlier bundles can't be opened. To keep keys and findings, use a [backup](#backup-and-restore) instead.
* The API gets a new certificate and token too, so a desktop viewer on Windows needs a new [`desktop.json`](#how-viewers-get-the-findings).
* `docker compose run` also works without `docker-up.sh` before it, and sets up what is missing. The new volumes are then **not encrypted**, so run `scripts/docker-up.sh` first.
* Web farms aren't in it, because they need hosts that have reported. Neither are your own analyzer packs, viewer configs or tokens.
* It only adds. On a deployment that isn't empty, hosts and folders that aren't in the script stay.

To delete the images, the settings in `.env` and leftovers too, as if it had never run:

```sh
scripts/docker-reset.sh                  # REKEY_DIR=<folder> before it for a deployment in a folder
scripts/docker-reset.sh --demo           # only the demo's system. The images stay, as yours uses them too
```

It lists what it found and asks you to type `reset` (`--yes` skips that). Then it deletes the containers, their networks and volumes (keys, findings, logs), the rekey and Seq images, the settings in `.env`, and with `REKEY_DIR` that
folder. The next `scripts/docker-up.sh` sets everything up as if for the first time. It leaves other Docker projects alone, and stops without deleting anything when the containers or the folder aren't the ones you named. Docker's build
cache and the `postgres` image stay, since other projects can use them.

With `docker run`: `docker rm -f rekey && docker volume rm rekey`.

**There is no way back.** Bundles made for that deployment can never be opened again, and its gatherers stop working. Make a backup first if you may need them.

## How the containers are locked down

* The receiver, the intake, the API, the builder, the analyzers container, the viewers, Seq and the gatherer run with a read-only disk, without extra rights, and can't gain any. All but the gatherer and `setup` run as your user, not root.
* `setup` runs as root because Docker makes volumes and missing folders as root. It has no network, and hands what it makes to your user.
* Only the receiver can be reached from other computers, and it only takes in bundles. It has neither the key that opens them nor the database, so someone who takes it over finds no findings. The intake, which has both, has no port and no way out. The two share only the inbox, like a mailbox: the receiver drops bundles in, and the intake takes them out and checks them again. **The receiver has no network with any other container**, so whoever takes it over can't try the API, the database or Seq from there. Only the demo's made-up servers share one with it, while the demo runs. It does see the upload tokens that come by, and could delete or forge waiting bundles. For each bundle the receiver writes a receipt: who sent it, and what DNS says. It is signed with a key that only those two have.
* The web viewer, the API and Seq are published on 127.0.0.1 only. PostgreSQL isn't published at all.
* The viewers' containers have their own viewer config and nothing else: no database password, no keys. The API has the database, with a login that can only change what is in the tables, but not the key that opens bundles, nor the certificate that gatherers trust.
* Every key file is encrypted with a key of its own, and a container has only the encryption keys of [the files it needs](#who-can-open-which-key). Seeing another file is not enough to read it.
* Seq, PostgreSQL and Vector don't see the volume with the keys. `open-keys` gives each only its own password or key, in memory.
* `builder`, `analyzers`, `azure` and `aws` each answer only who has their key, so a container that ends up on their network can't use them. Setup makes a key for each, in `secrets/services`. The API has all four, the intake only the builder's, and none of the four has another's. A request without the right key is refused and logged. This doesn't stop someone with Docker access, who can take the keys from a running container.
* The builder has no port on this computer, no way out, and nothing of the deployment but its config, Seq's secrets and its own key. It gets configs that are already signed: the key that signs them stays with the API. A config holds an upload token, which can send bundles and never read any; the builder deletes it after each build. The network between them is Docker's own and plain HTTP, like the one to Seq: it doesn't leave this computer.
* The analyzers container runs only after `scripts/docker-up.sh --analyzers`. It has no port on this computer. It shares a network only with the API, the demo and `firewall`, and sees nothing but the folder with your analyzers, read-only, and its own key.
* The `azure` and `aws` containers run only after `scripts/docker-up.sh --azure` or `--aws`. They have no port on this computer and no key but their own, and write only their log, in memory. Each shares one network with the API and one with `firewall`, and can't reach the other cloud. They accept a few fixed questions, all for names, versions and dates.
* `firewall` is the only container with a normal way out. [It lets through](#the-firewall) a few named servers for each of those three, and refuses the rest. It has no port on this computer, no volume and no key, and mounts only its rules, read-only, and the file in memory for its log. `log-sender`, which reads that file and the receiver's, has no way out. Of the deployment it has only the key that can add logs to Seq. The API has no way out, so it can't contact a vault itself.
* The receiver answers computers on your network, and can't open a connection to the internet itself. Nor can the intake, the API, the viewers, the builder, Seq and the database. **Looking up names** is something else, because Docker passes that on: only the receiver and the API can do it, to compare senders with DNS and for "live" lookups in the viewers. Someone who takes one of them over could hide data in such lookups. `REKEY_DNS=127.0.0.1` in `.env` turns them off, and the address of a DNS server of yours there makes them ask only that one.
* **Closed networks.** The networks of the builder, the logs, `analyzers`, `azure`, `aws` the demo and the way to `firewall` have no address of this computer in them, so a container that is only there can't reach what listens on WSL or Linux. The database's network does have one, because that is how you [look into it](#look-into-the-database). So do `front`, `viewers` and `seq-port`, which published ports need.
* **No memory on a disk.** When a program crashes, Linux can save its memory, and WSL puts that file on the Windows disk, unencrypted. Containers write none. They don't swap either, and the unlock key and the lists made from it are in memory that is never swapped (Linux 6.4 or newer; WSL has it).
* Each container has a limit on memory and on the number of processes, so one that runs wild doesn't take the computer down.
* To use a database or Seq on another computer, the intake and the API need a way out: in a `docker-compose.override.yml`, make a network, such as `outside: {}`, and add it to the networks of those services. Don't use `front`, which is the receiver's alone. That opens the internet to them too, so limit it in your firewall. `log-sender` knows only the Seq here, so with another one the logs of the receiver, `firewall`, `analyzers`, `azure` and `aws` are only in `docker compose logs <name>`. So are the builder's: leave it without a way out.
* The .NET SDK is only in the builder and the analyzers container, so someone who gets into the intake or the API finds no compiler there.
* The database has no way out to other computers, and Seq can't reach the database. It runs like the others, with a user of its own and a read-only disk apart from its data. PostgreSQL's `postgres` user, which may do everything, can't sign in over the network. The intake's login owns the tables, the API's can only change what is in them, and neither can run a program or read a file on the server.
* Passwords and keys are files, not variables, so `docker inspect` doesn't show them.

Anyone in the `docker` group can do whatever root can on this computer, including reading that volume and the unlock key while it runs. The [security plan](security-plan.md) covers the rest.

## Recommendations for WSL

None of this is needed to run Rekey. It keeps WSL from taking more of your memory and disk than it has to. The settings are about WSL and Docker as a whole, so they also affect your other projects there.

| WSL takes too much | Do this | How often |
|---|---|---|
| Memory | [Set a limit](#memory) in `.wslconfig` | once |
| Disk, inside Linux: old images and build cache | [Clean up with a timer](#clean-up-docker-every-day) | once, then it runs daily |
| Disk, in Windows: the file stays big after a cleanup | [Make the disk sparse](#give-disk-space-back-to-windows), and it shrinks by itself | once |
| The same, without a sparse disk | [Compact it](#compact-the-disk-by-hand) | whenever it got too big |

### Memory

WSL may use half of the computer's memory unless you say otherwise. Most of what it takes is often not programs but the file cache: Linux keeps files it has read in memory, and building images reads many. Windows shows all of it as used by `vmmemWSL`.

Put this in `%UserProfile%\.wslconfig` in Windows, which doesn't exist until you make it:

```ini
[wsl2]
memory=8GB

[experimental]
autoMemoryReclaim=gradual
```

* **`memory`** is the most that WSL can take. 8 GB is a good start on a computer with 32 GB; with 16 GB it is what WSL takes anyway. Choose more if you run the demo beside your own system, or if builds get slow or stop for lack of memory.
* **`autoMemoryReclaim`** gives the cache back to Windows while WSL is idle: `gradual` does it slowly, `dropCache` at once, `disabled` never. While containers are being built, WSL isn't idle, so only the limit helps then.

The settings count after WSL has stopped. This stops every container and everything else in WSL:

```powershell
wsl --shutdown
```

To see where the memory goes, in WSL. `buff/cache` is the file cache, and `available` is what programs can still get:

```sh
free -h
docker stats --no-stream
```

To empty the cache now, without stopping anything. Linux reads the files again when it needs them:

```sh
sync && echo 1 | sudo tee /proc/sys/vm/drop_caches
```

### Clean up Docker every day

Each build leaves older images and build cache behind. A systemd timer can delete them, and then tell Windows which space is free. This needs systemd in WSL: `systemd=true` under `[boot]` in `/etc/wsl.conf`, which newer distros already have.

```sh
sudo tee /etc/systemd/system/docker-cleanup.service >/dev/null <<'EOF'
[Unit]
Description=Remove unused Docker items (volumes stay), then give free disk space back to Windows
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
ExecStart=/usr/bin/docker system prune -a -f
ExecStart=/usr/sbin/fstrim -v /
EOF
sudo tee /etc/systemd/system/docker-cleanup.timer >/dev/null <<'EOF'
[Unit]
Description=Daily Docker cleanup

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now docker-cleanup.timer
```

It runs at midnight, or soon after WSL starts when it was off then. `sudo systemctl start docker-cleanup` runs it now, and `sudo journalctl -u docker-cleanup` shows what it deleted.

* **Your data stays.** It doesn't touch volumes, so keys, findings and logs are safe. Never add `--volumes`.
* **It deletes what no running container uses**, of every project: stopped containers, networks, images and build cache. While Rekey runs, its images stay. If Rekey is stopped at that time, its containers and images go too, and the next `scripts/docker-up.sh` builds them again from the start, which takes longer and needs the internet.
* To keep what is newer than a week, write `docker system prune -a -f --filter until=168h`. Builds stay faster, and it takes more space.

### Give disk space back to Windows

WSL keeps a distro in one file, `ext4.vhdx`. It grows, but by itself doesn't shrink when you delete something in Linux. As a sparse disk, it gives the space back. In PowerShell, with the name that `wsl --list` shows:

```powershell
wsl --shutdown
```

```powershell
wsl --manage Ubuntu --set-sparse true
```

* **Make a backup first.** Microsoft still calls sparse disks experimental, and some older versions of WSL refuse this because of possible data loss. Don't force it there: run `wsl --update` first. `wsl --export Ubuntu D:\ubuntu.tar` saves the whole distro. Keep that file safe, and also save the unlock key: on another computer the [encrypted volumes](#encrypted-volumes) don't open without it.
* For distros you install later, `sparseVhd=true` under `[experimental]` in `.wslconfig` does the same. It doesn't change one you already have.
* Explorer shows the file's full size. What it really takes is **Size on disk** in its properties.
* The `fstrim` in the timer above tells the sparse disk which space is free. What is deleted on Rekey's encrypted disks is passed on too.

### Compact the disk by hand

If you don't want a sparse disk, this shrinks the file once. It grows again with use. First delete what you don't need and mark the space as free, in WSL. The first command deletes the same as [the timer](#clean-up-docker-every-day), so start Rekey first if you want to keep its images:

```sh
docker system prune -a
sudo fstrim -v /
```

Then, in PowerShell:

```powershell
wsl --shutdown
```

```powershell
wsl --manage Ubuntu --compact
```

`wsl --help` lists `--compact` if your version has it; `wsl --update` gets a newer one. Make a backup first here too, and don't start WSL or close the window until it is done.

## When something goes wrong

Start with `docker compose ps -a` and `docker compose logs setup builder receiver intake api web`.

| What you see | What to do |
| --- | --- |
| `belongs to user X, not Y` | Use `scripts/docker-up.sh`, which writes the right user to `.env`, or set `REKEY_UID` and `REKEY_GID`. |
| `was set up for port X, not Y` | `.env` has other settings than the deployment. Delete it and run `scripts/docker-up.sh`, which writes it again. For a folder, run compose in that folder. |
| `is on a Windows drive` | Leave `REKEY_DIR` out, or choose a folder inside WSL. File permissions don't protect the keys on `/mnt/c`. |
| `The keys of this deployment are locked`, or `no such file` or `does not exist` for `/run/rekey-unlock-...` or `/var/lib/rekey/...` | The encrypted disk isn't open. Run `scripts/docker-up.sh`. `systemctl status rekey-unlock-rekey` says why its service didn't run. |
| `is locked, and this container didn't get the key for it` | That container isn't meant to read that file: see [Who can open which key](#who-can-open-which-key). |
| `was locked by an earlier version of Rekey` | Start over: `docker compose down -v` deletes the deployment, then `scripts/docker-up.sh`. |
| `port is already allocated` | Another program has it. Choose another port with `scripts/setup.sh`, see above. |
| The viewer says `This needs a new link` (401) | The link was used already, is older than 15 minutes, nobody used the viewer for an hour, or it was started again. Get a new one with `docker compose exec intake get-viewer`, or for the demo `docker compose --env-file .env.demo exec intake get-viewer`. |
| `This viewer config expired` | [Make a new one](#how-viewers-get-the-findings). |
| `This viewer can only look` | Its config was made with `--read-only`. |
| `isn't in docker/packages.txt`, or `is NOT the file that is in` it, while building | [A package isn't the one on the list](#is-every-package-the-right-one). |
| `was changed outside Rekey` about analyzers | Somebody edited the list of extra analyzers, so none is built in. Look at what is in `config/analyzers`, delete `packs.json` there, and add yours again. |
| `No gatherer was built` | `docker compose logs builder` says why. If it isn't running: `scripts/docker-up.sh`. |
| `Nobody is signed in to Azure`, or to AWS | `docker compose exec azure sign-in` (or `aws`). The sign-in ends when that container stops. |
| `The azure container isn't running` | `scripts/docker-up.sh --azure`, or `--aws`. |
| `The web viewer has not started` | It is still starting or has stopped: `docker compose logs web`. |
| `The API at ... isn't answering` in a viewer | It is still starting or has stopped: `docker compose logs api`. The viewer goes on by itself when it is back. |
| `unknown or revoked` in a viewer | Its config is from another deployment, or its token was revoked. [Make one again](#how-viewers-get-the-findings). |
| `has another certificate than this viewer config names` | Another program has that port, the config is from another deployment, or something replaces the certificate that this computer doesn't know. |
| `from different versions of rekey` in a viewer | Update both: `scripts/docker-up.sh`, and the desktop viewer in Windows. |
| `external volume "rekey_pgdata" not found` | Only with a deployment in a folder: the database's volume was deleted. `scripts/docker-up.sh` makes an empty one; or restore a [backup](#backup-and-restore). |
| `this database was made with PostgreSQL ...` | See [A newer PostgreSQL](#a-newer-postgresql). |
| `there is a database from an earlier setup, but its keys are gone` | The volume with the keys was deleted by itself. Restore the keys from a [backup](#backup-and-restore), or start over with `scripts/docker-reset.sh`. |
| `password authentication failed for user "rekey"` | The volume `rekey_pgdata` is from another deployment: the same. |
| `the keys would be lost with this container` | `docker run` needs `-v rekey:/deploy`. |
| `Seq doesn't accept the password` | Seq still has data from an earlier setup. The message says which volume to remove. |
| Logs only on the console | `docker compose logs seq seq-key`. Once running, the intake goes on when Seq stops. |
| The intake, the API or the web viewer stays at *created* | Something they depend on failed: `docker compose ps -a`, then `docker compose logs <name>` for the one that restarts or exited with an error, often `seq-key` or `builder`. After a fix, run `scripts/docker-up.sh` again. |
| `the certificate does not match` on a gatherer | It was built before the certificate changed (build it again), or antivirus on that computer opens HTTPS (exclude the intake there). |
| `Also tried https://...` on a gatherer | It found no intake on either side: see [Intake and gatherer on different sides](#intake-and-gatherer-on-different-sides). |
| `this computer isn't allowed yet` on a gatherer | Press **Add to allowed hosts** on its warning card, then run it again. Nothing was gathered. |
| A bundle was uploaded but isn't in the viewer | It is held. The warnings panel and `inbox/failed/` say why; `accept` loads it. |
| `the intake stopped twice while it was loading this bundle` | It probably needs more memory than `REKEY_MEMORY` allows. If you know where it came from, raise that in `.env`, run `scripts/docker-up.sh`, and `accept` it. |
| The desktop viewer doesn't open | `~/.local/share/rekey/desktop.log`. In WSL: `wsl --update`, then `wsl --shutdown`, which stops everything in WSL. |
