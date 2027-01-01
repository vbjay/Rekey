# Security plan

Designed by [Jay Asbury](https://github.com/vbjay) with [Claude](https://claude.com/claude-code).

What Rekey protects, from whom, and what you have to do yourself. For running it in containers, see the [Docker guide](docker.md).

## Purpose

After a break-in, every credential on the affected systems counts as stolen. This tool exists to find them all and follow each one until it is replaced, so that what the attacker took stops working. It is for systems you own or are authorized to check, and for nothing else.

That makes the tool itself a risk twice over: it could be *used* as a credential stealer, and what it collects is worth stealing. Each control below answers one of these questions:

| Question | Answer | Why this way |
| --- | --- | --- |
| Can someone run it to steal credentials? | It writes only ciphertext, for a key that isn't there, and sends only to private networks. It has no hiding, no spreading, no staying behind, and never tries a login. | A stealer needs readable output, a way out and a way to stay unseen. Leaving those out costs a clean-up nothing. |
| Can someone redirect a gatherer that we made? | Its config, with the key and the address, is signed and built in, and checked at each start. The intake's certificate is pinned. | A gatherer lies around on servers where an attacker may be. Editing it must not turn it into theirs. |
| Can someone add or fake computers? | Only allowed computers are loaded, each known by its fingerprint. Everything else waits for a person. | A false "it was changed" would leave a stolen password in use. |
| Can someone read what was collected? | No secret is. Their hashes are encrypted in the database, and Docker's volumes as a whole. The key is sealed to the computer. | Backups, copied disks and exported WSL images go to places nobody watches. |
| Can someone inside misuse it? | Nothing shows a found value, what each viewer does is logged by name, and viewer tokens can be revoked one by one. | People who do the work need the list, not the values. |

These controls don't bind someone who changes the source and builds their own; see [Known limits](#known-limits). Who may run the tool, and where, stays a decision for your organization.

## Threat model

The gatherer runs on machines that may still have an attacker on them, so nothing it writes there may be readable there. Only the analyst's side, which holds the private key, can open a bundle.

| Asset | Where it lives | Threat | Control |
| --- | --- | --- | --- |
| Findings in a bundle | Target machine, then in transit | An attacker on the target, or anyone on the way, reads them | Holds [hashes instead of secrets](#hashes-instead-of-secrets). Encrypted on write to the analyst's RSA-4096 public key (AES-256-GCM payload). The gatherer has no plaintext option and holds no key that can decrypt. |
| Bundle integrity | In transit | A bundle is altered or swapped | The GCM tag covers payload and header, the upload token signs the whole file (HMAC), and a SHA-256 is compared on arrival. |
| Bundle origin | The intake | One server reports for another, for example to mark its secrets as rotated | Each bundle carries a fingerprint of its computer. A known name with another fingerprint is held until a person accepts it. So is every name that isn't on the list of allowed hosts, which starts empty. |
| Bundle date | The intake | An old or future-dated bundle outranks real ones | Uploads must be dated within 15 minutes of the intake's clock, or carry timestamps from a time server you trust. |
| Private key | Analyst side only | Theft opens every bundle | Password-protected PKCS#8 (AES-256, PBKDF2-SHA256, 600,000 rounds), readable by its owner only, never copied to targets. |
| Findings database | Analyst side | Disk theft, backups, shared drives | SQLite: the whole file is encrypted with SQLCipher. No secret is in it. Every engine: the hashes are encrypted by rekey under a data key that only the database key unlocks. |
| Docker's volumes: keys, config, findings, logs | An encrypted disk on the computer that runs Docker | Someone copies the disk, or exports the WSL image, and opens it elsewhere | LUKS, with a random key that is sealed to the computer: with its TPM if it has one, and in WSL by your Windows account. See [Encrypted storage](#encrypted-storage). |
| Secrets on screen, in exports and logs | Analyst session | Shoulder-surfing, tickets, log servers | The analyst side doesn't have them. It shows at most their length. Neither secrets nor their hashes are logged, at any level. CSV export guards against formula injection. |
| Secrets in Azure and AWS vaults | The cloud | Rekey becomes a way to read them | It never asks for a value: only names, versions and dates. See [Cloud vaults](#cloud-vaults). |
| Gatherer config | Inside the gatherer | Someone redirects the bundles | The config is signed with the deployment's key and checked at every start. |
| The tool itself | Anywhere | Used to harvest secrets over the internet | Private networks only, with no option to turn that off. The one exception carries only hashes: public time servers, which you can turn off. |
| Attacker-made config files | Target machine | Hostile XML or JSON aimed at the tools | No DTDs or external entities, size limits, no opening of files on other computers, errors recorded and never fatal. |

An attacker who controls a target can still make it report anything about *itself*. Treat a bundle as evidence of what that machine said, not of what is true.

## Data flow

```mermaid
flowchart LR
  subgraph target[Target machine]
    files[Config files] --> gather["Gatherer<br/>keeps only hashes"]
  end
  gather -. "two hashes; can be turned off" .-> time["Public time server<br/>on the internet"]
  gather -- "first asks whether it may, then sends<br/>the encrypted, signed bundle<br/>HTTPS, pinned certificate" --> upload[Receiver: takes uploads]
  gather -. "by hand" .-> inbox[(Inbox)]
  upload --> inbox
  inbox --> load[Intake: checks and decrypts]
  load --> db[(Encrypted database)]
  load -- "not proven" --> held[Held for a person]
  held -- accept --> load
  db <--> api["API, on this computer only"]
  api -. "a name; gets back<br/>version and date" .-> look["azure and aws containers<br/>(optional)"]
  look -. "through a firewall,<br/>with your sign-in" .-> cloud["Cloud vaults<br/>on the internet"]
  api -- "HTTPS, pinned certificate, token" --> view["Viewers, on this computer"]
```

Two dotted lines leave the private network: hashes to the time server, and, when you start those containers, names to your own cloud. Neither carries a secret or a finding's hash. Only the intake decrypts, also the short question a gatherer asks first. The receiver, the transfer and the target only ever handle ciphertext.

## Hashes instead of secrets

The gatherer hashes each secret in memory. Only the hash, the length, and where it was found go into the bundle. That is enough for the three things the hash is for: seeing that a secret changed, seeing that two places use the same one, and letting a remediation script check that it replaces the right one.

* **Slow.** PBKDF2-HMAC-SHA512 with 500,000 rounds, about a third of a second per secret for the gatherer. [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) advises at least 220,000. Someone who gets the hashes pays that for every guess.
* **Salted per deployment.** The salt comes from the deployment's public key, so a table made in advance (a rainbow table), or made for another deployment, is useless. It is the same for all secrets of one deployment: without that, the intake couldn't see that two hosts share a password. So one guess can be checked against all hashes of a deployment, which is one more reason for encrypting them.
* **Encrypted too.** The hash is inside the encrypted bundle, and encrypted again in the database.
* **Why PBKDF2 with SHA-512.** The scripts have to make the same hash on old servers, where nothing can be installed. Python has it, and so does Windows from Server 2008 R2 on. Argon2id, which is harder to guess on graphics cards, isn't in either. SHA-512 also [holds up against quantum computers](#quantum-computers).
* **Checked.** The intake refuses a bundle whose hashes weren't made for its key. After setup with a new key pair, start a new project: old and new hashes can't be compared.
* **No hashes of files.** A quick hash of a small file that holds little but a password would undo all this.

## On the target machine

* **Key check first.** The public key is loaded and compared with the expected key id (`--key-id`, or the one in the config) before any file is read.
* **No plaintext mode.** The bundle format has no unencrypted variant, and the intake refuses bundles for any other key.
* **Read-only.** Files are opened for reading only. Files over 2 GB are skipped by default, and links to other computers are not followed. Symbolic links and junctions on the computer itself are, each place once. That never turns into a scan of a whole drive, home or system folder. `--no-follow-links` turns it off.
* **Private addresses only.** The intake's address is checked before the scan starts, and again when connecting. Proxies are not used. Allowed: 10/8, 172.16/12, 192.168/16, 100.64/10 (VPN overlays), loopback, link-local and IPv6 fc00::/7. The intake, the API and the web viewer drop connections from any other address.
* **Looking on the other side of WSL or Docker.** When the intake's address means "this computer", the gatherer also tries `localhost` and, in WSL or a container, the computer it runs on. It checks the pinned certificate before it sends the token or the bundle.
* **One exception, which you can turn off.** Unless setup got `--no-timestamp`, or `rekey-scan --no-timestamp` is used for one run, the gatherer asks DigiCert, GlobalSign or Sectigo for two timestamps, whichever answers first. It sends hashes only, but they see your network's public address and when you scan. The list is built in; no other internet address can be set.
  The intake then trusts any timestamp signer that an authority in its system's list vouches for, so whoever can add an authority to the intake's computer could fake a date. With `rekey timestamp --url`, only that server's own certificate is trusted.
* **Output stays on the machine.** `--out` must be a local folder. Each bundle's SHA-256 is printed and written beside it, and checked when it is loaded. Once the intake has loaded an uploaded bundle, the local copy is deleted (`--no-delete-after-upload` keeps it).
* **Nothing is tried out.** The gatherer never uses a key or password it finds, and never contacts the service it belongs to. It has no database drivers.
* **Hostile files.** XML is read without DTDs, YAML aliases aren't expanded, nesting and layers of encoding have limits, every search pattern has a time limit, and large files are read in pieces.
* **Hostile archives.** Zip, gzip and tar files are read as streams and never unpacked to the disk, so the names in them can't lead anywhere. Each archive on the disk, with all those inside it, may be 4 deep, unpack to 1024 MB and hold
  100,000 files. The bytes that come out are counted, because the sizes an archive states can be false. One that goes over is stopped and listed as an error. A web.config inside an archive can't make the gatherer read this computer's files.
* **No cloud vaults.** The gatherer never contacts one. An analyzer you can add notes the names of secrets there that config files have.
* **Trusted programs.** `dotnet` runs by full path from a system folder, never from the current folder or from beside the gatherer. `dotnet user-secrets` is used by id only, so no project code runs.
* **Chosen analyzers only.** Analyzer packs are fixed when the gatherer is built. A DLL put beside it is not loaded. An added pack's code sees every file it reads: add only what you trust.
* **Added analyzers stay away from the keys and the findings.** The intake, the API and the viewers read a DLL's description (its name, classes and what it needs) and never load it. A project's tests and build do run its code: in Docker in a container
  that has no key, volume or database. A firewall lets it reach only the NuGet servers you allow (those in its `nuget.config` and in `REKEY_NUGET_HOSTS`), and logins of feeds go only to the step that downloads, never to a project's own code. Without Docker they run on this computer, as the user who runs `rekey`.
  A viewer can't send code or a path: it names a project in `src/Analyzers/3rdParty`, or a NuGet package with its exact version, of which no code runs until a gatherer does. So whoever can write in that folder, or has a viewer config, can put code in
  new gatherers, which run as administrator: give those out with that in mind. Every change is in the audit trail with the SHA-256 of each DLL, and a new gatherer's message names its extra analyzers.
* **What analyzers log can't leak what they found.** Secrets found in the file, and what looks like one in any text, are masked before an entry is shown or put in the bundle. Of an exception only the kind is kept. The intake logs such entries as said by that
  computer, so they can't pass for its own or for the audit trail.
* **Says what it couldn't read.** Files, folders and web server configs that this account may not read are listed in the bundle with the reason, and the viewers show them as a warning for that host. So "nothing found" isn't mistaken for "nothing there".
* **Nothing secret in metadata.** Names, OS, network settings, arguments, times. No environment variables. Fingerprint parts are sent as hashes, inside the encrypted bundle.
* **Who trusts an SSH key.** Of `authorized_keys` files the bundle has the path, the account, and each key's public fingerprint and comment. Options are only counted as present, never copied, since a command there can hold a password. This does show which key opens which server, so it is only in the encrypted bundle and the database, like the findings.
* **Its log stays there.** The gatherer never learns where the logs are kept. `--verbose` shows steps and times, not values.

## Moving bundles

| Path | Confidentiality | Integrity | Authenticity of the receiver |
| --- | --- | --- | --- |
| HTTPS upload | Already encrypted; TLS also hides the token | GCM tag, token signature, SHA-256 | The intake's certificate is pinned by SHA-256, so a fake server or an intercepting proxy gets nothing |
| By hand | Already encrypted | The same; a time server confirms the date | Not needed: only your key opens it |

At the intake:

* **Upload-only tokens**, one per batch. Only their hash is stored. A stolen one can send, never read.
* **Revoking works everywhere.** A revoked token can't upload, and bundles it signed are not loaded from the inbox either. Nobody can wave that through.
* **Held, not dropped.** Unsigned bundles, unknown tokens, unconfirmed dates, changed computers and hosts that aren't allowed wait in `inbox/failed/` with the reason, shown in both viewers. `rekey accept` loads one.
* **Limits.** 30 uploads per minute per address, 64 MB per bundle (`maxBundleMegabytes`). Uploads go straight to disk and are checked and loaded one at a time. The number of findings in a bundle isn't limited. In Docker every container that keeps running has a memory limit.
* **Read as a stream.** A bundle is encrypted in pieces of 64 KB, each checked before it is used; a missing, swapped, repeated or cut-off piece is noticed. It is unpacked and loaded one entry at a time, and one entry may be 16 MB at most, so a small file that unpacks to gigabytes doesn't fill the memory. Everything goes into one database transaction: when anything is wrong, even at the very end, nothing of the bundle stays.
* **Checked before opened.** The first line of an upload names its key and token; when they are wrong, the rest isn't received. The intake then checks the hash, signature, dates and computer, and only then moves the bundle to `inbox/processing/` and loads it.
* **Asked before gathering.** The gatherer first sends its computer's name and fingerprint. Until that computer is allowed, nothing is read there, so no secrets are collected for an intake that wouldn't take them.
* **Compared with the network.** The sender's address and the DNS answer for its name are compared with the addresses in the bundle. A difference is a warning, not a refusal. With Docker, the names of bundles that are copied by hand aren't looked up when they are loaded.
* **No crash loop.** A bundle that was being loaded both times the intake stopped is held, and the ones behind it load.
* **Two parts.** The receiver answers the network and only writes files to the inbox. The intake loads them and answers nobody. With Docker they are two containers: the receiver has neither the private key nor the database and no network with the others, and the intake has no port. `rekey serve` without Docker runs both in one program.
* **A receipt with each upload.** What only the receiver knows, the sender's address and the answer from DNS, goes along in a file signed with a key that only the two parts have. Without a right receipt a bundle counts as copied by hand, with the stricter rules for that. Only the name in a bundle whose signature is right is looked up.

## The receiver is trusted least

The receiver is the only part that takes something from other computers. A mistake in how it reads an upload is the likeliest way in, so with Docker it is cut off as if somebody had already taken it over. It works like a mailbox: it can put sealed bundles in, and only the intake can open them.

```mermaid
flowchart LR
  G["Gatherers<br/>on other computers"] -->|"sealed bundles, HTTPS"| R["Receiver"]
  R ==>|"bundle and receipt"| M[("Inbox<br/>the mailbox")]
  M ==>|"checks everything again,<br/>then opens it"| I["Intake"]
  I --> D[("Findings")]
  R ==>|"its log"| F[("File in memory")]
  F ==>|"reads it only"| L["log-sender"]
  L --> S["Seq"]
  I --> S
```

Thin arrows are connections, thick ones files. The receiver has no thin arrow to any other part.

| | How it is cut off |
| --- | --- |
| **Network** | It has one of its own, for its published port, without a way out. No other container is on it, so the receiver can't connect to the intake, the API, the viewers, the database, Seq, the builder or the firewall, and they can't connect to it. While the demo runs, its made-up servers are on a second one. |
| **Keys** | It has the password of its certificate, the hashes of the upload tokens, and the key that signs receipts. It doesn't have the private key, a database login, Seq's key or a key of another container. |
| **Files** | It can write to the inbox and to its log, and nowhere else. It also sees the config folder, read-only. The viewers' tokens in there are hashes, and on an [encrypted disk](#encrypted-storage) that file is locked with a key the receiver doesn't have. |
| **Bundles** | The intake doesn't take the receiver's word. It checks the receipt, hash, signature, dates and computer again before it opens a bundle. |
| **Logs** | It writes them to a file in memory. `log-sender` reads that file, writes the name `receiver` on each entry itself, keeps only known fields that look right, and passes on at most 600 entries a minute. Only an upload or a refusal can count as an audit entry. |

What someone who takes it over could still do:

* See the upload tokens that come by, and send bundles with them. Those can't be read back, and a forged one still has to be from an allowed computer with the right fingerprint. Revoke the tokens afterwards.
* Delete or hold back bundles that wait in the inbox, or fill it.
* Sign false receipts: a wrong sender's address or answer from DNS.
* Write untrue log entries under the receiver's own name, or so many that real ones are left out.
* Hide data in the names it looks up. `REKEY_DNS=127.0.0.1` turns that off.

They can't read a bundle, a finding or another part's logs.

**Without Docker** there is no such wall: `rekey serve` receives and opens bundles in one program, which has the keys and the database, and sends its logs straight to Seq. Use Docker when other computers send to it.

## Analyst side

| Item | Protection | Where |
| --- | --- | --- |
| Bundle private key | RSA-4096, PKCS#8, AES-256, PBKDF2-SHA256 with 600,000 rounds | `keys/rekey.key.pem` |
| All keys in Docker | Each file is encrypted once more, with a key of its own made from the [unlock key](docker.md#encrypted-volumes). A container has only the encryption keys of the files it needs | [who can open which](docker.md#who-can-open-which-key) |
| Config signing key | ECDSA P-256, readable by its owner only | `keys/config-signing.key.pem` |
| Database key | From a file, `REKEY_DB_KEY` or a prompt; never on a command line | `secrets/db_key.txt` |
| Data key | Random 256-bit key wrapped under the database key; `rekey reset-db-key` wraps it again | `meta` table |
| Hashes of secrets | PBKDF2-HMAC-SHA512 with 500,000 rounds, then AES-256-GCM, bound to their row | `credentials.secret_hash`, on every engine |
| PostgreSQL, SQL Server | DBAs and backups see only ciphertext for the hashes of secrets. Host names, logins and paths are stored in clear. The PostgreSQL that Docker runs by default has no port, so other computers and Windows can't reach it, has random passwords, and has no way out. | your server, or the volume `rekey_pgdata` |

* **A login that only reads.** For looking into Docker's PostgreSQL with other programs there is a login `viewer`. It may read every table but `meta`, change nothing, and read no file of the server. Its password is in `secrets/postgres/viewer_password.txt`; `get-viewer` says how to show it, but doesn't show it. WSL or Linux on this computer can reach the database's container, so whoever can run Docker here can use it. They could read the same without it.
* **Folders.** Setup lets only you open the deployment's folders; on Windows also Administrators and SYSTEM. `rekey serve` warns when others can, and `rekey protect` fixes it.
* **Never shown.** No viewer, command, export or API call can show a secret that was found, because none has it. They show its length. Remediation scripts recognize the old secret by its hash.
* **File times are a hint.** The details show when a file was last changed, as that computer tells it. Anyone who can write the file can fake that, so nothing is decided by it: a secret counts as rotated only when its value changed.
* **Parts that know little.** The receiver is the only one other computers can reach, and it only takes in bundles. The API and the web viewer listen on 127.0.0.1. With Docker each has its own container and only the keys it needs: the web viewer has no key at all, and the API can't open bundles or pose as the intake. Gatherers are compiled in one more, the builder: of those that keep running, the only one with a compiler. It has no way out and none of the deployment's keys, and gets each config already signed. The builder, and the optional containers for analyzers and cloud vaults, each answer only who sends their own key.
* **API.** Every call needs the token of a viewer config; the server keeps only its hash. Tokens have names, expire (after 90 days, unless you say otherwise) and are revoked one by one, at once. One made with `--read-only` can look and change nothing: the API has a list of what it may do, and refuses everything else. Requests from web pages, or under another host name, are refused even with a token. No call returns a secret that was found; what a viewer does is logged with its name.
* **Viewer config.** It names the API's certificate, and a viewer talks to no other. An antivirus program that opens HTTPS puts its own in between. A viewer accepts that only on this computer, only when an administrator installed what it was made with, and only after the API signed a random number with the right certificate's key. The token is sent after that. The viewer shows it, because that program can then read the findings. Whoever can read a viewer config can read every finding.
* **Audit trail.** Seq records who did what (`Audit = true`), including every gatherer that is built. The API writes it under the name of the viewer config's token, so a viewer can't act under another name. Secret values, tokens and typed notes are left out. The bundled Seq takes logs only with an API key that setup makes, which can add logs and not read them; this is checked at every start. Its login can only read. What manages Seq is a key that only the `seq-key` container gets. Someone with Docker access can use that to give the login all rights, and then add and delete entries, so it isn't tamper-proof against them.
* **API help page.** Off until someone types `api help` in the window of `rekey serve` or `docker-up.sh -i`; in Docker it then runs in a container of its own, with only the web viewer's config, until that window closes. It has a port of its own on 127.0.0.1 and a link that changes with every start, lends nobody a token, and its Content-Security-Policy lets it contact nothing else.
* **Web viewer.** On 127.0.0.1 only, opened with a link that works once, for 15 minutes. The link holds a random id, not the access token, so one left in a terminal or history opens nothing. Each browser gets a session of its own, which ends when nobody clicks or types for an hour. Other sites' requests are refused, a Content-Security-Policy allows only its own scripts, and it can't be framed.
* **Host text stays text** in both viewers, and is escaped in Markdown reports. Those are always masked.
* **A new secret goes only where the old one was.** A computer can claim any server and login, but not know the password. Credentials that match by name with different secrets are never linked automatically, and even when linked, remediation leaves them out, names their hosts, and refuses one new value for both. This is checked where the scripts are made, not only in the viewers.
* **The Linux script runs Python isolated** (`-I`), so files in the current folder or `PYTHON*` variables can't change what it does.
* **Remediation scripts hold the new secrets**, encoded but not encrypted, and their backups hold the old ones. Both are readable to anyone who gets the file. Delete them after use.
* **Logs and traces** go to the console and, if set, to Seq on the private network. They hold names, counts, times and outcomes. The intake's own keys and tokens are masked even inside error messages. A sender's trace id is ignored, so nobody can write into a trace of yours.

## Cloud vaults

Rekey doesn't get the secrets in Azure Key Vault, AWS Secrets Manager or AWS Parameter Store. It gets only **the name of a secret, its version, and when that was made**. That is enough to see that a secret was changed, and there is no value that Rekey could leak, log or show.

* **Only questions that return no value.** The containers `azure` and `aws` can run six commands, which are fixed in the program: list the secrets of a vault, or the versions of one. Two for Azure and one for AWS tell who is signed in. To see whether an Azure sign-in still counts, its tool has to ask for an access token; only the end date is taken from the answer, and the token isn't printed, logged or passed on. The commands that show a value aren't among them. No text from a viewer or a file becomes a command: every name is checked first, and passed on as one argument, without a shell.
* **Siloed.** Only those two containers can contact a cloud. The API asks them over a Docker network that has no way out, and can't reach a vault itself. Neither can the gatherer, the intake or the viewers.
* **Only named servers.** Both reach the internet only through [the firewall](docker.md#the-firewall), Squid in a container of its own. It lets `azure` connect to Microsoft's addresses for signing in and for Key Vault, and `aws` to the five AWS services that are needed, where only the region can differ. Everything else is refused and logged. It goes by name, so it can't tell your vault from someone else's: name yours in `REKEY_AZURE_VAULTS`, and your regions in `REKEY_AWS_REGIONS`.
* **You can see what was tried.** Every connection, let through or refused, is in the firewall's own log and in Seq (`Part = 'firewall'`). The firewall has no network with Seq: it writes to a file in memory, and another container, without a way out, reads that. Names in it come from the containers being watched, so only what looks like a server name is taken over, without any path, and one container can't flood the log. What Seq misses is still in `docker compose logs firewall`. The logs of `analyzers`, `azure` and `aws` go the same way, and an entry can't choose which part it is from.
* **Your sign-in stays there.** You approve it in your own browser. The login is only in that container's memory; the API and the viewers never see it, only the name of the account and its tenant or account number. A read-only viewer doesn't get those either. The container has no key, volume or database of Rekey. It stops working when the container stops.
* **Use an account that can only list:** *Key Vault Reader* in Azure; `ListSecrets`, `ListSecretVersionIds` and `DescribeParameters` in AWS. This is the part that Rekey can't do for you: with a stronger account, someone who takes over the container, or has Docker access, could use the sign-in to read secrets. With this one they can't.
* **Off by default.** They run only after `scripts/docker-up.sh --azure` or `--aws`.
* **A server's own access counts.** Changing a secret in a vault doesn't help while someone still has the way in. Rekey lists the keys and sign-ins that get a server into AWS or Azure, warns when they were on a compromised host, and says to replace them before the secrets. It also notes the ways in that have no key in a file, such as a certificate, a role or an identity. Where it finds none on a host that uses a vault, it says that there must be one. It never uses what it found. To see a key that only a running program has, the gatherer reads the variables of running programs on Linux. Only their names are kept; no value is hashed, logged or sent. The exception is four that hold the path of a login file, so that the gatherer can read that file. It never follows a path to another computer.
* **The demo can name real secrets,** if you sign in for it and pick them. The same container gives it their names and dates. They are written in the demo's sample files, on its own volume, and are gone with the demo.
* **What does leave:** names of your vaults and secrets, to the cloud they are in. Each lookup is in Rekey's audit trail with the viewer's name, and in the cloud's own logs.

## Staying up to date

Start Rekey with `scripts/docker-up.sh`, not with plain `docker compose up`. Compose starts images as they were built, and never looks for security fixes in .NET or the Azure and AWS tools below them. On a new deployment it also makes volumes that aren't encrypted. [The Docker page](docker.md#why-not-just-docker-compose-up) compares the two.

## Encrypted storage

With Docker, `scripts/docker-up.sh` puts all volumes of a new deployment on an encrypted disk. It protects a **copy**: a backup of the whole disk, a stolen drive, or a `wsl --export` that ends up on another computer. There it stays closed, because the key can't be unsealed.

It doesn't protect the **running computer**. The disk has to be open for the containers to work, with the key in memory, so root, Docker access or your Windows account can read it. A Linux computer without a TPM keeps what unseals the key on its own disk, so encrypt that disk as well.

Backups of single volumes are made while the disk is open, so they aren't encrypted by it. Every key file is therefore encrypted a second time, each with a key of its own made from the unlock key; host names, logins and paths in such a backup can be read, and so can the upload tokens in `gatherers/`.

Those separate keys also limit a container that is taken over: it has the encryption keys of the files it needs and no others, so the rest of the volume stays closed to it. Only `setup` gets the unlock key. This doesn't protect against root or Docker access on the running computer, where every key can be taken from memory.

Not encrypted this way: deployments in a folder, plain `docker run`, and volumes that `docker compose up` made without the script. [Encrypted volumes](docker.md#encrypted-volumes) has a diagram, and what `down -v` deletes.

## A second barrier

These don't stop a break-in. They limit what someone gets who is already in one container, or what is left behind when something goes wrong. All of them are for Docker, and the first also for the programs by themselves.

| What | Protects against | How | What it doesn't cover |
| --- | --- | --- | --- |
| No crash dumps | A program that crashes leaves its memory, with keys or secrets, on a disk. In WSL that is the Windows disk, outside the encrypted one. | No container may write one. The gatherer, `rekey` and the desktop viewer ask the system for none, also without Docker. | A computer set to save dumps of every program may still do so. Dumps from before are still there: in WSL, look in `%LOCALAPPDATA%\Temp\wsl-crashes`. |
| No swap | Linux moves memory with keys to a swap disk, which isn't encrypted | Containers may not swap. The unlock key and the lists of keys made from it are in memory that is never swapped. | Linux before 6.4 can't do the second part; the script says so. Programs outside Docker can be swapped, and hibernation saves all memory: encrypt the computer's own disk too. |
| Receiving apart from opening | A mistake in the only part that the network reaches gives someone the findings, or the key that opens bundles | The `receiver` container has only its certificate, the hashes of the upload tokens, and the key for receipts. It has no network with any other container, only the inbox in common with the intake. Its log goes to Seq through a file in memory, which `log-sender` checks. The `intake` container has the private key and the database, but no port, no DNS and no way out. | Someone in the receiver sees the upload tokens that come by, and can delete waiting bundles or forge ones. A forged one still has to be from an allowed computer with the right fingerprint. They can't read any bundle, not even one they stop. They can also write untrue log entries, but only under the receiver's name. While the demo runs, its made-up servers share a network with the receiver. |
| No looking up names | Data that is hidden in DNS questions. Those got out where connections couldn't. | The intake has no network that passes questions on. The web and desktop viewers and Seq have no DNS server. The builder, the database and the containers behind the firewall only have networks from which Docker passes no questions on. | **The receiver and the API still can**, because they compare senders with DNS. `REKEY_DNS` limits them to a server of yours, or turns it off. |
| The demo apart | Made-up findings among real ones, or a demo that opens or deletes yours | `scripts/demo.sh` runs in a second Compose project with its own networks, keys, tokens, database and encrypted disk. None of its containers has a volume or network of yours, and its viewers say DEMO. Its intake has no port and shares a network only with the demo's made-up servers, so no other program or computer can send to it. | Both share the computer, Docker and the images. |
| Closed networks | A container that reaches programs on the computer that runs Docker | The computer has no address in the networks of the builder, the logs, `analyzers`, `azure`, `aws` and the way to the firewall. | The networks with a published port, and the database's, which you use to look into it. The firewall itself also has a normal network. |
| A locked-down database container | Someone who takes over PostgreSQL goes further from there | A user of its own, a read-only disk apart from the data, no extra rights and none to gain, like every other container | Its data, which it has to write |
| A login for each part | Someone in the intake or the API uses the database's all-powerful login to run programs or read files there | The intake's login owns the tables. The API's can only change what is in them. Nobody can use `postgres` over the network. | Both can still read, change and delete findings: that is their work. On a database server of yours, both use the login you give. |
| A signed list of analyzers | Someone who can write to the config folder puts a DLL of theirs in every gatherer, which runs as root on all servers | The list names each DLL with its SHA-256, and is signed with the key for gatherer configs. The builder checks it again. | Whoever has that key: the intake and the API. An older signed list that is put back, or a list that is deleted, isn't noticed. The viewers show the list. |
| Limited viewers | A viewer config, cookie or open tab that is left somewhere is a way in for ever | Configs for others expire and can be read-only. The web viewer lets out a browser that nobody uses for an hour. In Docker the desktop viewer sees one folder of yours, not your whole home folder. | The desktop viewer has no such time limit: close it, or lock your screen. A read-only viewer still sees every finding. |
| Checked packages | Somebody replaces a NuGet package, or a new one comes along unnoticed | [Each package is compared](docker.md#is-every-package-the-right-one) with a list of SHA-512 hashes in the source, before the build uses it | The .NET SDK's own packages and the images by others, which change with every update. `sbom/images.log` says which ones were used when, and `scripts/sbom.sh --check` finds known vulnerabilities in them. |
| A limit on processes | One container that starts processes until the computer stops | 512 for each, 1024 where something is compiled | |

## Quantum computers

One that is large enough would break some of today's cryptography. None exists yet, but someone could keep what they copy now and open it then.

| Used for | With | Against a quantum computer |
| --- | --- | --- |
| Hashes of secrets | PBKDF2-HMAC-SHA512, all 512 bits | Holds. The best known attack only makes guessing faster. A weak password stays weak, with or without one. |
| Other hashes: files, tokens, signatures of bundles (HMAC) | SHA-256 | Holds: about 128 bits are left, and NIST sees no need to replace it. US national security systems must use SHA-384 or more ([CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF)). |
| Contents of bundles, hashes in the database, key files | AES-256 | Holds, in the same way. |
| **The key of each bundle** | RSA-4096 | **Doesn't hold.** Someone who kept a bundle could open it then, and find names of hosts, files and logins, and hashes. Not the secrets themselves. |
| **Signatures and connections**: gatherer configs, the list of analyzers, TLS | ECDSA, and what both sides of TLS support | **Don't hold.** Signatures only matter while Rekey is in use, so they can be replaced in time. |

## New machine keys

ASP.NET signs and encrypts login cookies and view state with a site's `machineKey`. Whoever has it can forge a login, or run code on the server through view state. So Rekey makes new ones with these recommendations, which you can change in the *Machine key* box:

| Setting | Recommended | Why |
|---|---|---|
| Validation | HMACSHA384, with a random 64-byte key | The NSA's [CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF) asks for SHA-384 or SHA-512 in US national security systems. HMACSHA256 is [ASP.NET's default](https://learn.microsoft.com/en-us/dotnet/api/system.web.configuration.machinekeyvalidation), and Microsoft [approves it too](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-cryptography). It has no known weakness here: SHA-384 is the wider margin, for slightly larger cookies and pages. |
| Decryption | AES with a random 32-byte key | The largest key that `machineKey` takes for AES, and what CNSA 2.0 asks for. |
| SHA1 | Only for ASP.NET 2.0 and 3.5 | Those versions don't have the SHA-2 choices. |

* The keys come from the system's cryptographic random number generator, a separate pair for each site or machine level. All hosts of a web farm get the same pair, because they need it.
* Changing only the algorithm isn't enough when a key may have leaked: a stolen key works with any algorithm.

## Operator checklist

- [ ] Run `rekey setup` on a clean analyst machine, never on a system under investigation.
- [ ] Copy `secrets/` and `keys/` to encrypted offline storage. With Docker, also save the [unlock key](docker.md#encrypted-volumes), apart from them. Losing `db_key.txt`, `key_password.txt` or `rekey.key.pem` makes everything unreadable.
- [ ] Keep a firewall in front of the intake, and never publish its port to the internet.
- [ ] Decide whether scanned computers may contact public time servers. If not, use `rekey setup --no-timestamp`.
- [ ] With Docker, start with `scripts/docker-up.sh`, so the volumes are encrypted and the images get security fixes.
- [ ] Now and then, run `scripts/sbom.sh --check` to see known vulnerabilities in the images.
- [ ] Give someone who only has to look a viewer config made with `--read-only`.
- [ ] For cloud vaults, sign in with an account that may only list.
- [ ] Make one gatherer config per batch or site, and revoke its token when that batch is done.
- [ ] Note the config key id that setup shows, and check that the gatherer shows the same one on each server.
- [ ] Run the gatherer as administrator or root, so every profile, site and program behind a web port is readable. The viewers warn about a host where it wasn't.
- [ ] List the computers you will scan as allowed hosts before the first one reports, and look at who is still missing at the end.
- [ ] Add the folders where your own programs keep settings to the gatherer's list, before building it.
- [ ] Look at held bundles before accepting them: is there a reason that computer changed?
- [ ] Share the Markdown report. It still names hosts, files and logins.
- [ ] Before ticking a credential that remediation left out, check on that host that it really uses the login.
- [ ] Run remediation scripts as a dry run first, then delete them and their backups when the change works.
- [ ] After rotating, gather again: anything still present goes back to "needs rotation" by itself.
- [ ] At the end, revoke all tokens, stop the intake, and archive or destroy the database and keys.

## Known limits

* **A bundle can fill the disk.** Nothing limits how much one bundle, or one token, adds to the database. Someone with a stolen upload token can use that until it is revoked. Watch the free space.
* **`not_exposed` is as good as the judgement behind it.** It means that a person marked every host with that secret as not compromised. Hosts that nobody judged count as exposed.
* **A compromised target can lie about itself.** Treat findings as a floor, not a complete list. One that already held the real old secret gets the new one too: clean up the host before rotating.
* **Fingerprints can be copied** by someone who already read those values on that computer, and a name is free until its real computer has reported once. The list of allowed hosts narrows that to the names on it.
* **The source code can be changed.** Someone who builds their own version, or carries a bundle off the machine themselves, isn't stopped by the private-network rule.
* **Behind NAT, a reverse proxy or Docker Desktop** the intake sees the forwarder's address, not the sender's. The address check then warns, or in Docker leaves the sender out.
* **Not code-signed.** The built-in config is signed, but Windows can't tell who made the program. Compare the SHA-256 shown when it was built.
* **A weak password can be guessed from its hash.** Whoever gets past the encryption can try guesses, slowly and only for this deployment. A long random key can't be found that way; `Summer2026!` can. So bundles and the database stay secret.
* **Hostile archives cost time.** One that unpacks to the limit can take several minutes, and many of them add up. If a scan hangs on such a folder, lower `--archive-mb` or use `--archive-depth 0`.
* **Not everything is opened.** 7z, RAR, PDF, older Office files and anything encrypted are only counted or listed. Passwords known just by the word before them are a guess, so some are missed and some aren't passwords.
* **Secrets in memory.** The gatherer holds them until they are hashed, and .NET can't guarantee they are wiped.
* **Docker's volumes** are on an encrypted disk whose key is sealed to the computer (`systemd-creds`, and in WSL also Windows DPAPI). Root, Docker access, or your Windows account on the running computer still open them, and so does the disk of a Linux computer without a TPM. See [Encrypted storage](#encrypted-storage).
* **Metadata in clear on server databases**, and so by default with Docker. Use SQLite (`--provider Sqlite`) or server-side encryption if host names and logins matter.
* **SQLite's encryption** comes from [SQLite3 Multiple Ciphers](https://utelle.github.io/SQLite3MultipleCiphers/), a maintained community project, in SQLCipher 4's file format (AES-256, HMAC-SHA512). Update its package when SQLite fixes a vulnerability; the program's SBOM shows which SQLite is inside.
* **Names in gatherers.** The config inside the gatherer names who made it and on which computer (user, machine, FQDN), so anyone who can read that file on a target sees them. These names are for tracing, not proof.
* **Self-signed intake certificate.** Safe because gatherers pin it. After replacing it, build the gatherers again.
