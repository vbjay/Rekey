#!/usr/bin/env python3
"""Draws the containers that run now as a Mermaid diagram: their images, ports, networks with addresses, volumes and encrypted disks.
With --html it writes an interactive page of them instead.

It only reads from Docker and the list of mounted disks. Docker doesn't know the size of a volume on an encrypted disk: for those it starts a
container for a moment, which can't write to them and has no network (--no-sizes skips it). It leaves environment variables and other settings out, because those can hold secrets. The one it looks at is the address of a proxy, and only to find the container with that name.
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# For the networks: easy to tell apart, on a light and a dark page.
COLORS = ["#3b82f6", "#ef4444", "#a855f7", "#f97316", "#16a34a", "#ec4899", "#65a30d", "#b4703a", "#7c8798", "#d946ef", "#0d9488", "#6d7cff"]
IMAGES, FILES, MAKES, OPENS, LEGEND = "#06b6d4", "#fbbf24", "#f8a5c2", "#a3e635", "#94a3b8"  # lines that aren't of a network, so no network has a color like these
SOLID, THICK, DASHED, DOTTED = "stroke-width:2px", "stroke-width:5px", "stroke-width:2px,stroke-dasharray:12 6", "stroke-width:3px,stroke-dasharray:3 4"

# Which service of Rekey calls which, and for what. Docker doesn't know this. Keep it the same as the diagram in 'What runs' in docs/docker.md.
# Who goes out through the firewall isn't here: that is read from the containers.
CALLS = {
    "receiver": {"intake": "bundles"},
    "intake": {"db": "findings", "builder": "builds, only by command", "seq": "logs"},
    "api": {"db": "findings", "builder": "builds", "seq": "logs", "analyzers": "builds", "azure": "vault lookups", "aws": "vault lookups"},
    "web": {"api": "findings"},
    "desktop": {"api": "findings"},
    "builder": {"seq": "logs"},
    "log-sender": {"seq": "logs"},
    "seq-key": {"seq": "gives it the log key"},
    "setup-gatherer": {"builder": "the default gatherer"},
    "demo": {"db": "findings", "builder": "builds", "seq": "logs", "analyzers": "builds"},
    "demo-1": {"receiver": "bundles"}, "demo-2": {"receiver": "bundles"}, "demo-3": {"receiver": "bundles"},
}
PORT_USERS = {"receiver": "gatherers", "api": "a desktop viewer outside Docker", "web": "your browser", "seq": "your browser"}
ROLES = {"receiver": "Takes uploads, can't open them", "intake": "Opens bundles", "log-sender": "Vector: passes logs on to Seq", "firewall": "Squid: the only way out", "demo": "Leads the demo",
         "demo-1": "Made-up server, web farm", "demo-2": "Made-up server, web farm", "demo-3": "Made-up server, on its own"}
UNLOCK_KEY = "/run/unlock.key"
# The keys of Rekey: their name, what they are for, and where setup puts them. Only names: this never opens one.
KEYS = [
    ("unlock key", "the others are encrypted, each with a key made from this one. It is kept outside the volume", [UNLOCK_KEY]),
    ("database key", "encrypts the hashes of secrets in the database", ["secrets/db_key.txt"]),
    ("bundle key", "opens the bundles that gatherers send", ["keys/rekey.key.pem", "secrets/key_password.txt"]),
    ("config signing key", "signs gatherers' configs, so nobody can change them", ["keys/config-signing.key.pem"]),
    ("upload tokens", "let gatherers send bundles, and nothing else", ["gatherers"]),
    ("intake certificate", "proves to gatherers that this is the intake", ["tls/intake.pfx", "secrets/tls_password.txt"]),
    ("receipt key", "vouches to the intake that a bundle was uploaded", ["secrets/receipt_key.txt"]),
    ("API certificate", "proves to viewers that this is the API", ["tls/api.pfx", "secrets/api_tls_password.txt"]),
    ("web viewer token", "lets the web viewer ask the API", ["viewers/web.json"]),
    ("desktop viewer token", "lets the desktop viewer ask the API", ["viewers/desktop.json"]),
    ("database login", "the intake's, which makes the tables", ["secrets/db_connection.txt"]),
    ("API's database login", "changes what is in the tables, and nothing else", ["secrets/api_db_connection.txt"]),
    ("database password", "the same two logins, for PostgreSQL itself", ["secrets/postgres/password.txt", "secrets/postgres/api_password.txt"]),
    ("read-only database password", "for looking at the database yourself", ["secrets/postgres/viewer_password.txt"]),
    ("log key", "adds logs to Seq, and nothing else", ["secrets/seq/api_key.txt"]),
    ("Seq password", "for reading logs in Seq", ["secrets/seq/admin_password.txt"]),
    ("Seq management key", "sets Seq up", ["secrets/seq-admin/management_key.txt"]),
    ("builder key", "the builder only works for who has it", ["secrets/services/builder.txt"]),
    ("analyzers key", "the same for the analyzers container", ["secrets/services/analyzers.txt"]),
    ("azure key", "the same for the azure container", ["secrets/services/azure.txt"]),
    ("aws key", "the same for the aws container", ["secrets/services/aws.txt"]),
]

def picture(shapes):
    """Written like this and not in base64, because Mermaid only takes so much text and some are there many times."""
    svg = f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 60' fill='none' stroke-width='5'>{shapes}</svg>"
    return "data:image/svg+xml," + "".join({"<": "%3C", ">": "%3E", "'": "%27", "#": "%23"}.get(ch, ch) for ch in svg)


# A network socket (RJ45), for ports and for addresses in a network: two lights, the opening with its notch, and its pins.
SOCKET = picture("<path d='M0 0h64v60H0' fill='#ccd'/><path d='M6 8h10' stroke='#2c5'/><path d='M48 8h10' stroke='#f90'/>"
                 "<path d='M8 14H56V44H44V54H20V44H8' fill='#123'/><path d='M14 20h38' stroke='#fb2' stroke-width='11' stroke-dasharray='2.5'/>")
# A safe with a key on its door, for where keys are kept.
SAFE = picture("<path d='M2 2h60v52h-8v6H44v-6H20v6H10v-6H2' fill='#678'/><path d='M9 9h46v38H9' fill='#123'/><path d='M30 28H50M39 28v9M47 28v9M16 28a7 7 0 1 0 14 0 7 7 0 1 0-14 0' stroke='#fb2'/>")

# The looks of what is in a box. Mermaid leaves all of it out when it has a < or >, and reads '#abc;' as a character.
# .rj is the network socket once more, as a style: as a picture in every container it would be most of the text.
CSS = """.nk{display:flex;align-items:center;gap:10px}
.rj{width:34px;height:32px;margin:auto;background:linear-gradient(rgb(34,204,85),rgb(34,204,85)) 3px 3px/6px 3px no-repeat,linear-gradient(rgb(255,153,0),rgb(255,153,0)) 25px 3px/6px 3px no-repeat,
repeating-linear-gradient(90deg,rgb(255,187,34) 0 1.5px,rgb(17,34,51) 1.5px 3px) 7px 8px/20px 6px no-repeat,linear-gradient(rgb(17,34,51),rgb(17,34,51)) 4px 8px/26px 15px no-repeat,linear-gradient(rgb(17,34,51),rgb(17,34,51)) 11px 22px/12px 6px no-repeat,rgb(204,204,221)}
.pk{display:flex;align-items:center;width:max-content} .pk div{flex:none} .pk .nt{flex:0 1 auto;white-space:normal;overflow-wrap:anywhere}
.pc,.po{max-width:420px;padding:12px;border:2px solid rgb(56,189,248);background:rgb(30,41,59)} .po{border-style:dashed;background:rgb(241,245,249);color:rgb(30,41,59)}
.pl{width:30px;border-top:4px solid rgb(163,230,53)} .pm{border-color:rgb(248,165,194)}
.ps{padding:10px;border:2px solid rgb(163,230,53);background:rgb(247,254,231);color:rgb(54,83,20);text-align:left;white-space:nowrap}
.ps img{width:40px;margin:auto} .pn{text-align:center} .pw{width:900px;columns:2;white-space:normal}""".replace("\n", " ")


def with_keys(name, text, lines, look="pc", link="pl", about="", wide=False):
    """The text of a container with its own key store beside it. In one box, because Mermaid can't be told to put two beside each other."""
    store = "<br/>".join(f"\N{KEY} {line}" for line in lines)
    return (f"<div class='pk'><div class='{look}'>{text}</div><div class='{link}'></div><div class='ps'><div class='pn'><div style='width:40px;margin:auto'><img src='{SAFE}'/></div>"
            f"<b>{name}-KeyStore</b>{about}</div>{f"<div class='pw'>{store}</div>" if wide else store}</div></div>")


def socket(node, text, size=64):
    return f'    {node}@{{ img: "{SOCKET}", pos: "b", w: {size}, h: {size * 15 // 16}, constraint: "on", label: "{text}" }}'


def plugged_in(ip, lines):
    """The text of a container with its network socket beside it, and its address there below that."""
    return (f"<div class='nk'><div><div class='rj'></div>"
            f"{esc(ip) if ip else 'no address'}</div><div class='nt'>{'<br/>'.join(lines)}</div></div>")


def docker(*args):
    try:
        return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, encoding="utf-8").stdout
    except FileNotFoundError:
        sys.exit("error: docker isn't here. In Windows, run this in WSL.")
    except subprocess.CalledProcessError as e:
        sys.exit("error: " + (e.stderr.strip() or f"docker {args[0]} failed."))


def esc(text):
    """Mermaid's own way to write characters that would end a label or count as HTML."""
    return "".join({'"': "#quot;", "<": "#lt;", ">": "#gt;", "&": "#amp;", "#": "#35;"}.get(ch, ch) for ch in str(text))


def this_project():
    """The Compose project of this deployment, found like the other scripts do."""
    if os.environ.get("COMPOSE_PROJECT_NAME"):
        return os.environ["COMPOSE_PROJECT_NAME"]
    try:
        with open(os.path.join(os.environ.get("REKEY_DIR") or REPO, ".env"), encoding="utf-8") as f:
            found = re.search(r"^COMPOSE_PROJECT_NAME=[\"']?([^\"'\s]+)", f.read(), re.M)
            if found:
                return found[1]
    except OSError:
        pass
    return "rekey"


def label(c, name):
    return (c["Config"].get("Labels") or {}).get("com.docker.compose." + name)


def name_of(c):
    return c["Name"].lstrip("/")


def place(path):
    """A folder of this computer, without saying whose it is: the diagram may be shown to others."""
    for start, short in ((REPO, "."), (os.path.expanduser("~"), "~")):
        if path == start or path.startswith(start + "/"):
            return short + path[len(start):]
    return path


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return ""


def encrypted_disks():
    """The open encrypted disks of this computer: device -> the image file or disk that holds it. Needs no root."""
    found = {}
    for dm in glob.glob("/sys/block/dm-*"):
        if read(dm + "/dm/uuid").startswith("CRYPT-"):
            under = [read(s + "/loop/backing_file") or "/dev/" + os.path.basename(s) for s in glob.glob(dm + "/slaves/*")]
            found["/dev/mapper/" + read(dm + "/dm/name")] = ", ".join(under)
    return found


def mounts_here():
    """Mount point -> (file system, device)."""
    found = {}
    for line in read("/proc/self/mountinfo").splitlines():
        left, _, right = line.partition(" - ")
        if right:
            at = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), left.split()[4])
            found[at] = tuple(right.split()[:2])  # a later mount covers an earlier one
    return found


def stored_on(path, mounts):
    while path not in mounts and path not in ("", "/"):
        path = os.path.dirname(path)
    return mounts.get(path, ("", ""))


def human(size):
    """'1.645GB' from Docker or a number of bytes -> '1.65 GB'. None when Docker doesn't know."""
    if isinstance(size, str):
        found = re.fullmatch(r"([\d.]+)\s*([kMGT]?B)", size)
        return f"{float(found[1]):.4g} {found[2]}" if found else None
    for unit in ("B", "kB", "MB", "GB"):
        if size < 1000:
            return f"{size:.3g} {unit}"
        size /= 1000
    return f"{size:.3g} TB"


def measure(containers, names):
    """The sizes of volumes that Docker doesn't measure. Uses an image that is here already and has 'du'."""
    images = {c["Image"]: None for c in containers if any(m.get("Name") in names for m in c.get("Mounts") or [])}
    mounts = [x for i, name in enumerate(names) for x in ("--mount", f"type=volume,source={name},target=/measure/{i},readonly,volume-nocopy")]
    for image in images:
        run = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "DAC_READ_SEARCH",
                              "--security-opt", "no-new-privileges:true", *mounts, "--entrypoint", "du", image, "-sk", *(f"/measure/{i}" for i in range(len(names)))],
                             capture_output=True, text=True, encoding="utf-8")  # an error for one file, deleted meanwhile, is no reason to stop
        found = {names[int(i)]: human(int(kb) * 1024) for kb, i in re.findall(r"^(\d+)\s+/measure/(\d+)$", run.stdout, re.M)}
        if found:
            return found
    return {}


def disk_use(device):
    """How full an encrypted disk is, from where it is mounted."""
    for at, (_, on) in mounts_here().items():
        if on == device:
            try:
                s = os.statvfs(at)
                return f"{human((s.f_blocks - s.f_bfree) * s.f_frsize)} in use, can grow to {human(s.f_blocks * s.f_frsize)}"
            except OSError:
                pass
    return None


def built_on(used):
    """What the images in use are built on, down to the first: (image, the one under it, bytes it adds), and the names of those under them.
    An image is built on another when it starts with all layers of it. One that isn't on this computer any more can't be found."""
    ids = dict.fromkeys([*used, *docker("image", "ls", "-q", "--no-trunc", "--filter", "dangling=false").split()])
    run = subprocess.run(["docker", "image", "inspect", *ids], capture_output=True, text=True, encoding="utf-8")  # it fails for an image that was deleted, but still shows the others
    known = {i["Id"]: ((i.get("RootFS") or {}).get("Layers") or [], i["Size"], (i.get("RepoTags") or [""])[0]) for i in json.loads(run.stdout or "[]")}
    links, todo = [], [i for i in used if i in known]
    for i in todo:  # grows while it runs
        layers, size, _ = known[i]
        under = [j for j, (other, _, _) in known.items() if 0 < len(other) < len(layers) and layers[:len(other)] == other]
        if under:
            j = max(under, key=lambda j: (len(known[j][0]), j in used))
            links.append((i, j, size - known[j][1]))
            if j not in todo:
                todo.append(j)
    return links, {j: known[j][2] for _, j, _ in links if j not in used}


def pick(containers, args):
    if args.containers:
        missing = [n for n in args.containers if not any(n in (name_of(c), label(c, "service")) for c in containers)]
        if missing:
            sys.exit(f"error: not running{'' if args.all else ' in ' + args.project}: {', '.join(missing)}. Running: {', '.join(sorted(label(c, 'service') or name_of(c) for c in containers)) or 'nothing'}.")
        containers = [c for c in containers if name_of(c) in args.containers or label(c, "service") in args.containers]
    return sorted(containers, key=name_of)


def kept_by(c):
    """What a container keeps outside itself: (kind, name, encrypted disk) -> which parts of it, and whether it can write them."""
    disks, here, found = encrypted_disks(), mounts_here(), {}
    parts = {m["Target"]: (m.get("VolumeOptions") or {}).get("Subpath") for m in c["HostConfig"].get("Mounts") or []}
    for m in c.get("Mounts") or []:
        kind, disk = "From this computer", None
        if m["Destination"] == UNLOCK_KEY:  # in keys_of
            continue
        if m["Type"] == "volume":
            system, device = stored_on(m.get("Source") or "", here)
            kind, disk = "In memory" if system == "tmpfs" else "Volume", disks.get(device)
        found.setdefault((kind, m.get("Name") or place(m.get("Source") or ""), disk), []).append((parts.get(m["Destination"]), bool(m.get("RW"))))
    return found


# Volumes in memory that 'open-keys' fills, and the key files in them.
OPENED = {"open-db": ["secrets/postgres/password.txt", "secrets/postgres/api_password.txt", "secrets/postgres/viewer_password.txt"], "open-seq": ["secrets/seq/admin_password.txt"], "open-logs": ["secrets/seq/api_key.txt"]}


def unlocks(source):
    """The files that a container's list has encryption keys for: from 'names' beside it, which has no keys. None when that can't be read."""
    folder, who = os.path.split(source)
    try:
        with open(os.path.join(folder, "names"), encoding="utf-8") as f:
            return {name for line in f if line.split()[:1] == [who] for name in line.split()[1:]}
    except OSError:
        return None


def handed(c):
    """The volume in memory where 'open-keys' puts the opened keys of a container that can't open them itself. None for the others."""
    return next((m["Name"] for m in c.get("Mounts") or [] if m["Type"] == "volume" and not m.get("RW") and (m.get("Name") or "").endswith(tuple("_" + name for name in OPENED))), None)


def keys_of(c):
    """The names of Rekey's keys that a container can read: those in the parts of the config volume, or folder, that it gets, and that it has the encryption key for."""
    folder = label(c, "project.working_dir") or "/none"
    parts = {m["Target"]: (m.get("VolumeOptions") or {}).get("Subpath") or "" for m in c["HostConfig"].get("Mounts") or []}
    mine, opened = None, set()
    seen = {path: None for path in c["HostConfig"].get("Tmpfs") or {}}  # where in the container -> which part. An empty folder in memory hides what is below it
    for m in c.get("Mounts") or []:
        to, source = m["Destination"], m.get("Source") or ""
        if to == UNLOCK_KEY:
            seen[to] = UNLOCK_KEY if os.path.basename(source) == "key" else None
            if source != "/dev/null" and not seen[to]:  # with /dev/null nothing is locked
                mine = unlocks(source)
        elif m["Type"] == "volume":
            opened.update(*(paths for name, paths in OPENED.items() if (m.get("Name") or "").endswith("_" + name) and not m.get("RW")))
            seen[to] = parts.get(to, "") if (m.get("Name") or "").endswith("_config") else None
        else:
            seen[to] = os.path.relpath(source, folder) if source.startswith(folder + "/") else None

    def readable(path):
        if path in opened:
            return True
        if mine is not None and path not in mine and (path.startswith(("secrets/", "viewers/")) or path == "keys/config-signing.key.pem"):
            return False
        for to, part in seen.items():
            if part is None or not (part in ("", path) or path.startswith(part + "/")):
                continue
            at = os.path.normpath(os.path.join(to, os.path.relpath(path, part or ".") if path != part else "."))
            if max((other for other in seen if at == other or at.startswith(other.rstrip("/") + "/")), key=len) == to:
                return True
        return False

    return [name for name, _, paths in KEYS if all(map(readable, paths))]


def access(parts):
    """'writes data, inbox' and 'reads parts of keys, secrets'. Without parts it is the whole volume."""
    lines = []
    for verb, write in (("writes", True), ("reads", False)):
        names = sorted({p or "" for p, w in parts if w == write})
        if len(names) > 3:
            short = sorted({p.split("/")[0] for p in names})
            names = ["parts of " * (short != names) + ", ".join(short)]
        if names:
            lines.append(esc(f"{verb} {', '.join(names)}".strip()))
    return "<br/>".join(lines)


def measured(volumes_drawn, sizes, others, containers):
    """The sizes of volumes, and of each image its size and names."""
    in_use = json.loads(docker("system", "df", "-v", "--format", "{{json .}}")) if sizes or others else {}
    volume_sizes = {v["Name"]: human(v["Size"]) for v in in_use.get("Volumes") or []} if sizes else {}
    images = {}
    for i in in_use.get("Images") or []:
        name = None if "<none>" in (i["Repository"], i["Tag"]) else f"{i['Repository']}:{i['Tag']}"
        images.setdefault(i["ID"], (human(i["Size"]), []))[1].extend([name] if name else [])
    unknown = sorted({source[1] for d in volumes_drawn for source in d if not volume_sizes.get(source[1])}) if sizes else []
    if unknown:
        volume_sizes.update(measure(containers, unknown))
    return volume_sizes, images


def is_old(picture, asked, images):
    """Whether a newer image has the name of this one now."""
    full = asked if ":" in asked.rsplit("/", 1)[-1] or "@" in asked else asked + ":latest"
    return picture in images and "@" not in full and full not in images[picture][1]


def not_used(images, used, sizes):
    """The images that no running container uses, as lines of text."""
    unused = [(names, size) for picture, (size, names) in images.items() if picture not in used]
    lines = sorted(f"{name}{', ' + size if sizes and size else ''}" for names, size in unused for name in names)
    return lines + [f"{sum(not names for names, _ in unused)} without a name, such as older builds"] * any(not names for names, _ in unused)


def handed_over(kept):
    """(who writes, who reads, name) of volumes in memory: how containers without a common network pass something on."""
    can = {(i, source, write) for i, k in enumerate(kept) for source, parts in k.items() if source[0] == "In memory" for _, write in parts}
    return sorted((i, j, source) for i, source, write in can if write for j, other, writes in can if other == source and not writes and i != j)


def proxies_of(containers):
    """(container, network, the container it goes out through), such as a firewall."""
    found = set()
    for i, c in enumerate(containers):
        for name, _, value in (v.partition("=") for v in c["Config"].get("Env") or []):
            if name.lower() not in ("http_proxy", "https_proxy"):
                continue
            try:
                host = urlsplit(value).hostname
            except ValueError:
                continue
            for net in c["NetworkSettings"].get("Networks") or {}:
                for j, other in enumerate(containers):
                    there = (other["NetworkSettings"].get("Networks") or {}).get(net)
                    if there and j != i and host in {name_of(other), there.get("IPAddress"), *(there.get("Aliases") or []), *(there.get("DNSNames") or [])}:
                        found.add((i, net, j))
    return sorted(found)


def about(network):
    """Its type, address range, and whether it has a way out: 'bridge, 172.18.0.0/16, internal'."""
    ranges = [r["Subnet"] for r in (network.get("IPAM") or {}).get("Config") or [] if r.get("Subnet")]
    no_nat = (network.get("Options") or {}).get("com.docker.network.bridge.enable_ip_masquerade") == "false"
    isolated = (network.get("Options") or {}).get("com.docker.network.bridge.gateway_mode_ipv4") == "isolated"
    return ", ".join([network["Driver"], *ranges, *(["internal, isolated"] if isolated else ["internal"] if network["Internal"] else ["no NAT"] if no_nat else [])])


def goes_out(network):
    """Whether its containers can connect to addresses outside by themselves."""
    options = network.get("Options") or {}
    return not network["Internal"] and options.get("com.docker.network.bridge.gateway_mode_ipv4") != "isolated" and options.get("com.docker.network.bridge.enable_ip_masquerade") != "false"


def in_wsl():
    return "microsoft" in read("/proc/version").lower()


def ports_of(c, networks):
    """The ports of this computer that lead to a container: (address, who can use it, port of the container) and the network they come in on."""
    joined = c["NetworkSettings"].get("Networks") or {}
    ways = [n for n in joined if n and not networks[n]["Internal"]]
    if not ways:
        return None, []
    found = set()
    for port, bound in (c["NetworkSettings"].get("Ports") or {}).items():
        for b in bound or []:
            if b["HostIp"] in ("", "0.0.0.0", "::"):
                found.add((f"localhost:{b['HostPort']}", "on all addresses of " + ("WSL" if in_wsl() else "this computer"), port))
            elif b["HostIp"] in ("127.0.0.1", "::1"):
                found.add((f"localhost:{b['HostPort']}", "only from this computer", port))
            else:
                found.add((f"{b['HostIp']}:{b['HostPort']}", "only on this address", port))
    return min(ways, key=lambda n: (-(joined[n].get("GwPriority") or 0), n)), sorted(found)  # like Docker chooses the default route


def where_kept(containers, rekey):
    """The volume or folder with the key files."""
    for c in containers:
        if label(c, "project") in rekey:
            for m in c.get("Mounts") or []:
                if m["Type"] == "volume" and (m.get("Name") or "").endswith("_config"):
                    return f"the volume {m['Name']}"
    return "the folder of this deployment"


def is_intake(c):
    return label(c, "service") == "intake" and re.search(r"/intake(:|$)", c["Config"]["Image"]) is not None


def calls_of(containers, rekey):
    """(container, network, the container it calls, for what). For projects that aren't Rekey: which service needs which, says Compose."""
    found = []
    for i, c in enumerate(containers):
        project = label(c, "project")
        if project is None:
            continue
        calls = CALLS.get(label(c, "service"), {}) if project in rekey else {need.split(":")[0]: "needs" for need in (label(c, "depends_on") or "").split(",")}
        for j, other in enumerate(containers):
            if j == i or label(other, "project") != project or label(other, "service") not in calls:
                continue
            both = (c["NetworkSettings"].get("Networks") or {}).keys() & (other["NetworkSettings"].get("Networks") or {}).keys()
            if both:  # in several: the one with the fewest others, which is there for this
                net = min(both, key=lambda n: (sum(n in (x["NetworkSettings"].get("Networks") or {}) for x in containers), n))
                found.append((i, net, j, calls[label(other, "service")]))
    return found


def draw(containers, volumes=True, direction="TD", rekey=(), finished=(), with_images=True, sizes=True, others=False):
    out = [
        # Without the margin the title of a box covers what is in it. And Mermaid 12 makes a dashed line solid where it hops over another.
        '%%{init: {"themeCSS": "' + CSS + '", "flowchart": {"wrappingWidth": 330, "subGraphTitleMargin": {"top": 6, "bottom": 48}}, "elk": {"lineHops": false}}}%%',
        "flowchart " + direction,
        "  classDef container fill:#1e293b,stroke:#38bdf8,stroke-width:2px,color:#f8fafc;",
        "  classDef again fill:#f1f5f9,stroke:#38bdf8,stroke-dasharray:4 3,color:#1e293b;",
        "  classDef volume fill:#1e1b4b,stroke:#fbbf24,stroke-width:1.5px,color:#fef3c7;",
        f"  classDef image fill:#0e7490,stroke:{IMAGES},stroke-width:2px,color:#ffffff;",
        f"  classDef base fill:#cffafe,stroke:{IMAGES},stroke-width:1.5px,color:#164e63;",
        "  classDef internet fill:#fee2e2,stroke:#dc2626,stroke-width:3px,color:#7f1d1d;",
        "  classDef pair fill:#0000,stroke:#94a3b8,color:#f8fafc;",
        "  classDef disk fill:#dcfce7,stroke:#16a34a,stroke-width:2px,color:#14532d;",
    ]
    if not containers:
        return out + ['  empty["No running containers"]']
    for c in [*containers, *finished]:
        (c["NetworkSettings"].get("Networks") or {}).pop("none", None)  # Docker's name for having no network
    joined = [c["NetworkSettings"].get("Networks") or {"": {}} for c in containers]
    kept = [kept_by(c) for c in containers]
    passed = handed_over(kept)
    keys = [keys_of(c) if label(c, "project") in rekey else [] for c in containers]
    if not volumes:
        kept = [{} for _ in containers]
    nets = {net: [i for i, has in enumerate(joined) if net in has] for net in sorted({net for has in joined for net in has})}

    out_through = proxies_of(containers)
    serves = {(j, net) for _, net, j in out_through}
    calls = [c for c in calls_of(containers, rekey) if c[:3] not in out_through]
    linked = {(i, net) for i, net, j, _ in calls for i in (i, j)} | {(i, net) for i, net, j in out_through for i in (i, j)}

    networks = {n["Name"]: n for n in json.loads(docker("network", "inspect", *filter(None, nets)))} if any(nets) else {}
    ports = [ports_of(c, networks) for c in containers]

    def main_net(i):
        """Mermaid can't let boxes overlap, so a container in several networks is drawn again in each. Its details and
        volumes are in one, where it does its work: where others call it, or its port comes in, or else the smallest.
        For a proxy it is the side where it goes out."""
        return min(joined[i], key=lambda net: ((i, net) in serves, -sum(c[1:3] == (net, i) for c in calls), not ports[i][1] or ports[i][0] != net, len(nets[net]), net))

    main = [main_net(i) for i in range(len(containers))]
    drawn = [{source: to for source, to in k.items() if source[0] == "Volume"} for k in kept]  # the rest is text in the container, or the lines hide the picture
    links, nodes, disks, pictures = [], {}, {}, {}
    volume_sizes, images = measured(drawn, sizes, others, containers)
    ways_out = {net for _, net, _ in out_through} | {main[j] for _, _, j in out_through}
    uses = {disk: disk_use(device) for device, disk in encrypted_disks().items()} if sizes else {}
    for n, (net, members) in enumerate(nets.items()):
        out.append(f'  subgraph n{n} ["{"Network: " + esc(net) + "<br/>" + esc(about(networks[net])) if net else "No network" if all(containers[i]["HostConfig"].get("NetworkMode") == "none" for i in members) else "No network of its own"}"]')
        if any((i, net) in linked for i in members):
            out.append("    direction TB")
        elif net not in ways_out and not any(drawn[i] for i in members if main[i] == net):
            out.append("    direction LR")  # containers below each other. Mermaid ignores it when one has a line to the outside
        for i in sorted(members, key=lambda i: main[i] == net):
            c, ip = containers[i], joined[i][net].get("IPAddress") or joined[i][net].get("GlobalIPv6Address")
            lines = [f"<b>{esc(name_of(c))}</b>"]
            if main[i] == net:
                if with_images:
                    links.append((IMAGES, SOLID, f"  {pictures.setdefault(c['Image'], f'i{len(pictures)}')} --> n{n}c{i}"))
                else:
                    lines.insert(1, f"<i>{esc(c['Config']['Image'])}</i>")
                if label(c, "project") in rekey and label(c, "service") in ROLES:
                    lines.insert(1, f"<b>{ROLES[label(c, 'service')]}</b>")
                seen = drawn[i].keys() | {source for *who, source in passed if i in who}
                lines += [f"{kind}: {esc(name)}" for kind, name, _ in sorted(kept[i].keys() - seen, key=str)]
                for source, to in sorted(drawn[i].items(), key=str):  # one line, however many places it has in the container
                    if source not in nodes:
                        nodes[source] = f"v{len(nodes)}"
                        disks.setdefault(source[2], []).append(f'{nodes[source]}[("{source[0]}<br/>{esc(source[1])}{"<br/>" + volume_sizes[source[1]] if volume_sizes.get(source[1]) else ""}")]:::volume')
                    arrow = "<-.->" if any(write for _, write in to) else "-.->"  # from the volume, so it comes above who uses it
                    links.append((FILES, DASHED, f'  {nodes[source]} {arrow}|"{access(to)}"| n{n}c{i}'))
            text, look = plugged_in(ip, lines) if net else "<br/>".join(lines), "container" if main[i] == net else "again"
            if look == "container" and keys[i]:
                text, look = with_keys(esc(name_of(c)), text, map(esc, keys[i]), about="<br/>in memory" * bool(handed(c))), "pair"
            out.append(f'    n{n}c{i}["{text}"]:::{look}')
        with_lines = [i for i in members if main[i] == net and drawn[i]]
        out += [f"    n{n}c{i} ~~~ n{n}c{with_lines[0]}" for i in members if with_lines and main[i] != net and (i, net) not in linked]
        out.append("  end")
    if with_images:
        links += [(IMAGES, SOLID, f"  {pictures.setdefault(c['Image'], f'i{len(pictures)}')} --> f{k}") for k, c in enumerate(finished)]
    layered, bases = built_on(list(pictures)) if pictures else ([], {})
    if pictures:
        out.append('  subgraph images ["Images they run, and what those are built on"]')
        for picture, node in list(pictures.items()):
            size = images.get(picture, (None, []))[0]
            asked = next(c["Config"]["Image"] for c in [*containers, *finished] if c["Image"] == picture)
            out.append(f'    {node}@{{ shape: st-rect, label: "<b>{esc(asked)}</b>{"<br/>older build, still in use" if is_old(picture, asked, images) else ""}{"<br/>" + size if sizes and size else ""}" }}\n    class {node} image')
        for picture, name in bases.items():
            size = images.get(picture, (None, []))[0]
            pictures[picture] = f"i{len(pictures)}"
            out.append(f'    {pictures[picture]}@{{ shape: st-rect, label: "{esc(name)}{"<br/>" + size if sizes and size else ""}" }}\n    class {pictures[picture]} base')
        out += ["  end"]
        links += [(IMAGES, THICK, f'  {pictures[j]} ==>{f'|"plus {human(more)}"|' if sizes else ""} {pictures[i]}') for i, j, more in layered]
    if others:
        lines = [*map(esc, not_used(images, {c["Image"] for c in [*containers, *finished]} | bases.keys(), sizes))]
        if lines:
            out.append(f'  unused["<b>Images that no running container uses</b><br/>{"<br/>".join(lines)}"]:::image')
    for d, (disk, inside) in enumerate(disks.items()):
        out += ["  " + v for v in inside] if disk is None else [f'  subgraph d{d} ["Encrypted disk: {esc(disk)}{"<br/>" + uses[disk] if uses.get(disk) else ""}"]', *("    " + v for v in inside), "  end", f"  class d{d} disk"]

    number = {net: n for n, net in enumerate(nets)}
    doors = []
    for i, c in enumerate(containers):
        net, opened = ports[i]
        user = PORT_USERS.get(label(c, "service")) if label(c, "project") in rekey else None
        for address, who, port in opened:
            doors.append(socket(f"p{len(doors)}", f'<b>{address}</b><br/>{f"for {user}<br/>" if user else ""}{who}<br/>opens {esc(port)} in {esc(name_of(c))}'))
            links.append((number[net], DOTTED, f'  p{len(doors) - 1} -.-> n{number[net]}c{i}'))
    if doors:
        out += [f'  subgraph here ["This computer{": Windows and WSL" if in_wsl() else ""}"]', *doors, "  end"]
    links += [(number[net], DOTTED, f'  n{number[net]}c{i} -.->|"{esc(what)}"| n{number[net]}c{j}') for i, net, j, what in calls]
    links += [(number[net], DOTTED, f'  n{number[net]}c{i} -.->|"goes out through"| n{number[net]}c{j}') for i, net, j in out_through]
    links += [(MAKES, THICK, f'  n{number[main[i]]}c{i} ==>|"opens its keys, in memory"| n{number[main[j]]}c{j}') for i, j, (_, name, _) in passed if name.endswith(tuple(OPENED))]
    passed = [p for p in passed if not p[2][1].endswith(tuple(OPENED))]
    links += [(FILES, DASHED, f'  n{number[main[i]]}c{i} -.->|"logs, in memory"| n{number[main[j]]}c{j}' if label(containers[j], "service") == "log-sender"
               else f'  n{number[main[i]]}c{i} -.->|"{esc(name)}, in memory"| n{number[main[j]]}c{j}') for i, j, (_, name, _) in passed]
    links += [(number[net], DOTTED, f"  n{number[net]}c{j} -.-> n{number[main[j]]}c{j}") for j, net in sorted(serves) if main[j] != net]
    ends = [j for j in sorted({j for j, _ in serves}) if main[j] and not networks[main[j]]["Internal"]]
    if ends:
        out.append('  outside("<span style=\'font-size:48px\'>\N{GLOBE WITH MERIDIANS}</span><br/><b>Internet</b><br/>outgoing only"):::internet')
        links += [(number[main[j]], DOTTED, f"  n{number[main[j]]}c{j} -.->" + ('|"only allowed addresses"|' if label(containers[j], "project") in rekey else "") + " outside") for j in ends]
    held = [keys_of(c) if label(c, "project") in rekey else [] for c in finished]
    used = [(name, purpose) for name, purpose, _ in KEYS if any(name in has for has in keys + held)]
    what_for = [f"<b>{esc(name)}</b>: {esc(purpose)}" for name, purpose in used]
    if finished:
        out.append('  subgraph finished ["Ran once and stopped"]')
        for k, c in enumerate(finished):
            ours, service, code = label(c, "project") in rekey, label(c, "service"), c["State"]["ExitCode"]
            makes = ours and service == "setup"
            lines = [f"<b>{esc(name_of(c))}</b>"] + [f"<i>{esc(c['Config']['Image'])}</i>"] * (not with_images) + [f"failed: exit code {code}"] * (code != 0)
            text, look = "<br/>".join(lines + ["makes all keys, the first time"] * (makes and bool(used))), "again"
            if makes and used:
                text, look = with_keys(esc(name_of(c)), text, what_for, "po", "pl pm", "<br/>all of them, in " + esc(where_kept([*containers, *finished], rekey)), len(used) > 6), "pair"
            elif held[k]:
                text, look = with_keys(esc(name_of(c)), text, map(esc, held[k]), "po"), "pair"
            out.append(f'    f{k}["{text}"]:::{look}')
            for i, other in enumerate(containers):  # what it did for one that runs
                if ours and label(other, "project") == label(c, "project") and (did := CALLS.get(service, {}).get(label(other, "service"))):
                    net = next((net for net in joined[i] if net in (c["NetworkSettings"].get("Networks") or {})), main[i])
                    links.append((number[net], DOTTED, f'  f{k} -.->|"{esc(did)}"| n{number[net]}c{i}'))
        out.append("  end")
    if used and not any(label(c, "project") in rekey and label(c, "service") == "setup" for c in finished):
        out.append(f"""  keys["<div style='text-align:left'>{"<br/>".join(f"{chr(0x1F511)} {line}" for line in what_for)}</div>"]:::again""")

    # The legend: only what this diagram has.
    out += ['  subgraph legend ["Legend"]', f'    lc["{plugged_in("address", ["<b>A container</b>", "with its details, in a network"])}"]:::container']
    if any(look == DOTTED for _, look, _ in links):
        out.append(f'    la["{plugged_in("address", ["Another container, or one that has", "its details in another network"])}"]:::again')
        links.append((LEGEND, DOTTED, '  la -.->|"<b>Dotted</b>: network. Who calls whom,<br/>in the color of that network"| lc'))
    if doors:
        out.append(socket("lp", "A port of this computer"))
        links.append((LEGEND, DOTTED, '  lp -.->|"<b>Dotted</b>: leads to it"| lc'))
    if nodes:
        out.append('    lv[("A volume")]:::volume')
        links.append((FILES, DASHED, '  lv <-.->|"<b>Dashed</b>: files.<br/>One arrow: only reads them.<br/>Two arrows: writes them too"| lc'))
    if used:
        out.append(f'    lk["{with_keys("container", "<b>container</b>", ["The keys that it can open"], about="<br/>belongs to the container beside it")}"]:::pair')
        out.append("    lc ~~~ lk")
        if any(label(c, "service") == "open-keys" for c in containers):
            out.append('    lw["A container that opens<br/>keys for another"]:::container')
            links.append((MAKES, THICK, '  lw ==>|"<b>Thick, pink</b>:<br/>puts keys in its store"| lk'))
    if passed:
        out.append('    lm["<b>Another container</b>"]:::container')
        links.append((FILES, DASHED, '  lc -.->|"<b>Dashed</b>, between containers:<br/>passed on in memory"| lm'))
    if pictures:
        out.append('    li@{ shape: st-rect, label: "<b>An image</b>" }\n    class li image')
        links.append((IMAGES, SOLID, '  li -->|"<b>Solid</b>:<br/>the image it runs"| lc'))
        if bases:
            out.append('    lb@{ shape: st-rect, label: "An image that others<br/>are built on" }\n    class lb base')
            links.append((IMAGES, THICK, '  lb ==>|"<b>Thick</b>: built on it,<br/>with how much that adds"| li'))
    out.append("  end")

    # Invisible links, for rows of networks instead of one that is too long to read. Those with volumes come first, below them.
    lined = [n for n, net in enumerate(nets) if any(main[i] == net and drawn[i] for i in nets[net])]
    path = [number[net] for net in sorted(ways_out) if number[net] not in lined]
    rest = [n for n in range(len(nets)) if n not in lined + path]
    givers = {number[main[i]] for i, _, _ in passed}  # they have lines that give them their place
    free = [n for n in rest if n not in givers]
    if nodes or pictures:  # the volumes and the images beside each other, above everything
        top = list(nodes.values())
        below = ["here"] * bool(doors) + [f"n{n}" for n in path + rest if n not in lined] + ["finished"] * bool(finished)
        out += [f"  {top[k * len(top) // len(below)]} ~~~ {b}" for k, b in enumerate(below) if top]
        out += [f"  images ~~~ {b}" for b in below if pictures]
    out += [f"  n{a} ~~~ n{b}" for a, b in zip(lined, free)] + [f"  n{a} ~~~ n{b}" for a, b in zip(free, free[4:])]
    color = {n: COLORS[k % len(COLORS)] for k, n in enumerate(lined + path + rest)}
    out += [f"  style n{n} stroke:{color[n]},stroke-width:3px" for n in range(len(nets))]
    first = sum(" ~~~ " in line for line in out)  # Mermaid colors lines by their number, and counts the invisible ones too
    out += [line for *_, line in links]
    alike = {}  # one line for all that look the same, since Mermaid only takes so much text
    for k, (which, look, _) in enumerate(links):  # a network, or a color
        alike.setdefault(f"stroke:{color.get(which, which)},{look}", []).append(str(first + k))
    return out + [f"  linkStyle {','.join(those)} {style}" for style, those in alike.items()]


def limits_of(c):
    """What Docker holds a container to, in words."""
    h, user = c["HostConfig"], c["Config"].get("User")
    caps = [*map(str.upper, h.get("CapAdd") or [])]
    dropped = "ALL" in map(str.upper, h.get("CapDrop") or [])
    return [line for line in (
        f"memory: {human(h['Memory'])}" if h.get("Memory") else "memory: no limit",
        f"processors: {h['NanoCpus'] / 1e9:g}" if h.get("NanoCpus") else "processors: no limit",
        f"processes: {h['PidsLimit']}" if (h.get("PidsLimit") or 0) > 0 else "processes: no limit",
        "user: " + (user or "root, unless its image says otherwise"),
        "PRIVILEGED: it can do all that root on this computer can" if h.get("Privileged") else
        "Linux capabilities: " + (", ".join(caps) or "none") if dropped else "Linux capabilities: Docker's defaults" + "".join(", " + cap for cap in caps),
        "its own files can't be changed" if h.get("ReadonlyRootfs") else "its own files can be changed",
        "can't get more rights than it started with" if any(o.startswith("no-new-privileges") and not o.endswith("false") for o in h.get("SecurityOpt") or []) else "programs in it can get more rights (no-new-privileges is off)",
    )]


def collect(containers, volumes, rekey, finished, with_images, sizes, others):
    """The same as draw(), as things and the links between them. Only what is picked here gets into the page: never what 'docker inspect' says as a whole."""
    nodes, links, every = [], [], [*containers, *finished]
    for c in every:
        (c["NetworkSettings"].get("Networks") or {}).pop("none", None)
    ids = [f"c{i}" for i in range(len(every))]
    joined = [c["NetworkSettings"].get("Networks") or {} for c in every]
    kept = [kept_by(c) for c in every]
    drawn = [{source: to for source, to in k.items() if volumes and source[0] == "Volume"} for k in kept]
    names = sorted({net for has in joined[:len(containers)] for net in has})
    networks = {n["Name"]: n for n in json.loads(docker("network", "inspect", *names))} if names else {}
    volume_sizes, images = measured(drawn, sizes, others, every)
    net_id = {net: f"n{n}" for n, net in enumerate(names)}
    color = {net: COLORS[n % len(COLORS)] for n, net in enumerate(names)}

    def link(kind, source, target, text="", net=None, **more):
        links.append({"kind": kind, "source": source, "target": target, "text": text, **({"net": net_id[net], "color": color[net]} if net else {}), **more})

    def words(parts):
        return re.sub("#(\\w+);", lambda m: {"quot": '"', "lt": "<", "gt": ">", "amp": "&", "35": "#"}[m[1]], access(parts).replace("<br/>", ", "))

    out_through = proxies_of(containers)
    for i, c in enumerate(every):
        ours, service, runs = label(c, "project") in rekey, label(c, "service"), i < len(containers)
        mode, state = c["HostConfig"].get("NetworkMode") or "", c["State"]
        nodes.append({
            "id": ids[i], "kind": "container" if runs else "once", "name": name_of(c), "role": ROLES.get(service, "") if ours else "",
            "state": state["Status"] + (f", {state['Health']['Status']}" if state.get("Health") else "") if runs else f"ran once, exit code {state['ExitCode']}", "code": state.get("ExitCode") or 0,
            "without": "" if joined[i] else "It has no network." if mode == "none" else "It shares the network of another container." if mode.startswith("container:") else "None.",
            "maker": ours and service == "setup", "handed": bool(handed(c)), "proxies": sorted({ids[j] for a, _, j in out_through if a == i}),
            "folders": sorted(f"{kind}: {name} ({words(to)})" for (kind, name, _), to in kept[i].items() if kind == "From this computer"), "limits": limits_of(c)})
        for net, has in joined[i].items() if runs else ():
            link("member", ids[i], net_id[net], has.get("IPAddress") or has.get("GlobalIPv6Address") or "", net)
        for (_, name, disk), to in drawn[i].items():
            if not any(n["name"] == name and n["kind"] == "volume" for n in nodes):
                nodes.append({"id": f"v{len(nodes)}", "kind": "volume", "name": name, "size": volume_sizes.get(name) or "", "disk": disk or ""})
            link("keeps", next(n["id"] for n in nodes if n["kind"] == "volume" and n["name"] == name), ids[i], words(to), writes=any(w for _, w in to))

    for net in names:
        n = networks[net]
        nodes.append({"id": net_id[net], "kind": "network", "name": net, "about": about(n), "color": color[net], "out": goes_out(n), "talk": (n.get("Options") or {}).get("com.docker.network.bridge.enable_icc") != "false"})

    for i, net, j, what in calls_of(containers, rekey):
        if (i, net, j) not in out_through:
            link("calls", ids[i], ids[j], what, net)
    for i, net, j in out_through:
        link("calls", ids[i], ids[j], "goes out through it", net)
    for k, c in enumerate(finished, len(containers)):
        for i, other in enumerate(containers):
            net = next((net for net in joined[i] if net in joined[k]), None)
            if net and label(c, "project") in rekey and label(other, "project") == label(c, "project") and (did := CALLS.get(label(c, "service"), {}).get(label(other, "service"))):
                link("calls", ids[k], ids[i], did, net)
    for i, j, (_, name, _) in handed_over(kept):
        opens = name.endswith(tuple(OPENED))
        link("opens" if opens else "passes", ids[i], ids[j], "opens its keys" if opens else name)

    has_keys = [keys_of(c) if label(c, "project") in rekey else [] for c in every]
    for k, (name, purpose, _) in enumerate(KEYS):
        if any(name in has for has in has_keys):
            nodes.append({"id": f"k{k}", "kind": "key", "name": name, "purpose": purpose})
            for i, has in enumerate(has_keys):
                if name in has:
                    link("makes" if nodes[[n["id"] for n in nodes].index(ids[i])]["maker"] else "can", ids[i], f"k{k}")

    doors = 0
    for i, c in enumerate(containers):
        net, opened = ports_of(c, networks)
        for address, who, port in opened:
            user = PORT_USERS.get(label(c, "service"), "") if label(c, "project") in rekey else ""
            nodes.append({"id": f"p{doors}", "kind": "port", "name": address, "who": who, "user": user})
            link("leads", f"p{doors}", ids[i], f"opens {port}", net)
            doors += 1

    through = {j for _, _, j in out_through}
    exits = {i: net for i in range(len(containers)) for net in joined[i] if goes_out(networks[net])}
    if exits:
        nodes.append({"id": "internet", "kind": "internet", "name": "Internet"})
        for i, net in exits.items():
            link("exits", ids[i], "internet", "only allowed addresses" if i in through and label(containers[i], "project") in rekey else "", net)

    unused = []
    if with_images:
        asked = {c["Image"]: c["Config"]["Image"] for c in reversed(every)}
        layered, bases = built_on(list(asked))
        picture_id = {picture: f"i{n}" for n, picture in enumerate([*asked, *bases])}
        for picture, name in [*asked.items(), *bases.items()]:
            nodes.append({"id": picture_id[picture], "kind": "image" if picture in asked else "base", "name": name or "(no name)", "size": images.get(picture, ("",))[0] or "" if sizes else "", "old": picture in asked and is_old(picture, name, images)})
        for i, c in enumerate(every):
            link("runs", picture_id[c["Image"]], ids[i])
        for i, j, more in layered:
            link("built", picture_id[j], picture_id[i], f"adds {human(more)}" if sizes else "")
        if others:
            unused = not_used(images, asked.keys() | bases.keys(), sizes)

    uses = {disk: disk_use(device) for device, disk in encrypted_disks().items()} if sizes else {}
    disks = {disk: f"d{n}" for n, disk in enumerate(sorted({n["disk"] for n in nodes if n.get("disk")}))}
    for n in nodes:
        if n.get("disk"):
            n["disk"] = disks[n["disk"]]
    nodes += [{"id": at, "kind": "disk", "name": disk, "use": uses.get(disk) or ""} for disk, at in disks.items()]
    return {"nodes": nodes, "links": links, "unused": unused}


# The library in the interactive page: Cytoscape.js 3.35.1 (https://js.cytoscape.org), unchanged from its npm package. Only this very file gets into a page.
# For another version, also change scripts/diagram/cytoscape.cdx.json.
CYTOSCAPE = "01f8eb13651e2ab576d59b3757006707a916e460828707de37a34b40b7a0ff06"


def page(data):
    """One file with everything in it. Its policy lets the browser run only these two scripts, and connect to nothing."""
    parts = {}
    for name, file in (("PAGE", "page.js"), ("STYLE", "page.css"), ("LIBRARY", "cytoscape.min.js"), ("html", "page.html")):
        try:
            with open(os.path.join(REPO, "scripts", "diagram", file), "rb") as f:
                raw = f.read()
        except OSError as e:
            sys.exit(f"error: {e}")
        if name == "LIBRARY" and hashlib.sha256(raw).hexdigest() != CYTOSCAPE:
            sys.exit(f"error: scripts/diagram/{file} isn't the file that this script knows, so no page was made. Get it back with: git checkout -- scripts/diagram/{file}")
        parts[name] = raw.decode("utf-8").replace("\r\n", "\n")
    if any(re.search(r"</(script|style)|<!--", parts[name], re.I) for name in ("PAGE", "STYLE", "LIBRARY")):
        sys.exit("error: a file in scripts/diagram has text that would end its place in the page.")

    def allow(*names):
        return " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(parts[name].encode()).digest()).decode()}'" for name in names)

    # Names come from Docker, so anyone who can start a container chooses them. Without these characters none can end the data.
    parts["DATA"] = json.dumps(data).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    # The second style is the one that Cytoscape adds itself.
    parts["POLICY"] = f"default-src 'none'; script-src {allow('LIBRARY', 'PAGE')}; style-src {allow('STYLE')} 'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='; base-uri 'none'; form-action 'none'"
    return re.sub("@@([A-Z]+)@@", lambda m: parts[m[1]], parts["html"])


def write_private(path, text):
    """Only for this user, where the disk knows users. Never through a link that somebody put there."""
    new = f"{path}.new"
    try:
        if os.path.lexists(new):
            os.remove(new)
        with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.replace(new, path)
    except OSError as e:
        sys.exit(f"error: {e}")


def main():
    p = argparse.ArgumentParser(description="Draws the containers that run now as a Mermaid diagram. Without options: those of this Rekey deployment.")
    p.add_argument("containers", nargs="*", metavar="container", help="only these, by the name of the container or of its service, such as api")
    which = p.add_mutually_exclusive_group()
    which.add_argument("--project", default=this_project(), help="another Compose project (default: %(default)s)")
    which.add_argument("--all", action="store_true", help="everything that runs in Docker here")
    p.add_argument("--direction", type=str.upper, choices=["TD", "LR"], default="TD", help="TD: from top to bottom, LR: from left to right (default: %(default)s)")
    p.add_argument("--no-volumes", action="store_true", help="without the volumes")
    p.add_argument("--no-images", action="store_true", help="without the images; their names are then in the containers")
    p.add_argument("--no-sizes", action="store_true", help="without the sizes of volumes and images")
    p.add_argument("--html", action="store_true", help="an interactive page instead, in the file docker-map.html: click a container to see what belongs to it and what it can reach. It works offline")
    p.add_argument("--output", metavar="file", help="another file for that page")
    p.add_argument("--plain", action="store_true", help="without the ```mermaid lines around it, for programs that take only Mermaid text")
    args = p.parse_args()
    if args.output and not args.html:
        p.error("--output is for --html. For Mermaid, add: > file.md")
    if args.html and (args.plain or args.direction != "TD"):
        p.error("--plain and --direction are for Mermaid")

    ids = docker("ps", "-q", *([] if args.all else ["--filter", "label=com.docker.compose.project=" + args.project])).split()
    containers = json.loads(docker("inspect", *ids)) if ids else []
    rekey = {label(c, "project") for c in containers if is_intake(c)}
    finished = []
    if not args.all and not args.containers:
        ids = docker("ps", "-aq", "--filter", "label=com.docker.compose.project=" + args.project, "--filter", "status=exited").split()
        finished = sorted(json.loads(docker("inspect", *ids)) if ids else [], key=lambda c: (c["Created"], name_of(c)))
    others = args.all and not args.no_images and not args.containers
    if args.html:
        file = args.output or os.path.join(REPO, "docker-map.html")
        data = collect(pick(containers, args), not args.no_volumes, rekey, finished, not args.no_images, not args.no_sizes, others)
        what = "everything in Docker" if args.all else args.project
        write_private(file, page({**data, "prefix": "" if args.all else args.project, "made": f"{what}, {time.strftime('%Y-%m-%d %H:%M')}"}))
        print(f"Open {file} in a browser. It is a map of this system, so keep it private.")
        return
    lines = draw(pick(containers, args), not args.no_volumes, args.direction, rekey, finished,
                 not args.no_images, not args.no_sizes, others)
    sys.stdout.reconfigure(encoding="utf-8")  # for the globe, whatever the language settings
    text = "\n".join(lines)
    if len(text) > 50_000:  # more than Mermaid takes: without the pictures of sockets
        text = re.sub(r'(\w+)@\{ img: .*? label: "(.*)" \}', '\\1["\N{ELECTRIC PLUG} \\2"]:::again', text)
        text = re.sub(f"<div [^>]*><img src='{re.escape(SAFE)}'/></div>", "\N{CLOSED LOCK WITH KEY}<br/>", text)
    print(text if args.plain else f"```mermaid\n{text}\n```")


if __name__ == "__main__":
    main()
