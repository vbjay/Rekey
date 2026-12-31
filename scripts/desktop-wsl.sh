#!/usr/bin/env bash
# Opens the desktop viewer in WSL (or on a Linux desktop). It runs in a container and asks the API, so docker-up.sh must have started it; Docker builds it, so .NET isn't needed.
# It opens the window and returns, so the terminal stays free. Of your files it sees one folder, where it saves scripts and reports:
# ~/rekey-files, or REKEY_DESKTOP_FILES=<folder> (in .env or before the command).
# Usage: scripts/desktop-wsl.sh          for the deployment in the Docker volume; REKEY_DIR=<folder> before it for one in a folder
#        scripts/desktop-wsl.sh --demo   for the demo's system
set -euo pipefail
die() { echo "error: $*" >&2; exit 1; }
cd "$(dirname "$0")/.."
case "${1:-}" in "") ;; --demo) . scripts/demo-project.sh ;; *) die "unknown option $1. The only one is --demo." ;; esac
. scripts/volume.sh
folder="${REKEY_DIR:-}"
if [ -n "$folder" ]; then
  [ -f "$folder/config/intake.json" ] || die "no deployment there: $folder/config/intake.json is missing."
  grep -qs '^  desktop:' "$folder/docker-compose.yml" || die "the docker-compose.yml in $folder is from an earlier version. Run REKEY_DIR=$folder scripts/docker-up.sh once."
else
  has_volume "$configvol" || die "there is no deployment yet. Run scripts/docker-up.sh first, or set REKEY_DIR for one in a folder."
fi
[ -S "/tmp/.X11-unix/X$(sed 's/^[^:]*://;s/\..*//' <<< "${DISPLAY:-}")" ] || die "no display to open a window on. WSL needs WSLg: run 'wsl --update' in Windows, then 'wsl --shutdown' (that stops everything in WSL)."

newest_dotnet
docker build --target desktop -t rekey/desktop:latest .
bash scripts/sbom.sh rekey/desktop:latest || true
if [ -n "$folder" ]; then cd "$folder"; else use_my_ids; fi
[ -n "$(docker compose ps -q --status running api)" ] || echo "NOTE: the API isn't running, so the viewer will wait for it. Start it with scripts/docker-up.sh." >&2

files="${REKEY_DESKTOP_FILES:-$(env_value REKEY_DESKTOP_FILES)}"; files="${files:-$HOME/rekey-files}"
case "$files" in /*) ;; *) die "REKEY_DESKTOP_FILES must be a full path, not $files." ;; esac
[ -d "$files" ] || (umask 077; mkdir -p "$files")
files="$(realpath -- "$files")"
case "$(realpath -- "$HOME")/" in "${files%/}"/*) die "$files is your home folder or above it. The viewer only needs a folder of its own." ;; esac
export REKEY_DESKTOP_FILES="$files"

display=()
if [ -f "${XAUTHORITY:-}" ]; then display=(-v "$XAUTHORITY:$XAUTHORITY:ro"); fi
if command -v xhost >/dev/null; then xhost "+si:localuser:$(id -un)" >/dev/null 2>&1 || true; fi # a Linux desktop otherwise refuses a program with another computer name

id="$(docker compose run -d --rm -e REKEY_OPENS_FOLDERS=1 ${display[@]+"${display[@]}"} desktop)"
id="$(tail -n 1 <<< "$id")"
# Its messages; the container and its own log go away when the window closes.
logs="${XDG_DATA_HOME:-$HOME/.local/share}/rekey"
mkdir -p "$logs"; log="$logs/desktop.log"
(umask 077; : > "$log")
# A line that asks for a folder comes from its 'Open its folder' buttons: a container has no file manager. Only folders in the one it sees are opened.
setsid nohup bash -c '
  docker logs -f "$0" 2>&1 | while IFS= read -r line; do
    case "$line" in "rekey-open-folder "*) ;; *) printf "%s\n" "$line"; continue ;; esac
    dir="$(realpath -e -- "${line#rekey-open-folder }" 2>/dev/null)" || dir=""
    case "$dir/" in "$REKEY_DESKTOP_FILES"/*) ;; *) echo "not opened: ${line#rekey-open-folder }"; continue ;; esac
    if [ ! -d "$dir" ]; then echo "not a folder: $dir"; continue; fi
    cd /
    if grep -qi microsoft /proc/sys/kernel/osrelease; then
      win="$(command -v explorer.exe || echo /mnt/c/Windows/explorer.exe)"
      "$win" "$(wslpath -w "$dir")" < /dev/null || true # explorer reports 1 also when it worked
    else xdg-open "$dir" < /dev/null || echo "no file manager found to show $dir"; fi
  done' "$id" < /dev/null >> "$log" 2>&1 &
for _ in 1 2 3 4 5 6 7 8; do
  sleep 0.5
  if [ "$(docker inspect --format '{{.State.Running}}' "$id" 2>/dev/null || echo false)" != true ]; then
    if [ -s "$log" ]; then cat "$log" >&2; die "the desktop viewer stopped."; fi
    exit 0 # already closed by hand
  fi
done
echo "The desktop viewer is open. It saves files in $files. Its messages go to $log"
