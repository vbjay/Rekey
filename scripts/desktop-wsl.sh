#!/usr/bin/env bash
# Runs the desktop viewer in WSL (or on a Linux desktop) against a deployment there. Docker builds it, so .NET isn't needed.
# It opens the window and returns, so the terminal stays free.
# Usage: scripts/desktop-wsl.sh          for ~/credrem; CREDREM_DIR=<folder> before it for another deployment
set -euo pipefail
config="${CREDREM_DIR:-$HOME/credrem}/config/intake.json"
die() { echo "error: $*" >&2; exit 1; }

[ -f "$config" ] || die "no deployment there: $config is missing. Run scripts/docker-up.sh first, or set CREDREM_DIR."
config="$(realpath "$config")"
[ -r "$config" ] || die "can't read $config. Run this as the user who owns the deployment."
if grep -qs '^COMPOSE_PROFILES=postgres' "$(dirname "$config")/../.env"; then
  die "this deployment was made when its PostgreSQL could only be reached inside Docker. Run scripts/setup.sh $(dirname "$(dirname "$config")") once, then 'docker compose up -d' there; or use the web viewer."
fi
[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] || die "no display to open a window on. WSL needs WSLg: run 'wsl --update' in Windows, then 'wsl --shutdown' (that stops everything in WSL)."

missing=""
for lib in libX11.so.6:libx11-6 libICE.so.6:libice6 libSM.so.6:libsm6 libfontconfig.so.1:libfontconfig1; do
  ldconfig -p | grep -q "${lib%%:*}" || missing="$missing ${lib#*:}"
done
[ -z "$missing" ] || die "the window needs libraries that aren't installed. On Ubuntu or Debian: sudo apt-get install$missing"

cd "$(dirname "$0")/.."
bin="${XDG_DATA_HOME:-$HOME/.local/share}/credrem"
mkdir -p "$bin"
new="$(mktemp -d "$bin/new.XXXXXX")"
trap 'rm -rf "$new"' EXIT
docker build --target desktop --output "type=local,dest=$new" .
mv -f "$new/credrem-desktop" "$bin/credrem-desktop" # works while an older one is still open
rm -rf "$new"; trap - EXIT
install -m 755 scripts/credrem-for-desktop.sh "$bin/credrem" # for "Get gatherer"

# Runs on its own, so this terminal is free again and can be closed.
log="$bin/desktop.log"
(umask 077; : > "$log")
setsid nohup "$bin/credrem-desktop" --config "$config" < /dev/null >> "$log" 2>&1 &
pid=$!
for _ in 1 2 3 4 5 6; do
  sleep 0.5
  if ! kill -0 "$pid" 2>/dev/null; then
    rc=0; wait "$pid" || rc=$?
    [ "$rc" = 0 ] && exit 0 # already closed by hand
    cat "$log" >&2
    die "the desktop viewer stopped (exit code $rc)."
  fi
done
echo "The desktop viewer is open for $config"
echo "  Its messages go to $log"
