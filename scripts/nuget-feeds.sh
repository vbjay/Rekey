#!/usr/bin/env bash
# Lets the container that builds analyzers use your NuGet feeds. Reads your user's NuGet.Config (in WSL the one in Windows) and takes the feeds from it: names, addresses and which
# packages come from which feed. No logins: those that need one are listed, with the variable to give it in.
#   writes src/Analyzers/3rdParty/nuget.config (or in the folder REKEY_ANALYZERS), which Git ignores
#   adds the servers to REKEY_NUGET_HOSTS in .env, which the firewall 'nuget-gate' lets through
# Usage: scripts/nuget-feeds.sh [NuGet.Config]
#        scripts/nuget-feeds.sh --force [NuGet.Config]   also replace a nuget.config there that this script didn't make
set -euo pipefail
force=false; if [ "${1:-}" = --force ]; then force=true; shift; fi
from="${1:-}"; if [ -n "$from" ]; then from="$(realpath -- "$from")"; fi
cd "$(dirname "$0")/.."
if [ -z "$from" ]; then
  windows=""
  if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null; then
    cmd="$(command -v cmd.exe || echo /mnt/c/Windows/System32/cmd.exe)"
    windows="$(cd /mnt/c 2>/dev/null && "$cmd" /c 'echo %APPDATA%' 2>/dev/null | tr -d '\r')" || windows=""
    if [ -n "$windows" ]; then windows="$(wslpath "$windows" 2>/dev/null)/NuGet/NuGet.Config" || windows=""; fi
  fi
  for f in "$windows" "$HOME/.nuget/NuGet/NuGet.Config" "$HOME/.config/NuGet/NuGet.Config"; do if [ -n "$f" ] && [ -f "$f" ]; then from="$f"; break; fi; done
fi
[ -n "$from" ] && [ -f "$from" ] || { echo "error: there is no NuGet.Config of your user. Name one: scripts/nuget-feeds.sh <file>" >&2; exit 1; }

env="${REKEY_DIR:-$PWD}/.env"
value() { sed -n "s/^$1=//p" "$env" 2>/dev/null | tail -n 1; }
to="${REKEY_ANALYZERS:-$(value REKEY_ANALYZERS)}"; to="${to:-$PWD/src/Analyzers/3rdParty}"
[ -d "$to" ] || { echo "error: $to is not a folder" >&2; exit 1; }
for f in "$to"/[Nn]u[Gg]et.[Cc]onfig; do
  if [ -f "$f" ] && ! $force && ! grep -q 'Made by scripts/nuget-feeds.sh' "$f"; then echo "error: $f is there already, and not from this script. --force replaces it." >&2; exit 1; fi
done

echo "Reading $from"
docker build -q --target intake -t rekey/intake:latest . >/dev/null
feeds() { docker run --rm -i --network none --read-only --tmpfs /tmp rekey/intake:latest nuget-feeds "$@" < "$from"; } # the file goes in, only the feeds come out
made="$(feeds)"; hosts="$(feeds --hosts)"
rm -f -- "${to:?}"/[Nn]u[Gg]et.[Cc]onfig
printf '%s\n' "$made" > "$to/nuget.config"

# Servers that are allowed already stay.
old="${REKEY_NUGET_HOSTS:-$(value REKEY_NUGET_HOSTS)}"; if [ "$old" = none ]; then old=""; fi
all="$(printf '%s,%s' "$old" "$hosts" | tr ',' '\n' | awk 'NF && !seen[$0]++' | paste -sd, -)"
{ if [ -f "$env" ]; then grep -v '^REKEY_NUGET_HOSTS=' "$env" || true; fi; echo "REKEY_NUGET_HOSTS=$all"; } > "$env.new"
mv "$env.new" "$env"
echo "Wrote $to/nuget.config"
echo "Servers that can be reached now (REKEY_NUGET_HOSTS in $env): $all"
echo "To use them: scripts/docker-up.sh --analyzers"
