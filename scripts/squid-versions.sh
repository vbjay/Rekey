#!/usr/bin/env bash
# Lists the ten newest versions of Squid, the firewall's image, on Docker Hub and says whether there is a newer one than the one in docker-compose.yml. It changes nothing.
# Docker Hub learns nothing but that someone asked for the list, which is public.
# Usage: scripts/squid-versions.sh           show the list
#        scripts/squid-versions.sh --daily   for docker-up.sh: look once a day, and show the list only when there is something newer, or yours is gone
set -euo pipefail
cd "$(dirname "$0")/.."
daily=false
case "${1:-}" in "") ;; --daily) daily=true ;; *) echo "Usage: scripts/squid-versions.sh [--daily]" >&2; exit 2 ;; esac
stamp="${XDG_STATE_HOME:-$HOME/.local/state}/rekey/squid-versions-checked"
if $daily && [ -n "$(find "$stamp" -mmin -1440 2>/dev/null)" ]; then exit 0; fi

ours="$(sed -n 's/^ *image: ubuntu\/squid:\([0-9][0-9.]*-[0-9][0-9.]*\) *$/\1/p' docker-compose.yml)"
if [ -z "$ours" ]; then echo "error: docker-compose.yml has no ubuntu/squid image with a version like 7.2-26.04" >&2; exit 1; fi
answer="$(curl -fsS --proto =https --max-time 15 --max-filesize 5000000 'https://hub.docker.com/v2/repositories/ubuntu/squid/tags?page_size=100&ordering=last_updated')" \
  || { echo "Couldn't get the list of Squid versions from Docker Hub; the reason is above. Rekey works without it." >&2; exit 1; }

# A tag is <Squid>-<Ubuntu>, and _edge, _beta or _candidate after it is a test build. Tags without a version, such as latest, are left out.
# Each version once: "version kind day", newest first.
versions="$(grep -oE '"(name|tag_last_pushed)":"[^"]*"' <<< "$answer" | awk -F'"' '
  $2 == "name" { tag = $4; next }
  tag ~ /^[0-9]+(\.[0-9]+)+-[0-9]+\.[0-9]+(_[a-z]+)?$/ {
    split(tag, t, "_"); v = t[1]; day = substr($4, 1, 10); if (day !~ /^[0-9-]+$/) day = "?"
    stable = t[2] == "" || t[2] == "stable"
    if (!(v in kind) || (stable && kind[v] == "test")) { kind[v] = stable ? "stable" : "test"; pushed[v] = day }
    else if (stable == (kind[v] == "stable") && day > pushed[v]) pushed[v] = day
  }
  { tag = "" }
  END { for (v in kind) print v, kind[v], pushed[v] }' | sort -rV)" || true
if [ -z "$versions" ]; then echo "Docker Hub's list of Squid versions couldn't be read. See https://hub.docker.com/r/ubuntu/squid/tags" >&2; exit 1; fi
if $daily; then mkdir -p "$(dirname "$stamp")" && touch "$stamp" || true; fi

newer="$(awk '$2 == "stable" { print $1 }' <<< "$versions" | head -n 1)"
if [ -n "$newer" ] && { [ "$newer" = "$ours" ] || [ "$(printf '%s\n%s\n' "$newer" "$ours" | sort -V | tail -n 1)" = "$ours" ]; }; then newer=""; fi
listed=true; if ! grep -qF "$ours " <<< "$versions"; then listed=false; fi
if $daily && [ -z "$newer" ] && $listed; then exit 0; fi

echo "Squid versions on Docker Hub, newest first:"
awk -v ours="$ours" '
  BEGIN { printf "    %-8s %-8s %-12s %s\n", "Squid", "Ubuntu", "Updated", "" }
  NR <= 10 || $1 == ours {
    split($1, v, "-"); note = $2 == "test" ? "test build only" : ""; if ($1 == ours) note = note (note ? ", " : "") "yours"
    printf "  %s %-8s %-8s %-12s %s\n", $1 == ours ? "*" : " ", v[1], v[2], $3, note
  }' <<< "$versions"
if [ -n "$newer" ]; then
  echo "NEWER: $newer is out, and Rekey uses $ours. To change to it, put $newer in docker-compose.yml and scripts/docker-reset.sh, then try it with docker/firewall/test.sh."
elif $listed; then
  echo "Yours, $ours, is the newest stable one. Updates of that one come by themselves."
fi
if ! $listed; then echo "WARNING: yours, $ours, isn't on Docker Hub any more, so it gets no updates."; fi
