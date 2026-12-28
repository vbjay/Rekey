#!/bin/sh
# What the image does by itself. Without arguments: the first time it sets up the volume at /deploy with defaults and new keys, then it serves.
#   docker run -d --name credrem -p 8443:8443 -p 127.0.0.1:8444:8444 -p 127.0.0.1:8445:8445 -v credrem:/deploy <image>
# To choose first:  docker run --rm -v credrem:/deploy <image> setup --public-host intake.example.com
# A setup script from credrem ('credrem setup-script', or the viewers):  docker compose run --rm -T intake script < known-good.sh
# Any other arguments are a credrem command. docker-compose.yml passes its own.
set -eu
d=/deploy
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
mounted() { grep -q " $d " /proc/self/mountinfo; }

ready() {
  mounted || die "the keys would be lost with this container. Give them a volume: docker run -v credrem:$d ..."
  [ -w "$d" ] || die "user $(id -u) can't write to $d. Use a new Docker volume, or --user with the owner of the folder."
}
setup() {
  # A container doesn't know what this computer is called.
  if [ ! -f "$d/config/deployment.json" ]; then
    case " $* " in *" --public-host"*) ;; *) set -- --public-host "${CREDREM_PUBLIC_HOST:-localhost}" "$@" ;; esac
  fi
  dotnet /app/credrem.dll setup --dir "$d" "$@"
}

if [ "${1:-}" = setup ]; then
  case " $* " in *" --dir "* | *" --dir="* | *" --help "* | *" -h "* | *" -? "*) exec dotnet /app/credrem.dll "$@" ;; esac
  shift; ready; setup "$@"; exit 0
fi
if [ "${1:-}" = script ]; then # read to the end first, so nothing in it can take the rest as its input
  [ -e /config/intake.json ] || [ -e $d/config/deployment.json ] || die "there is no deployment here yet. Run setup first."
  tr -d '\r' > /tmp/credrem-script.sh # Windows may have changed the line ends on the way
  [ -s /tmp/credrem-script.sh ] || die "no script came in. Use:  docker compose run --rm -T intake script < known-good.sh"
  if [ -e $d/config/deployment.json ]; then cd $d; else cd /; fi
  exec sh /tmp/credrem-script.sh < /dev/null
fi
if [ $# -gt 0 ]; then exec /usr/local/bin/credrem "$@"; fi

ready
if [ ! -f "$d/config/deployment.json" ]; then
  echo "No deployment in $d yet: setting it up with defaults."
  setup
fi
if grep -q '"mode": *"docker"' "$d/config/deployment.json"; then die "this volume was set up for docker compose. Start it with docker compose up -d."; fi
exec dotnet /app/credrem.dll serve --config "$d/config/intake.json" --gui "${INTAKE_GUI:-web}" --gui-bind 0.0.0.0
