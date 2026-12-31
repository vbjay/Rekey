#!/usr/bin/env bash
# Installs Docker Engine and docker compose inside WSL (Ubuntu or Debian), from Docker's own apt repository.
# Does nothing when both already work. Run it inside WSL as your normal user; it asks for your password through sudo.
#   From Windows:  wsl -d Ubuntu -- bash scripts/setup-wsl-docker.sh
# --check only reports what is missing.
set -euo pipefail

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

check_only=false
case "${1:-}" in
  '') ;;
  --check) check_only=true ;;
  *) die "unknown option $1 (only --check is known)" ;;
esac

[ "$(uname -s)" = Linux ] || die "run this inside WSL, not in Windows or Git Bash: wsl -d Ubuntu -- bash scripts/setup-wsl-docker.sh"
grep -qi microsoft /proc/sys/kernel/osrelease || say "Note: this doesn't look like WSL. The steps are the same on a normal Ubuntu or Debian."

have_engine() { command -v dockerd >/dev/null; }
have_client() { command -v docker >/dev/null; }
have_compose() { docker compose version >/dev/null 2>&1; }
works() { docker info >/dev/null 2>&1; }
note_idle() {
  if grep -qi microsoft /proc/sys/kernel/osrelease; then say "Keep a WSL window open while the intake runs: Windows can shut WSL down, containers included, soon after the last one closes."; fi
}

if have_client && have_compose && works; then
  note_idle
  say "Docker already works here: engine $(docker version --format '{{.Server.Version}}'), compose $(docker compose version --short). Nothing to do."
  exit 0
fi

if $check_only; then
  have_client || say "Missing: docker"
  if have_client && ! have_compose; then say "Missing: the docker compose plugin"; fi
  if have_client && ! works; then say "Docker is installed but can't be reached: it isn't running, or your account isn't in the 'docker' group."; fi
  exit 1
fi

[ "$(id -u)" -ne 0 ] || die "run this as your normal user, not root, so that user can be allowed to use Docker"
command -v sudo >/dev/null || die "sudo is not installed"
echo "The next steps need administrator rights (sudo), to set up Docker in this Linux."
echo "  Why:         installing programs, starting services and letting you use Docker are for root only."
echo "  It changes:  what is missing of: Docker's package source and packages, the Docker service, and your user in the group 'docker'."
echo "  Next time:   no. When Docker works for you, this script does nothing."
if ! sudo -n true 2>/dev/null; then echo "  Linux asks for your password itself. This script doesn't see or keep it."; fi

if ! have_engine || ! have_compose; then
  # Docker Desktop puts its own docker command in WSL; a second engine beside it only causes confusion.
  if have_client && readlink -f "$(command -v docker)" | grep -q docker-desktop; then
    die "this docker command comes from Docker Desktop. Start Docker Desktop and turn on WSL integration for this distro instead."
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  case "$ID" in ubuntu|debian) ;; *) die "only Ubuntu and Debian are supported here, this is $ID. See https://docs.docker.com/engine/install/" ;; esac
  codename="${UBUNTU_CODENAME:-${VERSION_CODENAME:-}}"
  [ -n "$codename" ] || die "can't tell which release of $ID this is"
  for old in docker.io docker-compose docker-compose-v2 podman-docker; do
    if dpkg-query -W -f='${Status}' "$old" 2>/dev/null | grep -q 'ok installed'; then
      die "the package '$old' is installed and conflicts with Docker's own. Remove it first if you don't need it: sudo apt-get remove $old"
    fi
  done

  say "Installing Docker Engine and compose for $ID $codename..."
  sudo apt-get update
  sudo apt-get install -y ca-certificates curl gnupg
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  key="$work/docker.asc"
  curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o "$key"
  # Docker's published signing key; apt then checks every package against it.
  GNUPGHOME="$work" gpg --show-keys --with-colons "$key" | grep -q '^fpr:.*:9DC858229FC7DD38854AE2D88D81803C0EBFCD88:$' || die "the downloaded signing key is not Docker's. Nothing was installed."
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo install -m 0644 "$key" /etc/apt/keyrings/docker.asc
  say "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $codename stable" | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

if [ -d /run/systemd/system ]; then
  sudo systemctl enable --now docker
else
  sudo service docker start
  say "systemd is off in this distro, so Docker won't start by itself. Either run 'sudo service docker start' each time, or add this to /etc/wsl.conf and run 'wsl --shutdown' in Windows:"
  say "  [boot]"
  say "  systemd=true"
fi

for _ in $(seq 1 20); do sudo docker info >/dev/null 2>&1 && break; sleep 1; done
sudo docker info >/dev/null 2>&1 || die "Docker is installed but didn't start. Look at: sudo journalctl -u docker, or sudo dockerd"

if ! id -nG "$USER" | tr ' ' '\n' | grep -qx docker; then
  sudo usermod -aG docker "$USER"
  say "Added $USER to the 'docker' group. Members of it can do anything root can in this distro."
fi
say "Docker works: engine $(sudo docker version --format '{{.Server.Version}}'), compose $(sudo docker compose version --short)."
note_idle
works || say "Close this WSL window and open a new one (or run 'newgrp docker') to use docker without sudo."
