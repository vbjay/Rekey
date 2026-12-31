# For docker-up.sh and docker-reset.sh, which read this in after volume.sh. A new deployment's volumes are on an encrypted disk (LUKS, a file in /var/lib/rekey). Every key file
# in them is encrypted as well, with keys made from the same unlock key, so a backup of the volumes is of no use without it either. Each container only gets the encryption keys
# of the files it needs: the list is in seal.sh.
# The unlock key is random. systemd-creds seals it to this computer, with its TPM chip if it has one, and a service opens everything when the computer starts, before Docker.
# In WSL only, Windows encrypts it as well (DPAPI): see seal.sh.
unlock_unit="rekey-unlock-$project"
unlock_dir="/run/$unlock_unit"; unlock_key="$unlock_dir/key"
unlock_disk="/var/lib/rekey/$unlock_unit.img"
seqvol="${project}_seqdata"
sealer="$PWD/scripts/seal.sh"

intake_image() { local i="${REKEY_IMAGE:-$(env_value REKEY_IMAGE)}"; echo "${i:-rekey/intake:latest}"; }
windows() { # powershell.exe when this is WSL, otherwise -
  if ! grep -qi microsoft /proc/sys/kernel/osrelease; then echo -; return; fi
  local p; p="$(wslpath 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' 2>/dev/null)" || p=""
  if [ -n "$p" ] && (cd /mnt/c 2>/dev/null || cd /; "$p" -NoProfile -NonInteractive -Command exit </dev/null >/dev/null 2>&1); then echo "$p"; return; fi
  echo "NOTE: Windows programs don't run in this WSL (interop is off), so a copy of the whole WSL disk could still be opened elsewhere." >&2
  echo -
}
# Before every use of sudo: what it is for, what changes, and whether it comes back.
if [ -n "${REKEY_ENV_FILE:-}" ]; then whose="the demo's own system ($project), not yours"; else whose="your Rekey system ($project)"; fi
why_sudo() {
  echo
  echo "The next step needs administrator rights (sudo). It is for $whose."
  echo "  Why:         $1"
  echo "  It changes:  $2"
  echo "  Next time:   $3"
  if ! sudo -n true 2>/dev/null; then echo "  Linux asks for your password itself. This script doesn't see or keep it."; fi
}
seal() { local what="$1"; shift; sudo sh "$sealer" "$what" "$unlock_unit" "$(id -u)" "$(windows)" "$@"; } # the key on its input
forget_key() { sudo sh "$sealer" forget "$unlock_unit"; }
no() { echo "error: $1" >&2; exit 1; }

can_seal() { # says why not
  if ! command -v systemd-creds >/dev/null || ! command -v sudo >/dev/null || [ ! -d /run/systemd/system ]; then echo "it needs systemd and sudo"; return 1; fi
  if [ "${1:-}" = disk ] && [ ! -x /usr/sbin/cryptsetup ] && ! command -v cryptsetup >/dev/null; then echo "cryptsetup is missing. Install it with: sudo apt install cryptsetup-bin"; return 1; fi
  if [ ! -t 0 ] && ! sudo -n true 2>/dev/null; then echo "it needs administrator rights (sudo), and there is no terminal here to ask for your password. Run this in a terminal once"; return 1; fi
}

lock_state() { # locked, open, or nothing when there are no keys yet
  docker run --rm --user 0 --network none -v "$configvol:/v:ro" --entrypoint sh "$(intake_image)" -c \
    'cd /v/secrets 2>/dev/null && [ -f db_key.txt ] || exit 0; if grep -qs "^rekey-locked:" db_key.txt; then echo locked; else echo open; fi'
}
opens() { # the key on its input opens this deployment
  docker run --rm -i --user 0 --network none --tmpfs /tmp -v "$configvol:/deploy:ro" -e REKEY_UNLOCK_FILE=/tmp/key --entrypoint sh "$(intake_image)" -c \
    'umask 077; cat > /tmp/key; exec dotnet /app/rekey.dll lock --dir /deploy' >/dev/null
}
# The containers get the folder with the lists of keys. A computer that was set up with other lists makes them again, which leaves the unlock key and the disk as they are.
use_key() {
  if [ "$(cat "$unlock_dir/names" 2>/dev/null)" != "$(sh "$sealer" list)" ]; then
    local why; why="$(can_seal)" || no "the lists of which container may open which key must be made again: $why."
    why_sudo "each container gets a list of only the keys it may use, and those lists are made as root when this computer starts. A new version of Rekey has other lists." \
      "the service $unlock_unit, which makes them. Your keys, data and encrypted disk stay as they are." "not until a new version changes the lists again."
    if [ -e "$unlock_disk" ]; then seal open < "$unlock_key"; else seal key < "$unlock_key"; fi
  fi
  export REKEY_UNLOCK="$unlock_dir" REKEY_LOCK_NEW=1
}
new_key() { head -c 32 /dev/urandom | base64 -w 0; }
ask_key() { # sets key
  [ -t 0 ] || no "the unlock key isn't on this computer. Run this in a terminal and give the one from your backup."
  read -r -s -p "Unlock key from your backup: " key; echo
}
open_with_backup() { # sets key
  ask_key
  why_sudo "to open its encrypted disk with the key you gave, and keep that key for this computer." "the service $unlock_unit gets that key. The data on the disk stays." "no, as long as the service can open the disk."
  printf %s "$key" | seal open
}
encrypted_volumes() { # on the disk. With Compose's labels, so it takes them for its own
  local v
  for v in config pgdata seqdata; do
    docker volume create --driver local --opt type=none --opt o=bind --opt "device=/var/lib/rekey/$unlock_unit/$v" \
      --label "com.docker.compose.project=$project" --label "com.docker.compose.volume=$v" "${project}_$v" >/dev/null
  done
}

disk_is_empty() { # its service (seal.sh) empties it when the volumes are deleted, which can take a moment
  [ -s "$unlock_key" ] || return 1
  # Asks Docker, because a WSL session may not see what is mounted. 'lost+found' is there when the disk is.
  docker run --rm --user 0 --network none -v "${unlock_disk%.img}:/v:ro" --entrypoint sh "$(intake_image)" -c \
    '[ -d /v/lost+found ] || exit 1; for n in 1 2 3 4 5 6 7 8 9 10; do [ -n "$(find /v/config /v/pgdata /v/seqdata -mindepth 1 -print -quit)" ] || exit 0; sleep 0.5; done; exit 1'
}

# The service failed or didn't run: once more, before asking for the key.
try_again() {
  if [ ! -s "$unlock_key" ] && [ -e "/etc/systemd/system/$unlock_unit.service" ] && can_seal >/dev/null; then
    why_sudo "its encrypted disk isn't open. The service that opens it when this computer starts didn't run or failed, and only root may start it." \
      "nothing. It starts the service $unlock_unit once more." "only if that happens again."
    sudo systemctl restart "$unlock_unit" || true
  fi
}

# Before 'docker compose up'. The setup container locks the two files itself, once this has made sure that the key is kept. With 'prepare': a key from a backup can be given.
prepare_unlock() {
  local key="" why="" answer="" empty=false off="${REKEY_LOCK:-$(env_value REKEY_LOCK)}" v some=false
  for v in "$configvol" "$pgdata" "$seqvol"; do if has_volume "$v"; then some=true; fi; done
  if ! $some; then
    if [ "$off" = off ] && [ ! -e "$unlock_disk" ]; then return 0; fi
    if [ -e "$unlock_disk" ] && disk_is_empty; then empty=true; fi
    if $empty && [ "${1:-}" != prepare ]; then # after 'docker compose down -v': the open disk is used again, which doesn't need sudo
      use_key; encrypted_volumes
      return 0
    fi
    why="$(can_seal disk)" || no "the Docker volumes can't be encrypted: $why. To go on without: REKEY_LOCK=off scripts/docker-up.sh"
    if [ -e "$unlock_disk" ] && ! $empty; then # the volumes went some other way, such as with Docker itself: that may not have been meant
      if [ -n "${REKEY_ENV_FILE:-}" ]; then answer="delete"; fi # the demo's: all made up
      [ -n "$answer" ] || [ -t 0 ] || no "the Docker volumes are gone, but the encrypted disk they were on is still there. Run this in a terminal to choose, or delete it with scripts/docker-reset.sh."
      if [ -z "$answer" ]; then
        echo
        echo "The Docker volumes are gone, but their data is NOT: the keys, findings and logs of the earlier deployment are still on its encrypted disk, $unlock_disk"
        echo "  delete   Recommended. Deletes that data for good and starts with an empty database."
        echo "  keep     Uses it again: the old findings come back. Only for when the volumes were lost by mistake."
      fi
      while [ "$answer" != delete ] && [ "$answer" != keep ]; do read -r -p "Type delete or keep: " answer || no "no answer, so nothing was changed."; done
      if [ "$answer" = keep ]; then
        try_again
        if [ ! -s "$unlock_key" ]; then open_with_backup; fi
        use_key; encrypted_volumes
        return 0
      fi
    fi
    if [ "${1:-}" = prepare ] && [ -t 0 ]; then read -r -s -p "Unlock key from your backup, or Enter for a new one: " key; echo; fi
    [ -z "$key" ] || [ "${#key}" -ge 32 ] || no "that isn't an unlock key. Nothing was changed."
    why_sudo "to make an encrypted disk for its Docker volumes (keys, findings and logs), that only this computer can open." \
      "it makes $unlock_disk, and two services: one opens it when this computer starts, one empties it when you delete the volumes. No other files or disks are touched." "no. Starting, stopping and 'down -v' work without sudo from now on."
    key="${key:-$(new_key)}"
    printf %s "$key" | seal new "${REKEY_DISK_SIZE:-64G}"
    [ "$(cat "$unlock_key")" = "$key" ] || no "the unlock key could not be read back, so nothing was set up."
    use_key; encrypted_volumes
    tell_key=true
    return 0
  fi

  if [ -e "$unlock_disk" ]; then
    try_again
    if [ ! -s "$unlock_key" ]; then
      echo "The encrypted disk with the Docker volumes isn't open. 'systemctl status $unlock_unit' says why. If this computer can't unseal its key any more, give it here." >&2
      if why="$(can_seal disk)"; then open_with_backup; else no "$why"; fi
    fi
    use_key
    return 0
  fi

  # Volumes from before, or made by 'docker compose up' alone. They can't be encrypted where they are, but their two key files can.
  if ! has_volume "$configvol"; then return 0; fi
  local state; state="$(lock_state)" || no "the volume $configvol can't be read; the reason is above."
  if [ "$state" = locked ]; then
    try_again
    if [ ! -s "$unlock_key" ]; then
      echo "The keys of this deployment are locked, and the unlock key isn't on this computer (another computer, or its service $unlock_unit didn't run)." >&2
      if why="$(can_seal)"; then ask_key; else no "$why"; fi
      printf %s "$key" | opens || exit 1
      why_sudo "to keep the key you gave, so that only this computer can use it." "it makes the service $unlock_unit, which unlocks the keys when this computer starts." "no, as long as that service works."
      printf %s "$key" | seal key
    fi
    use_key
    return 0
  fi
  if [ "$off" = off ]; then return 0; fi
  echo "NOTE: these Docker volumes are not encrypted, since they were made without that. To change it, start over with scripts/docker-reset.sh, which deletes everything, and then scripts/docker-up.sh." >&2
  if ! why="$(can_seal)"; then echo "NOTE: the keys in them are not locked either: $why." >&2; return 0; fi
  why_sudo "to lock its key files, so that only this computer can use them." "it makes the service $unlock_unit, which unlocks them when this computer starts." "no. REKEY_LOCK=off in $env_file leaves the files unlocked instead."
  key="$(new_key)"
  if ! printf %s "$key" | seal key || [ "$(cat "$unlock_key" 2>/dev/null)" != "$key" ]; then
    echo "NOTE: that didn't work, so the keys stay as they were, not locked. The reason is above. To stop asking: REKEY_LOCK=off in .env." >&2; return 0
  fi
  use_key; tell_key=true
}
tell_key=false

# 'docker compose' by hand needs it too.
keep_unlock() {
  [ -n "${REKEY_UNLOCK:-}" ] || return 0
  if [ "$(env_value REKEY_UNLOCK)" != "$REKEY_UNLOCK" ]; then
    { if [ -f "$env_file" ]; then grep -v '^REKEY_UNLOCK=' "$env_file" || true; fi; echo "REKEY_UNLOCK=$REKEY_UNLOCK"; } > "$env_file.new"
    mv "$env_file.new" "$env_file"
  fi
  if $tell_key; then
    echo
    echo "Only this computer can open the deployment now. Without its unlock key nobody can after a reinstall or a lost disk, you included: save it with your backup, not on this computer."
    echo "  To see it:  cat $unlock_key"
  fi
}
