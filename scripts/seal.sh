#!/bin/sh
# The part of unlock.sh that needs root; docker-up.sh and docker-reset.sh run it with sudo. Keeps the unlock key sealed to this computer with systemd-creds, and makes a service
# that unseals it into memory when the computer starts, and opens the encrypted disk, all before Docker.
# A second service empties a volume's folder on that disk when Docker deletes the volume, as 'docker compose down -v' does: Docker itself leaves such a folder alone.
# In WSL, Windows encrypts the key first (DPAPI, for the Windows account that runs WSL): a copy of the WSL disk, as 'wsl --export' makes, then doesn't open on another computer.
# Usage, with the unlock key on the input:  seal.sh key  <unit> <user id> <powershell>          only the key. <powershell> is the path of powershell.exe in WSL, or - elsewhere
#                                           seal.sh open <unit> <user id> <powershell>          and the disk that is there. Nothing changes when the key doesn't open it
#                                           seal.sh new  <unit> <user id> <powershell> <size>   and a new, empty disk. Deletes the one that is there
#        seal.sh forget <unit>    deletes all of it
# These two need no root:  seal.sh list             who may open which key file
#                          seal.sh lists <folder>   writes those lists beside the unlock key in <folder>
set -eu; umask 077

# Each key file of the deployment is encrypted with a key of its own, made from the unlock key (LockedFile.cs). A container gets a list with only the keys of the files named
# here, so it can't open another one, even when it sees it. Only 'setup', which makes them all, gets the unlock key itself. docker-compose.yml hands the lists out.
who_reads_what() {
  cat <<'WHO'
receiver secrets/tls_password.txt secrets/receipt_key.txt secrets/seq/api_key.txt secrets/seq/external_api_key.txt config/upload-tokens.json
intake secrets/db_key.txt secrets/db_connection.txt secrets/key_password.txt secrets/receipt_key.txt secrets/seq/admin_password.txt secrets/seq/api_key.txt secrets/seq/external_api_key.txt secrets/services/builder.txt keys/config-signing.key.pem config/upload-tokens.json
api secrets/db_key.txt secrets/api_db_connection.txt secrets/api_tls_password.txt secrets/seq/api_key.txt secrets/seq/external_api_key.txt secrets/services/builder.txt secrets/services/analyzers.txt secrets/services/azure.txt secrets/services/aws.txt keys/config-signing.key.pem config/upload-tokens.json
builder secrets/seq/api_key.txt secrets/seq/external_api_key.txt secrets/services/builder.txt
analyzers secrets/services/analyzers.txt
azure secrets/services/azure.txt
aws secrets/services/aws.txt
web viewers/web.json
desktop viewers/desktop.json
setup-gatherer secrets/services/builder.txt keys/config-signing.key.pem
seq-key secrets/seq/admin_password.txt secrets/seq/api_key.txt secrets/seq-admin/management_key.txt
open-keys secrets/postgres/password.txt secrets/postgres/api_password.txt secrets/postgres/viewer_password.txt secrets/seq/admin_password.txt secrets/seq/api_key.txt
demo secrets/db_key.txt secrets/db_connection.txt secrets/seq/api_key.txt secrets/seq/external_api_key.txt secrets/services/builder.txt secrets/services/analyzers.txt keys/config-signing.key.pem config/upload-tokens.json
WHO
}
# A program that writes them to the folder that is its argument. 'names' says who got what, without a key.
write_lists() {
  cat <<'WRITE'
set -eu; umask 077; cd "$1"; unlock="$(cat key)"
while read -r who files; do
  for f in $files; do printf '%s %s\n' "$f" "$(printf 'rekey file key v1\n%s\n%s' "$f" "$unlock" | sha256sum | cut -d ' ' -f 1)"; done > "$who.new"
  mv "$who.new" "$who"
done <<'WHO'
WRITE
  who_reads_what
  printf "WHO\ncat > names.new <<'WHO'\n"
  who_reads_what
  printf 'WHO\nmv names.new names\n'
}
case "${1:-}" in
  list) who_reads_what; exit 0 ;;
  lists) write_lists | sh -s "$2"; exit 0 ;;
esac

what="$1"; unit="$2"
case "$unit" in rekey-unlock-*[!a-z0-9_-]* | rekey-unlock-) echo "error: bad name $unit" >&2; exit 1 ;; rekey-unlock-*) ;; *) echo "error: bad name $unit" >&2; exit 1 ;; esac
sealed="/etc/rekey/$unit.cred"; service="/etc/systemd/system/$unit.service"; opener="/etc/rekey/$unit.sh"
wiper="/etc/rekey/$unit-wipe.sh"; wipe="/etc/systemd/system/$unit-wipe.service"
store=/var/lib/rekey; disk="$store/$unit.img"; at="$store/$unit"

close_disk() {
  local p
  if [ ! -e "/dev/mapper/$unit" ]; then return 0; fi
  # Every WSL session has its own list of what is mounted, and the disk stays in use until it is unmounted in all of them.
  for p in $(lsns -n -r -t mnt -o PID); do nsenter -t "$p" -m umount "$at" 2>/dev/null || true; done
  cryptsetup close "$unit" || { echo "error: something still uses the encrypted disk, so it was not deleted. Restart Linux (in WSL: 'wsl --shutdown' in Windows, which stops everything in WSL) and run this again." >&2; exit 1; }
}
if [ "$what" = forget ]; then
  if [ -e "$wipe" ]; then systemctl disable --now --quiet "$unit-wipe.service"; fi
  if [ -e "$service" ]; then systemctl disable --now --quiet "$unit.service"; fi
  close_disk
  rm -f "$wipe" "$wiper" "$service" "$sealed" "$opener" "$disk"
  if [ -d "$at" ]; then rmdir "$at"; fi
  systemctl daemon-reload
  exit 0
fi

user="$3"; windows="$4"
tmp="$(mktemp -p /run rekey.XXXXXX)"; trap 'rm -f "$tmp" "$tmp.w"' EXIT
cat > "$tmp"
mkdir -p /etc/rekey
case "$what" in
  open) cryptsetup open --test-passphrase --key-file "$tmp" "$disk" || { echo "error: that key doesn't open the encrypted disk. Nothing was changed." >&2; exit 1; } ;;
  new)
    if [ -e "$service" ]; then systemctl stop "$unit.service"; fi
    close_disk
    rm -f "$disk"
    mkdir -p "$store"; chmod 755 "$store"; mkdir -p "$at"
    truncate -s "$5" "$disk" # takes up only what is used
    # The key is 256 random bits, so guessing it needs no slowing down.
    cryptsetup luksFormat -q --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 --key-file "$tmp" "$disk"
    cryptsetup open --key-file "$tmp" "$disk" "$unit"
    mkfs.ext4 -q -m 0 "/dev/mapper/$unit"
    mount "/dev/mapper/$unit" "$at"
    mkdir -m 755 "$at/config" "$at/pgdata" "$at/seqdata"
    close_disk ;;
esac
dpapi() { # Protect or Unprotect, input to output
  case "$1" in
    Protect) c='[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($i),$null,"CurrentUser"))' ;;
    *) c='[Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($i),$null,"CurrentUser"))' ;;
  esac
  (cd /mnt/c 2>/dev/null || cd /; "$windows" -NoProfile -NonInteractive -Command "Add-Type -AssemblyName System.Security; \$i=[Console]::In.ReadToEnd().Trim(); $c" | tr -d '\r\n')
}
plain="$(cat "$tmp")"
if [ "$windows" != - ]; then
  dpapi Protect < "$tmp" > "$tmp.w"; mv "$tmp.w" "$tmp"
  [ "$(dpapi Unprotect < "$tmp")" = "$plain" ] || { echo "error: Windows could not protect the unlock key." >&2; exit 1; }
fi
systemd-creds encrypt --name=unlock "$tmp" "$sealed.new"
mv "$sealed.new" "$sealed"

{
  echo '#!/bin/sh'
  echo "# Written by scripts/seal.sh. The service $unit runs this."
  echo 'set -eu; umask 077'
  # In memory of its own that is never swapped to a disk. Linux before 6.4 can't do that; there it stays in /run, as it was.
  echo "mountpoint -q /run/$unit || { rm -f /run/$unit/*; mount -t tmpfs -o noswap,nosuid,nodev,noexec,size=1m,mode=700,uid=$user rekey /run/$unit 2>/dev/null || echo 'NOTE: this Linux can swap the unlock key to a disk.'; }"
  echo "key=/run/$unit/key; rm -f \$key"
  if [ "$windows" = - ]; then echo "systemd-creds decrypt --name=unlock $sealed \$key.new"
  else
    cat <<WINDOWS
cd /mnt/c 2>/dev/null || cd /
for try in \$(seq 15); do # Windows may not be ready when WSL has just started
  systemd-creds decrypt --name=unlock $sealed - | "$windows" -NoProfile -NonInteractive -Command 'Add-Type -AssemblyName System.Security; [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()),\$null,"CurrentUser"))' | tr -d '\r\n' > \$key.new || true
  if [ -s \$key.new ]; then break; fi
  sleep 2
done
[ -s \$key.new ] || { echo "Windows didn't open the unlock key. It only does for the Windows account and computer that this was set up on." >&2; exit 1; }
WINDOWS
  fi
  echo "chown $user \$key.new; mv \$key.new \$key"
  echo "sh -s /run/$unit <<'LISTS'"; write_lists; echo LISTS
  echo "chown $user /run/$unit/*"
  if [ "$what" != key ]; then
    echo "if ! mountpoint -q $at; then"
    echo "  [ -e /dev/mapper/$unit ] || cryptsetup open --allow-discards --key-file \$key $disk $unit"
    echo "  mount -o noatime,discard /dev/mapper/$unit $at"
    echo 'fi'
  fi
} > "$opener"
stop="ExecStop=-+/bin/sh -c \"mountpoint -q /run/$unit && umount -l /run/$unit\""; if [ "$what" != key ]; then stop="$stop
ExecStop=+/bin/sh -c \"umount $at && cryptsetup close $unit\""; fi
cat > "$service" <<UNIT
[Unit]
Description=Unlocks the rekey deployment for Docker
Before=docker.service
RequiresMountsFor=$store

[Service]
Type=oneshot
RemainAfterExit=yes
User=$user
RuntimeDirectory=$unit
RuntimeDirectoryMode=0700
ExecStart=+/bin/sh $opener
$stop

[Install]
WantedBy=multi-user.target docker.service
UNIT
chmod 644 "$service"
systemctl daemon-reload
systemctl enable --quiet "$unit.service"
# An open disk stays open: containers may be using it. Its mount belongs to process 1, not to this session.
if [ "$what" = open ] && [ -e "/dev/mapper/$unit" ] && systemctl is-active --quiet "$unit.service"; then nsenter -t 1 -m sh "$opener"
else systemctl restart "$unit.service"; fi
[ "$(cat "/run/$unit/key")" = "$plain" ] || { echo "error: the unlock key could not be read back." >&2; exit 1; }
if [ "$what" = key ]; then exit 0; fi

cat > "$wiper" <<WIPE
#!/bin/sh
# Written by scripts/seal.sh. The service $unit-wipe runs this. It ends when Docker stops, and is started again.
docker events --filter type=volume --filter event=destroy --format '{{.Actor.ID}}' | while read -r volume; do
  case "\$volume" in ${unit#rekey-unlock-}_config | ${unit#rekey-unlock-}_pgdata | ${unit#rekey-unlock-}_seqdata) ;; *) continue ;; esac
  folder="$at/\${volume#${unit#rekey-unlock-}_}"
  if ! mountpoint -q $at || docker volume inspect "\$volume" >/dev/null 2>&1; then continue; fi
  if find "\$folder" -xdev -mindepth 1 -delete; then chown 0:0 "\$folder"; chmod 755 "\$folder"; echo "Docker deleted the volume \$volume, so its files are deleted too."; fi
done
WIPE
cat > "$wipe" <<UNIT
[Unit]
Description=Deletes the files of rekey volumes that Docker deletes
Requires=$unit.service
After=$unit.service docker.service
StartLimitIntervalSec=0

[Service]
ExecStart=/bin/sh $wiper
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
UNIT
chmod 644 "$wipe"
systemctl daemon-reload
systemctl enable --quiet "$unit-wipe.service"
systemctl restart "$unit-wipe.service"
