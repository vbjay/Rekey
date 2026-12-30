#!/usr/bin/env bash
# Tries the firewall by itself: what each container may reach, and what must be refused. Makes a few containers and networks of its own and deletes them again.
# It connects to the real servers but sends them nothing. Usage: docker/firewall/test.sh
set -euo pipefail
cd "$(dirname "$0")"
image="$(sed -n 's/^ *image: \(ubuntu\/squid:.*\)$/\1/p' ../../docker-compose.yml)"

vector="$(sed -n 's/^ *image: \(timberio\/vector:.*\)$/\1/p' ../../docker-compose.yml)"
id="rekey-firewall-test-$$"; bad=0; key="$(mktemp -d)"; echo made-up > "$key/api_key.txt"
clean() { rm -rf -- "${key:?}"; docker rm -f "$id" "$id-ask" "$id-feed" >/dev/null 2>&1 || true; for n in nuget azure aws out; do docker network rm "$id-$n" >/dev/null 2>&1 || true; done; }
trap clean EXIT
for n in nuget azure aws; do docker network create --internal "$id-$n" >/dev/null; done
docker network create "$id-out" >/dev/null
start() { # settings
  docker rm -f "$id" >/dev/null 2>&1 || true
  docker create --name "$id" --network "$id-out" --user 1000:1000 --read-only --tmpfs /tmp --tmpfs /log:mode=1777 --cap-drop ALL --security-opt no-new-privileges:true -v "$PWD:/firewall:ro" \
    "$@" --entrypoint /bin/sh "$image" /firewall/start.sh >/dev/null
  for n in nuget azure aws; do docker network connect --alias "$n-firewall" "$id-$n" "$id"; done
  docker start "$id" >/dev/null
  for _ in $(seq 40); do if docker exec "$id" squid-gnutls -f /firewall/squid.conf -k check >/dev/null 2>&1; then return; fi; sleep 0.25; done
  echo "The firewall didn't start:"; docker logs "$id"; exit 1
}
ask() { # from, what is expected, then servers. 200 or 502, 503 (no such server): let through. 403: refused
  local from="$1" want="$2" s said; shift 2
  for s in "$@"; do
    case "$s" in *:*) ;; *) s="$s:443" ;; esac
    said="$(docker run --rm --name "$id-ask" --network "$id-$from" --entrypoint bash "$image_ask" -c "exec 3<>/dev/tcp/$from-firewall/3128 && printf 'CONNECT $s HTTP/1.1\r\nHost: $s\r\n\r\n' >&3 && read -r -t 30 _ code _ <&3 && echo \$code" 2>/dev/null || echo none)"
    case "$want $said" in "yes 200" | "yes 502" | "yes 503" | "no 403") echo "ok     $from  $s  ($said)" ;; *) echo "WRONG  $from  $s: $said, expected $want"; bad=1 ;; esac
  done
}
image_ask=mcr.microsoft.com/dotnet/sdk:10.0 # has bash, and is here already
signin=(oidc.eu-west-1.amazonaws.com portal.sso.us-east-1.amazonaws.com sts.ap-southeast-2.amazonaws.com)

echo "With the defaults:"; start
ask nuget yes api.nuget.org
ask nuget no nuget.org api.nuget.org:80 api.nuget.org.example.com login.microsoftonline.com "${signin[0]}" 1.1.1.1
ask azure yes login.microsoftonline.com management.azure.com some-vault.vault.azure.net
ask azure no example.com vault.azure.net a.b.vault.azure.net some-vault.vault.azure.net.example.com xvault.azure.net graph.microsoft.com api.nuget.org "${signin[0]}" login.microsoftonline.com:22
ask aws yes "${signin[@]}" secretsmanager.us-gov-west-1.amazonaws.com ssm.eu-central-1.amazonaws.com
ask aws no example.com s3.eu-west-1.amazonaws.com bucket.s3.eu-west-1.amazonaws.com secretsmanager.evil.amazonaws.com secretsmanager.eu-west-1.amazonaws.com.example.com \
  xsts.eu-west-1.amazonaws.com sso.aws.com api.nuget.org login.microsoftonline.com 169.254.169.254:80 127.0.0.1:3128 1.1.1.1 azure-firewall:3128
echo "One container can't use another's list, or its network:"
for t in nuget:azure azure:aws aws:azure aws:nuget; do
  from="${t%:*}"; at="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$id-${t#*:}\").IPAddress}}" "$id")"
  if docker run --rm --name "$id-ask" --network "$id-$from" --entrypoint bash "$image_ask" -c "timeout 4 bash -c 'exec 3<>/dev/tcp/$at/3128'" 2>/dev/null; then echo "WRONG  $from reaches the list of ${t#*:}"; bad=1; else echo "ok     $from doesn't reach the list of ${t#*:}"; fi
done
echo "With settings:"; start -e REKEY_NUGET_HOSTS='nuget.example.com:8443, *.pkgs.example.com' -e REKEY_AZURE_VAULTS=shop-prod,shop-test -e REKEY_AWS_REGIONS=eu-west-1
ask nuget yes nuget.example.com:8443 a.pkgs.example.com
ask nuget no nuget.example.com pkgs.example.com xpkgs.example.com api.nuget.org nugetxexample.com:8443
ask azure yes shop-prod.vault.azure.net login.microsoftonline.com
ask azure no other.vault.azure.net xshop-prod.vault.azure.net
ask aws yes ssm.eu-west-1.amazonaws.com
ask aws no ssm.eu-west-2.amazonaws.com
docker run -d --name "$id-feed" --network "$id-out" --network-alias feed.internal.test --entrypoint sleep "$image_ask" 300 >/dev/null # a server with a private address
start -e REKEY_NUGET_HOSTS=feed.internal.test
ask nuget yes feed.internal.test
if docker logs "$id" 2>/dev/null | grep -q 'TCP_DENIED.*feed.internal'; then echo "WRONG  a listed server with a private address was refused"; bad=1; fi
start -e REKEY_NUGET_HOSTS=none; ask nuget no api.nuget.org
echo "Settings that are wrong or would open too much:"
for s in 'REKEY_NUGET_HOSTS=*' 'REKEY_NUGET_HOSTS=*.com' 'REKEY_NUGET_HOSTS=https://a.example' 'REKEY_NUGET_HOSTS=a:0' 'REKEY_AWS_REGIONS=.*' 'REKEY_AZURE_VAULTS=a|b' $'REKEY_AWS_REGIONS=a\nhttp_access allow all'; do
  if docker run --rm --name "$id-ask" --network none --user 1000:1000 --read-only --tmpfs /tmp -v "$PWD:/firewall:ro" -e "$s" --entrypoint /bin/sh "$image" /firewall/start.sh >/dev/null 2>&1; then echo "WRONG  accepted ${s@Q}"; bad=1; else echo "ok     refused ${s@Q}"; fi
done
echo "What Seq gets of each line in the log:"
docker run --rm --name "$id-ask" --network none --read-only --tmpfs /tmp -v "$key:/run/secrets/seq:ro" -v "$PWD:/firewall:ro" --entrypoint /usr/local/bin/vector "$vector" test /firewall/vector.yaml /firewall/vector.tests.yaml || bad=1
if [ $bad = 0 ]; then echo "All as expected."; else echo "Something is let through that must not be, or the other way round." >&2; exit 1; fi
