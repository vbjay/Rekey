#!/bin/sh
# Starts the firewall (service 'firewall'): turns the settings in .env into Squid's rules, then runs Squid with squid.conf. Only shell, since the image has little else.
set -euf
umask 077
to=/tmp # in memory
die() { echo "error: $1" >&2; exit 1; }
escaped() { # a name as a pattern: every dot is only a dot
  IFS=.; set -- $1; IFS=' '
  e="$1"; shift
  for p in "$@"; do e="$e\\.$p"; done
}
name_only() { # letters, digits, "-", "_" and single dots
  case "$1" in "" | .* | *. | *..* | *[!A-Za-z0-9._-]*) return 1 ;; esac
}
one_of() { # a,b -> (a|b)
  o=""; IFS=,; set -- $1; IFS=' '
  for v in "$@"; do v="${v# }"; v="${v% }"; if [ -n "$v" ]; then o="$o${o:+|}$v"; fi; done
}

vaults="${REKEY_AZURE_VAULTS:-}"
case "$vaults" in *[!A-Za-z0-9,\ -]*) die "REKEY_AZURE_VAULTS: give names of Key Vaults with commas between, such as shop-prod,shop-test" ;; esac
any='[a-z0-9-]+'; one_of "$vaults"
echo "acl azure_vaults dstdom_regex -n -i ^(${o:-$any})\\.vault\\.azure\\.net\$" > "$to/azure.conf"

regions="${REKEY_AWS_REGIONS:-}"
case "$regions" in *[!a-z0-9,\ -]*) die "REKEY_AWS_REGIONS: give regions with commas between, such as eu-west-1,us-east-1" ;; esac
any='[a-z]{2,4}(-[a-z]+)+-[0-9]{1,2}'; one_of "$regions"
echo "acl aws_names dstdom_regex -n -i ^(oidc|portal\\.sso|sts|secretsmanager|ssm)\\.(${o:-$any})\\.amazonaws\\.com\$" > "$to/aws.conf"

: > "$to/nuget.conf"
servers="${REKEY_NUGET_HOSTS:-api.nuget.org}"
if [ "$servers" != none ]; then
  n=0; IFS=,; set -- $servers; IFS=' '
  for s in "$@"; do
    s="${s# }"; s="${s% }"; if [ -z "$s" ]; then continue; fi
    port=443; name="$s"; below=""
    case "$name" in *:*) port="${name##*:}"; name="${name%:*}" ;; esac
    case "$name" in "*."*) below='[a-z0-9._-]+\.'; name="${name#??}"; case "$name" in *.*) ;; *) die "REKEY_NUGET_HOSTS: '$s' would open too much" ;; esac ;; esac
    if ! name_only "$name"; then die "REKEY_NUGET_HOSTS: '$s' isn't a server name, such as api.nuget.org or *.example.com"; fi
    case "$port" in "" | *[!0-9]* | ??????*) die "REKEY_NUGET_HOSTS: '$s' has a wrong port" ;; esac
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then die "REKEY_NUGET_HOSTS: '$s' has a wrong port"; fi
    n=$((n + 1)); escaped "$name"
    printf '%s\n' "acl nuget$n dstdom_regex -n -i ^$below$e\$" "acl nuget${n}_port port $port" "http_access allow from_nuget nuget$n nuget${n}_port" >> "$to/nuget.conf"
  done
fi

echo "NuGet servers: $servers. Key Vaults: ${vaults:-any}. AWS regions: ${regions:-any}. Everything else is refused."
exec squid-gnutls -N -f /firewall/squid.conf
