#!/bin/sh
# Render from the same allowlist the gateway loads. Never read the signing material here.
set -eu
cd "$(dirname "$0")"
config=$1
target=$2
hostname=$3
case "$hostname" in ""|*[!a-z0-9.-]*) exit 1 ;; esac
test -f "$config/peer-a" && test -f "$config/peer-b" || exit 1
routes=$(mktemp)
trap 'rm -f "$routes"' EXIT
sources=
for file in "$config"/*; do
  name=${file##*/}
  case "$name" in
    peer-a|peer-b) continue ;;
    github) path=github; limit=1MiB ;;
    apple-*)
      id=${name#apple-}
      case "$id" in ""|*[!0-9]*) exit 1 ;; esac
      path=apple/$id; limit=64KiB ;;
    *) exit 1 ;;
  esac
  test -f "$file"
  sources="$sources $name"
  cat >> "$routes" <<END
  @$name expression \`{method} == "POST" && {uri} == "/webhooks/$path"\`
  handle @$name {
    import relay $limit 172.30.0.4:8080 172.30.0.5:8080
  }
END
done
test -s "$routes"
sed "/GATEWAY_ROUTES/r $routes
/GATEWAY_ROUTES/d
s/GATEWAY_FQDN/$hostname/" gateway.caddy >> "$target/Caddyfile"
# A changed source list must roll the readers even when reinstalling the same tag.
sed "s/GATEWAY_SOURCES/${sources# }/" gateway.compose > "$routes"
sed "/^services:$/r $routes" compose.yaml > "$target/compose.yaml"
