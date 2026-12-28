#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
deploy=$here/../deploy
ref=$1
"$here/../../tools/build-image.sh" "$here" "$@"

# Exercise the installed routes with local certificates and no external network.
tmp=$(mktemp -d)
containers=()
network=
volume=
cleanup() {
  for container in "${containers[@]}"; do docker rm -fv "$container" >/dev/null || true; done
  if [[ -n ${volume:-} ]]; then docker volume rm "$volume" >/dev/null || true; fi
  if [[ -n ${network:-} ]]; then docker network rm "$network" >/dev/null || true; fi
  rm -rf "$tmp"
}
trap cleanup EXIT
volume=$(docker volume create)
network=$(docker network create --internal "gateway-${volume:0:12}")
# The disposable fixtures are read by the image's non-root UID, which can differ from the runner's.
umask 022
mkdir "$tmp/config" "$tmp/trust"
for name in peer-a peer-b; do openssl rand -hex 32 > "$tmp/config/$name"; done
jq -r '.[0].secret' "$here/v1.json" > "$tmp/config/github"
jq -r '.[1].secret' "$here/v1.json" > "$tmp/config/apple-42"
cp "$deploy/Caddyfile" "$tmp/"
sh "$deploy/gateway.sh" "$tmp/config" "$tmp" localhost
export TS_IP=127.0.0.1 SIGNAL_HOST=localhost RELAY_HOST=relay.localhost WAKE_ENABLED=false RELAY_IMAGE=unused GATEWAY_IMAGE="$ref"
caddy=$(docker compose -f "$tmp/compose.yaml" config --images | grep /caddy:)
for i in 0 1; do
  id=$(docker run -d --platform linux/amd64 --network "$network" --read-only \
    -v "$tmp/trust:/trust:ro" -v "$volume:/data" -v "$tmp/config:/config:ro" -v "$here/v1.json:/v1.json:ro" \
    -v "$here/public.json:/public.json:ro" -v "$here/smoke.ts:/gateway/smoke.ts:ro" "$ref")
  containers+=("$id")
  for _ in {1..60}; do
    state=$(docker inspect --format '{{.State.Running}}:{{.State.Health.Status}}' "$id")
    [[ "$state" = true:starting ]] || break
    sleep 1
  done
  [[ "$state" = true:healthy ]] || { echo "gateway did not become healthy" >&2; exit 1; }
  ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id")
  sed "s/172\.30\.0\.$((4+i)):/$ip:/g" "$tmp/Caddyfile" > "$tmp/new"
  mv "$tmp/new" "$tmp/Caddyfile"
done
# Caddy shares A's loopback. Redirect the unrelated APNs health probes to unused local ports.
sed -E 's/172\.30\.0\.[23]:8080/127.0.0.1:9999/g' "$tmp/Caddyfile" > "$tmp/test.caddy"
proxy=$(docker run -d --network "container:${containers[0]}" -e TS_IP -e SIGNAL_HOST -e RELAY_HOST \
  -v "$tmp/test.caddy:/etc/caddy/Caddyfile:ro" "$caddy")
containers=("$proxy" "${containers[@]}")
for _ in {1..30}; do
  status=$(docker exec "$proxy" wget -S --spider --no-check-certificate https://localhost/healthz 2>&1 || true)
  if [[ "$status" == *"404 Not Found"* ]]; then break; fi
  sleep 1
done
[[ "$status" == *"404 Not Found"* ]] || { echo "Caddy not ready" >&2; exit 1; }
docker cp "$proxy:/data/caddy/pki/authorities/local/root.crt" "$tmp/trust/root.crt"
# docker cp preserves Caddy's owner-only mode even for the public root certificate.
chmod 0444 "$tmp/trust/root.crt"
docker exec -e NODE_EXTRA_CA_CERTS=/trust/root.crt "${containers[1]}" node --dns-result-order=ipv4first smoke.ts
