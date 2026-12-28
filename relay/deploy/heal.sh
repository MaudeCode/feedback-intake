#!/bin/sh
# Bring this host to the state its installed files describe. feedback-relay-heal.timer runs this every minute, and
# install-release runs it after copying a release's files. It changes nothing on a host that is already there.
set -eu
cd "$(dirname "$0")"
# shellcheck source=/dev/null
. ./.env

# Let Caddy start before Tailscale has its address, and reboot after a kernel panic.
sysctl -qw net.ipv4.ip_nonlocal_bind=1 kernel.panic=10

if ! timeout 60 docker ps --quiet > /dev/null; then
  echo "Docker does not answer: restarting it"
  systemctl restart docker
fi

if ! { iptables -C DOCKER-USER -s 172.30.0.0/24 -j FEEDBACK-RELAY && iptables -C FEEDBACK-RELAY -j DROP \
  && iptables -C INPUT -s 172.30.0.0/24 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP; } 2> /dev/null; then
  echo "The relays' firewall is incomplete: restoring it"
  systemctl restart feedback-relay-egress.service
fi

if ! ip -4 -oneline address | grep -qF " $TS_IP/"; then
  echo "Tailscale has no address: restarting it"
  systemctl restart tailscaled || true
fi

# Caddy redirects plain HTTP itself, whatever the relays and its certificates do.
if ! curl --silent --output /dev/null --max-time 5 --retry 3 --retry-delay 5 --retry-all-errors http://127.0.0.1; then
  echo "Caddy does not answer: replacing it"
  docker compose up --detach --no-deps --force-recreate caddy
fi

# One relay at a time, and none after one that fails, so a broken version never takes both.
services=$(docker compose config --services)
for relay in $(echo "$services" | grep -E '^(relay|gateway)-[ab]$'); do
  recreate=
  case $(docker compose ps --format '{{.Health}}' "$relay") in
    unhealthy)
      echo "$relay is unhealthy: replacing it"
      recreate=--force-recreate
      ;;
    "") echo "$relay is not running: starting it" ;;
  esac
  docker compose up --detach --wait --wait-timeout 120 $recreate "$relay"
  # Caddy checks each relay every second. Let it see this one before the next stops.
  sleep 3
done
docker compose up --detach --wait --wait-timeout 120 --remove-orphans
# Caddy may have hung since the check above. The next run replaces it.
timeout 60 docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile >/dev/null 2>&1 || {
  echo "Caddy did not load its settings"
  exit 1
}

# Caddy serves this file, so it names only a release that became healthy.
echo "feedback_relay_image_info{image=\"$RELAY_IMAGE\"} 1" > release/next
mv release/next release/release
