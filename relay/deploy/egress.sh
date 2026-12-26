#!/bin/sh
# Egress of both relay containers: APNs (Apple 17.0.0.0/8) on 443 only. DNS goes through Docker's embedded resolver on the host.
set -eu
ensure_rule() {
  command=$1
  shift
  "$command" -C "$@" 2>/dev/null || "$command" -I "$@"
}

# Host services (including Caddy) use INPUT. Let replies to the host's proxy through.
ensure_rule iptables INPUT -s 172.30.0.0/24 -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP

# Compose disables IPv6. Match the dedicated bridge even without an IPv6 subnet
# or a Docker-managed IPv6 chain.
if command -v ip6tables >/dev/null 2>&1; then
  ensure_rule ip6tables INPUT -i br-fbk-relay -j DROP
  ensure_rule ip6tables FORWARD -i br-fbk-relay -j DROP
fi

iptables -N FEEDBACK-RELAY 2>/dev/null || iptables -F FEEDBACK-RELAY
iptables -A FEEDBACK-RELAY -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A FEEDBACK-RELAY -d 17.0.0.0/8 -p tcp --dport 443 -j RETURN
iptables -A FEEDBACK-RELAY -j DROP
ensure_rule iptables DOCKER-USER -s 172.30.0.0/24 -j FEEDBACK-RELAY
