#!/bin/sh
# Relay container egress: APNs (Apple 17.0.0.0/8) on 443 only. DNS goes through Docker's embedded resolver on the host.
set -eu
iptables -N FEEDBACK-RELAY 2>/dev/null || iptables -F FEEDBACK-RELAY
iptables -A FEEDBACK-RELAY -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
iptables -A FEEDBACK-RELAY -d 17.0.0.0/8 -p tcp --dport 443 -j RETURN
iptables -A FEEDBACK-RELAY -j DROP
iptables -C DOCKER-USER -s 172.30.0.0/24 -j FEEDBACK-RELAY 2>/dev/null || iptables -I DOCKER-USER -s 172.30.0.0/24 -j FEEDBACK-RELAY
