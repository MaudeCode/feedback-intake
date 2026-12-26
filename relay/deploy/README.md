# Relay host

One small Linux host runs the [relay](../../docs/background-updates.md) unchanged, with Caddy terminating TLS on the same machine. Nothing in front of it decrypts traffic.

| Listener                       | Reachable from | Serves                                                |
| ------------------------------ | -------------- | ----------------------------------------------------- |
| `RELAY_HOST:443`               | internet       | POST `/v1/register`, `/v1/refresh`, `/v1/unsubscribe` |
| `SIGNAL_HOST:9443` on `TS_IP`  | tailnet        | POST `/v1/signal`                                     |
| `SIGNAL_HOST:10443` on `TS_IP` | tailnet        | GET `/metrics`                                        |

Caddy matches the raw request URI, so queries and case or encoding variants get 404. Caddy and the relay return 413 for device bodies over 2048 bytes (2 KiB) and signal bodies over 16384 bytes (16 KiB). Caddy's admin API and all logs are off, and forwarding headers are stripped.

## Host

1. Allow inbound TCP 443 and Tailscale only. Turn off public SSH and use Tailscale SSH. Turn off provider backups and snapshots: restoring one resurrects revoked tokens and rewinds replay protection.
2. Give the host a Tailscale tag that no grant uses as a source, so it can answer but never open connections into the tailnet.
3. Install Docker, Compose and `iptables` (or `iptables-nft` providing the `iptables` command). Use Docker's iptables backend so `egress.sh` can add its rules to the `DOCKER-USER` chain. Copy this directory to `/srv/feedback-relay` and `env.example` to `.env`.
4. Create `data/` (owner 1000, 0700) and `config/` (root:1000, 0750). Write `config/apps.json` and `config/storage` (root:1000, 0440) from the secret store. Never commit them.
5. Install and start `feedback-relay-egress.service` and enable it at boot. It limits new IPv4 connections to TCP 443 on Apple's 17.0.0.0/8 and blocks new connections to the host. Compose disables IPv6. Where `ip6tables` is available, the filter also drops IPv6 from the dedicated `br-fbk-relay` bridge.
6. Point `RELAY_HOST` at the host (DNS only, no proxy), then `docker compose up -d`.

## Operate

- When upgrading from an automatically named bridge, recreate the Compose network with `docker compose down` (keep the volumes), reapply the egress service and run `docker compose up -d`. The bridge name in Compose and the firewall must match.
- Kill switch: set `WAKE_ENABLED=false` in `.env`, then `docker compose up -d relay`. Unsubscribe and health keep working.
- The publisher trusts Caddy's local root: `docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt`.
- Rotation, token purge and rollback follow [Privacy, retention and rotation](../../docs/background-updates.md#privacy-retention-and-rotation).
