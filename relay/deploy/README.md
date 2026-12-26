# Relay host

One small Linux host runs the [relay](../../docs/background-updates.md) unchanged, with Caddy terminating TLS on the same machine. Nothing in front of it decrypts traffic.

| Listener                       | Reachable from | Serves                                                |
| ------------------------------ | -------------- | ----------------------------------------------------- |
| `RELAY_HOST:443`               | internet       | POST `/v1/register`, `/v1/refresh`, `/v1/unsubscribe` |
| `SIGNAL_HOST:9443` on `TS_IP`  | tailnet        | POST `/v1/signal`                                     |
| `SIGNAL_HOST:10443` on `TS_IP` | tailnet        | GET `/metrics`, `/release`                            |

Caddy matches the raw request URI, so queries and case or encoding variants get 404. Caddy and the relay return 413 for device bodies over 2048 bytes (2 KiB) and signal bodies over 16384 bytes (16 KiB). Caddy's admin API and all logs are off, and forwarding headers are stripped.

## Host

1. Allow inbound TCP 443 and Tailscale only. Turn off public SSH and use Tailscale SSH. Turn off provider backups and snapshots: restoring one resurrects revoked tokens and rewinds replay protection.
2. Give the host a Tailscale tag that no grant uses as a source, so it can answer but never open connections into the tailnet.
3. Install Docker, Compose and `iptables` (or `iptables-nft` providing the `iptables` command). Use Docker's iptables backend so `egress.sh` can add its rules to the `DOCKER-USER` chain. Create `/srv/feedback-relay` and copy `env.example` there as `.env`.
4. Create `data/` (owner 1000, 0700) and `config/` (root:1000, 0750). Write `config/apps.json` and `config/storage` (root:1000, 0440) from the secret store. Never commit them.
5. Point `RELAY_HOST` at the host (DNS only, no proxy).
6. Install the [deployer](https://github.com/MaudeCode/deployer) and register this repository with it. It installs the newest release now and each later one when it is tagged.

## Releases

A release's tag makes the deployer run [`install-release`](../../install-release) from that tag. It pulls the version's image, checks the new files, then installs them with the image's digest as `RELAY_IMAGE` in `.env` and replaces the relay. When the pull or a check fails, the running relay is untouched.

Caddy keeps running and holds requests for up to 15 seconds until the new relay answers, so nothing fails. A release that changes the Caddyfile, the firewall or its unit stops Caddy too, and the host refuses connections for a few seconds.

`feedback-relay-egress.service` limits new IPv4 connections to TCP 443 on Apple's 17.0.0.0/8 and blocks new connections to the host. Compose disables IPv6. Where `ip6tables` is available, the filter also drops IPv6 from the dedicated `br-fbk-relay` bridge. The bridge name in Compose and the firewall must match.

`GET /release` reports the last image that became healthy to Prometheus, so an alert can compare it with the other services.

To go back, first check that the older relay can read the current database. Then run `git checkout <tag> && ./install-release` in a clone on the host. The deployer leaves it there until a newer version is released.

## Operate

- Kill switch: set `WAKE_ENABLED=false` in `.env`, then `docker compose up -d relay`. Unsubscribe and health keep working.
- The publisher trusts Caddy's local root: `docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt`.
- Rotation, token purge and rollback follow [Privacy, retention and rotation](../../docs/background-updates.md#privacy-retention-and-rotation).
