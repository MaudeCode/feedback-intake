# Relay host

One small Linux host runs two [relays](../../docs/background-updates.md) on one database, with Caddy balancing between them and terminating TLS on the same machine. Nothing in front of it decrypts traffic.

| Listener                       | Reachable from | Serves                                                |
| ------------------------------ | -------------- | ----------------------------------------------------- |
| `RELAY_HOST:443`               | internet       | POST `/v1/register`, `/v1/refresh`, `/v1/unsubscribe` |
| `SIGNAL_HOST:9443` on `TS_IP`  | tailnet        | POST `/v1/signal`                                     |
| `SIGNAL_HOST:10443` on `TS_IP` | tailnet        | GET `/metrics/a`, `/metrics/b`, `/release`            |

Caddy matches the raw request URI, so queries and case or encoding variants get 404. Caddy and the relay return 413 for device bodies over 2048 bytes (2 KiB) and signal bodies over 16384 bytes (16 KiB). Caddy's admin API is a socket inside its container, all logs are off, and forwarding headers are stripped.

## Host

1. Allow inbound TCP 443 and Tailscale only. Turn off public SSH and use Tailscale SSH. Turn off provider backups and snapshots: restoring one resurrects revoked tokens and rewinds replay protection.
2. Give the host a Tailscale tag that no grant uses as a source, so it can answer but never open connections into the tailnet.
3. Install Docker, Compose and `iptables` (or `iptables-nft` providing the `iptables` command). Use Docker's iptables backend so `egress.sh` can add its rules to the `DOCKER-USER` chain. Create `/srv/feedback-relay` and copy `env.example` there as `.env`.
4. Create `data/` (owner 1000, 0700) and `config/` (root:1000, 0750). Write `config/apps.json` and `config/storage` (root:1000, 0440) from the secret store. Never commit them.
5. Point `RELAY_HOST` at the host (DNS only, no proxy).
6. Install the [deployer](https://github.com/MaudeCode/deployer) and register this repository with it. It installs the newest release now and each later one when it is tagged.

## Releases

A release's tag makes the deployer run [`install-release`](../../install-release) from that tag. It pulls the version's image, checks the new files, then installs them with the image's digest as `RELAY_IMAGE` in `.env`. When the pull or a check fails, the running relays are untouched.

Then it runs [`heal.sh`](#repairs), which replaces `relay-a`, waits until that one is healthy, then replaces `relay-b`, so one always serves. Caddy keeps running and reloads its settings in place. When something fails on the way, the installer puts the release before it back the same way and exits with an error. `GET /release` keeps the old version, and the deployer doesn't try that release again.

Both versions use the database during a release, and the older one again after a failed release. Every release must therefore leave the database usable by the version before it; `build-image.sh` runs the two together.

These still interrupt the service for a few seconds: a change to `egress.sh` or its unit, which stops everything first, a new Caddy image, and a reboot.

`feedback-relay-egress.service` limits new IPv4 connections to TCP 443 on Apple's 17.0.0.0/8 and blocks new connections to the host. Compose disables IPv6. Where `ip6tables` is available, the filter also drops IPv6 from the dedicated `br-fbk-relay` bridge. The bridge name in Compose and the firewall must match.

`GET /release` reports the last image that became healthy on both relays to Prometheus, so an alert can compare it with the other services.

To go back one version, run `git checkout <tag> && ./install-release` in a clone on the host. The deployer leaves it there until a newer version is released. For 3.3.0 or older, first run `systemctl disable --now feedback-relay-heal.timer`: those installers do not take the lock that keeps it away.

## Repairs

`feedback-relay-heal.timer` runs [`heal.sh`](heal.sh) every minute. It compares the host with the installed files and changes only what differs:

| Problem                                        | Repair                                                |
| ---------------------------------------------- | ----------------------------------------------------- |
| A relay lost its storage                       | It exits and Docker restarts it at once               |
| A relay hangs or is gone                       | Replaces it, one relay at a time                      |
| Caddy hangs or is gone                         | Replaces it                                           |
| Firewall rules are missing                     | Runs `feedback-relay-egress.service` again            |
| Docker or Tailscale stopped working            | Restarts its service                                  |
| A release was cut off, for example by a reboot | Finishes it, and only then names it in `GET /release` |
| The kernel panicked                            | The host reboots                                      |

`journalctl -u feedback-relay-heal` lists the repairs. While a relay hangs, Caddy sends new requests to the other one within a second or two; the few it had already passed on get an error after 10 seconds. The timer does nothing while `install-release` runs.

Two problems need a person: a damaged database, because replacing it drops every subscription and the replay protection, and a full disk. The relays then keep restarting.

Before stopping a relay, Caddy or Docker on purpose, run `systemctl stop feedback-relay-heal.timer`. Start it again afterwards; the next release or reboot also does.

## Operate

- Kill switch: set `WAKE_ENABLED=false` in `.env`, then `docker compose up -d relay-a relay-b`. Unsubscribe and health keep working.
- The publisher trusts Caddy's local root: `docker compose exec caddy cat /data/caddy/pki/authorities/local/root.crt`.
- Rotation, token purge and rollback follow [Privacy, retention and rotation](../../docs/background-updates.md#privacy-retention-and-rotation).

## Optional Pipeline gateway

Leave `GATEWAY_HOST` unset until authorized cutover. No gateway image, credentials,
storage or additional listeners are needed in that mode. An enabled install adds two
separately limited containers from the release's `feedback-gateway` image. Both
share only their own database and configuration. They have no APNs mounts or worker
slots. One host and its disk remain a common failure boundary.

1. Mount dedicated persistent local storage at `gateway-data/` (1000, 0700).
   Use a filesystem with SQLite locking and durable sync, never a network share.
   Keep this volume across replacements and rollback. Exclude it from snapshots.
2. In `gateway-config/` (root:1000, 0750), provision files (root:1000, 0440) by
   reference from the secret store. Put the stable signing secret for each enabled
   source in `github` or `apple-<numeric app id>`, matching Pipeline exactly.
   Include only enabled sources. Put distinct random tokens for the two Pipeline
   replicas in `peer-a` and `peer-b`. Use 32 random bytes encoded as hex per token.
   Use a single line of printable non-space ASCII per file (16–256 characters,
   minimum 32 for tokens). No provider API credentials belong here.
3. Set `GATEWAY_HOST` to a dedicated public DNS name. Grant only the two Pipeline
   replicas access to TCP 11443 and 12443 on the Tailscale address. Supply the
   Caddy root and each replica's own token to Pipeline. See the
   [v1 protocol and fixtures](../gateway/README.md). Keep the host's outbound
   tailnet policy and existing signal and metrics listeners unchanged.
4. Run the tagged installer. It pins both image digests, compiles the webhook
   allowlist from filenames and validates Caddy before replacement. The gateway
   host also exposes the fixed build operations and the Xenon public changelog.
   The same timer heals unhealthy copies serially. Inspect `docker compose ps` and check both
   worker and live connections on each copy before directing traffic here.
   Verify the published ETag on the public route. The private HTTP health
   probe `/livez` selects copies with live capacity for builds only. Loss of
   Pipeline leaves webhook intake and the last public response available.
   Keep the existing ingress in place until a separate authorized cutover.
5. For a credential-only change recreate one gateway at a time with `docker compose up -d --wait --force-recreate gateway-a`
   and then gateway-b. Coordinate with Pipeline and drain signed work before rotation.
   Rerun the installer for route changes. To disable, return providers to the old
   endpoints, drain the queue, unset `GATEWAY_HOST` and rerun the installer.

A 202 follows a committed WAL transaction with full synchronization. The gateways
refuse new IDs at 10,000 unacknowledged items or below 64 MiB free. Monitor the
volume and restore space before replaying failed work. Never delete the database
or its WAL to recover space. Acknowledgement clears the payload and delivery
headers. The ID and digest remain to suppress duplicates. SQLite checkpoints can
leave previous pages in the WAL until recycled.

Run `docker compose exec gateway-a node main.ts failures` to list exhausted IDs
and `docker compose exec gateway-a node main.ts replay ID` to requeue one after
fixing the cause. Both copies see the change. There is no public replay endpoint.
