# Background update relay

Run one instance of `ghcr.io/maudecode/feedback-relay` per dedicated writable SQLite volume. The process listens on port 8080 as the image's non-root user. It takes an exclusive lock and fails closed on a wrong encryption key. Use a replace strategy, a read-only root filesystem and a separate service identity. Mount only these relay secrets and data. Give it no route or credentials to intake, reports, the bridge, Kanvil, receipt keys or App Attest. Restrict outbound connections to DNS and the configured Apple push environments over TLS.

| Setting | Required value |
| --- | --- |
| WAKE_ENABLED | Explicit `true` or `false`. Restart with false to discard queued work and refuse subscriptions and signals with 503. Unsubscribe, expiry and health remain available. |
| WAKE_DATABASE | Absolute file path on the private volume, including room for SQLite's journal |
| WAKE_KEY_FILE | Mounted file containing an independent 32-byte random encryption key as lowercase hex |
| WAKE_CONFIG_FILE | Mounted JSON array of app configurations as described below |

Each app has a unique `topic` (bundle identifier, also the API app name), independent `signalKey` (32 random bytes as lowercase hex) and nonempty `providers` array. Each entry contains `environment` (sandbox or production, once each at most), `team`, `keyId` (Apple's ten-character identifiers) and `signingKey` (P-256 private PEM from the APNs key). Use topic- and environment-scoped credentials. The provider host is fixed by environment. The synthetic configuration in [the image smoke test](../relay/smoke.ts) uses a disposable signing key.

Terminate HTTPS on a dedicated ingress. Expose only the three subscription paths publicly. Restrict signal and monitoring to internal callers. Bound ingress concurrency and registration volume, disable access logs, request tracing, header/body capture and transport analytics at every hop, and strip forwarding headers. Keep Node debugging, diagnostic dumps and HTTP instrumentation off. Do not log raw errors from APNs. The relay emits no request logs and uses only fixed startup errors. GET `/healthz` gives 200 when healthy. GET `/metrics` returns process-wide counts of accepted sends, invalid devices, scheduled retries and final failures, without labels. Neither APNs acceptance nor these counters prove device delivery.

## Device protocol v1

After explicit opt-in, obtain the current APNs token using the platform API. Generate a fresh, independent random 32-byte capability for each app and environment. Keep it in device-only secure storage, without sync, backup or association with an account, report, receipt or attestation key. Send it as lowercase hex in the Authorization bearer header. Never put credentials, tokens or identifiers in client URLs. Use POST with exactly `application/json`, a Content-Length and at most 1024 bytes. No query parameters. Success returns 204 with an empty body.

| Path | Exact fields and behavior |
| --- | --- |
| /v1/register | `app`, `environment`, `token`. Lowercase hex encoding of 16–256 bytes. Repeating the same capability and token renews the subscription. A different owner cannot take it over. |
| /v1/refresh | Same fields, optionally `nextCapability`. Submit the latest token under the current capability. Token replacement and capability rotation commit together. |
| /v1/unsubscribe | Only `app` and `environment`. Delete on opt-out or permission revocation. Retry on transient failure. A wake already handed to Apple cannot be recalled. |

Check permission locally before refreshing or acting on a wake. Refresh on token change and while opted in before the 30-day lease expires. During rotation retain both capabilities locally until confirmed. If the response is lost, retry refresh with the new capability and current token first, then the old one on 403. For expiry or invalidation, re-register with the latest token only while still opted in. A lost capability cannot reclaim an active token. Wait for expiry. Registration establishes first possession of a token and capability, without independent device attestation. Protect both from disclosure. The server cannot observe OS permission changes directly.

Malformed or unsupported requests receive 4xx. Invalid credentials give 401, ownership conflicts 403 and capacity exhaustion 429 (4096 subscriptions per app). No endpoint reads a subscription or accepts a destination for a send. See [synthetic client examples](../relay/tests/relay.test.ts) for exact requests.

## Publisher protocol v1

POST `/v1/signal` with only `app` and `generation` (positive, strictly increasing safe integer). The Authorization bearer value is lowercase hex HMAC-SHA256 with that app's decoded signal key over UTF-8 `v1\n<app>\n<generation>`, using LF separators, decimal digits and no trailing newline. Share this key only with that app's publisher. A 202 commits the watermark and one pending broadcast. Earlier or repeated generations give 409 even after restart. Retry an uncertain acknowledgement with the same signed generation.

The worker checks every ten seconds. Each app starts at most one broadcast per 30 minutes, coalescing intermediate generations. Both configured environments receive the same generic wake for their active subscriptions. Each request uses background type, priority 5, collapse ID `feed-update`, expiry at most five minutes and exactly `{"aps":{"content-available":1}}`. No generation or app-specific content enters the payload. A newer broadcast supersedes pending retries. Transport failures, 429 and 5xx get one retry after 15 minutes. Invalid, wrong-topic and unregistered tokens are removed. Other provider errors terminate the attempt. Attempts are committed before network I/O in batches of up to 16 per app. A crash can drop a batch. Devices must still check the feed on foreground use. See Apple's [background guidance](https://developer.apple.com/documentation/usernotifications/pushing-background-updates-to-your-app) and [provider responses](https://developer.apple.com/documentation/usernotifications/handling-notification-responses-from-apns).

## Privacy, retention and rotation

The relay sees the token, capability and source network connection during registration. It encrypts the token, environment, capability digest, expiry and pending attempt state together with the app watermark and schedule using AES-256-GCM with a fresh nonce and the public app name as associated data. App names, approximate volume size and write timing remain visible. Expiry runs on startup, requests and worker cycles. Removing an app or environment purges its subscriptions on startup. Keep watermarks for the life of an app. Avoid backups and snapshots that could resurrect opt-outs or rewind replay protection. Encrypted remnants may persist on storage until reclaimed.

Apple necessarily receives the token in its required provider request path over TLS, the topic, provider identity, headers, generic payload and delivery timing. Apple can correlate devices and network observers may infer activity from timing, volume and IP addresses. Small audiences can reveal activity even in aggregate. The relay has no feed or report access.

Rotate provider keys by replacing the mounted configuration, restarting and revoking the previous key. Coordinate a signal-key change with the publisher, keeping generations increasing. For a storage-key change, stop the relay, retire the old volume and key, rotate every signal key, start with an empty volume and require fresh enrollment. Do the same after loss of state or before reusing a removed topic. Never restore a stale snapshot. To roll back, disable delivery first and retain the current volume only for a compatible reader.
