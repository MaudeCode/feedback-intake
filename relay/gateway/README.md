# Pipeline gateway v1

Pipeline opens outbound WebSockets to both listeners on the host's Tailscale address.
Each replica uses its own bearer token on both connections. Verify the server name
against the private Caddy CA, do not follow redirects, and never log handshake
headers or messages. TLS terminates on the same host as the two containers.

| Copy | Endpoint                              |
| ---- | ------------------------------------- |
| A    | `wss://SIGNAL_HOST:11443/v1/pipeline` |
| B    | `wss://SIGNAL_HOST:12443/v1/pipeline` |

Use HTTP/1.1 Upgrade with `Authorization: Bearer <replica token>`. No extensions.
Use ping/pong during idle periods (idle timeout 45 seconds), bounded reconnect
with jitter and a separate connection per copy. Neither gateway opens connections
to Pipeline. The installation and replay procedure is in [the host guide](../deploy/README.md).

## Delivery

Use [v1.json](v1.json) as the cross-repository fixture. Each entry contains a synthetic
signing secret and the exact expected delivery except for its fresh `lease` UUID.
Base64-decode `body` and POST those bytes with the supplied headers and
`Content-Type: application/json`. Preserve whitespace and UTF-8. Only these routes exist.

| Route                              | Limit  | Required delivery headers                                              | Identity input                |
| ---------------------------------- | ------ | ---------------------------------------------------------------------- | ----------------------------- |
| `/webhooks/github`                 | 1 MiB  | `x-hub-signature-256` (sha256=), `x-github-event`, `x-github-delivery` | delivery header               |
| `/webhooks/apple/<numeric app id>` | 64 KiB | `x-apple-signature` (hmacsha256=)                                      | lowercase SHA-256 hex of body |

The signature is the indicated prefix plus lowercase hex HMAC-SHA256 of the original bytes.
The stable `id` is lowercase SHA-256 hex of the UTF-8 route, one zero byte and the
identity input. A duplicate gets 202 even after acknowledgement. A conflicting body
for an existing ID gets 409. A failed write or admission gets 503. Retry unknown
outcomes with the same identity. Both handlers must verify the original signature
and deduplicate by the same ID across direct and relayed processing.

Each message is one UTF-8 JSON text message. Control messages have a 1 KiB maximum,
deliveries 2 MiB including base64. Use one outstanding request per connection.

1. Send `{"v":1,"type":"next"}`. On `{"v":1,"type":"empty"}` back off with jitter.
   A `delivery` includes `v`, `type`, `id`, `provider`, `route`, `headers`, `body` and `lease`.
2. After durable processing send `{"v":1,"type":"ack","id":"…","lease":"…"}` on that
   socket. Use `retry` instead of `ack` for a failed attempt. Wait for
   `{"v":1,"type":"ok","id":"…"}` or `stale` before requesting more.
3. A disconnect, unknown result or stale lease can lead to redelivery. A worker
   that already committed the event acknowledges the fresh lease without repeating effects.
   Leases expire after 30 seconds. Retry waits 1, 2, 4, 8, 16, 32 or 64 seconds
   after refusal or expiry. After eight unsuccessful claims the item requires replay.
   Unsupported commands, fields and versions close the connection.

## Reserved live messages

These messages describe the handoff for the build API follow-up. They are disabled
and rejected in this release. They never enter the delivery queue. Use a separate
connection and limit each JSON message to 2 MiB, decoded body to 1 MiB and
headers to 16 KiB. The gateway assigns a fresh UUID and a 10-second deadline,
accepting a single matching response on that socket before the deadline.

```json
{"v":1,"type":"request","id":"00000000-0000-4000-8000-000000000001","op":"snapshot","headers":{"authorization":"Bearer synthetic"},"body":""}
{"v":1,"type":"response","id":"00000000-0000-4000-8000-000000000001","status":200,"headers":{"content-type":"application/json"},"body":"e30="}
```

Body encoding is the same as for deliveries. Operations map only to fixed
`/api/builds/v1/` endpoints. GET operations are `preview`, `snapshot`, `notes`
and `notes/history`. POST operations are `reserve`, `receipt` and `writeNotes`
(the last maps to `notes`). Only preview accepts an optional `sha` field
(40 lowercase hex digits). Request headers are authorization and content-type.
Response headers are content-type and cache-control. No URL, destination, arbitrary
path, redirect or credential selection is accepted.
