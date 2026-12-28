# Pipeline gateway v1

Pipeline opens outbound WebSockets to both listeners on the host's Tailscale address.
Each replica uses its own bearer token on all its connections. Verify the server name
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
`Content-Type: application/json`. Preserve whitespace and UTF-8. Only these webhook routes exist.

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
deliveries 2 MiB including base64. Use one outstanding delivery per worker connection.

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

## Live builds

Open a separate authenticated connection to each copy at the same endpoint.
When ready to serve, send `{"v":1,"type":"live"}` as the first message. Expect
`{"v":1,"type":"ready","app":"xenon","revision":0,"etag":null}` before the
first publication or the current revision and quoted ETag on reconnect. Close
the socket when unable to serve. Never mix delivery and live commands.

A copy rotates among writable live sockets with fewer than eight outstanding
requests. Messages may interleave with publication receipts. Each request gets
a fresh UUID and a 10-second response deadline. Reply once on the same socket,
in any order. Unknown and late replies cannot complete another request. Limit
each JSON message to 2 MiB, the decoded body to 1 MiB and headers to 16 KiB.
Use canonical base64. The gateway never queues, persists or caches builds.

```json
{"v":1,"type":"request","id":"00000000-0000-4000-8000-000000000001","op":"snapshot","headers":{"authorization":"Bearer synthetic"},"body":""}
{"v":1,"type":"response","id":"00000000-0000-4000-8000-000000000001","status":200,"headers":{"content-type":"application/json"},"body":"e30="}
```

Body encoding is the same as for deliveries. Operations map only to fixed
`/api/builds/v1/` endpoints. GET operations are `preview`, `snapshot`, `notes`
and `notes/history`. POST operations are `reserve`, `receipt` and `writeNotes`
(the last maps to `notes`). Only preview accepts an optional `sha` field
(40 lowercase hex digits). Request headers are authorization and content-type.
Pipeline authenticates the original request, including absent or invalid tokens.
Return its status, JSON bytes and only content-type and cache-control (no-store).
The gateway enforces no-store even when absent. No URL, destination, arbitrary
path, redirect or credential selection is accepted.

The gateway skips disconnected or saturated peers before send. It returns
503 if no peer can serve, the deadline expires or a reply is invalid or lost. Once sent, even a write with no
reply may have committed. Only the original workflow should retry with the
same inputs and run identity. Pipeline owns reservation and receipt idempotency.

## Public changelog

On a verified public change, or when the gateway is behind, send one complete
anonymous GET /changelog/v1/xenon response on a live socket. Use the compact
UTF-8 JSON serialization of [public.json](public.json) as a synthetic example.
Never send private notes, internal builds, error responses or an empty feed.

```json
{
  "v": 1,
  "type": "publish",
  "app": "xenon",
  "revision": 1,
  "etag": "\"<digest>\"",
  "body": "<base64>"
}
```

Use the first 32 lowercase hex digits of SHA-256 of the exact bytes, enclosed
in double quotes, for the ETag. Allocate increasing positive safe integer
revisions from one durable sequence across replicas, including changes to
beta availability. Allow one publication in flight per connection.

Both copies share a single row per enabled app. Only Xenon is enabled.
A full validated snapshot must retain prior history and the cumulative notes
of an unchanged selection. A committed update or identical retry receives
`published` with revision and etag. An older or conflicting revision receives
`stale` with the current values. An invalid snapshot receives `invalid`.
After disconnect, compare the ready message and confirm the public ETag
before announcing publication. Never replace a newer revision with local data.

Before seeding, GET returns 503. Offline and after restart it returns the last
committed bytes with `Content-Type: application/json`, `Cache-Control: public, no-cache`
and the original ETag.
A matching If-None-Match returns 304. No public write or event stream exists.

## Private delivery diagnostics

Use a separate authenticated socket on each private listener. Only these commands
can share that socket. The 1 KiB request limit still applies. A health response
is bounded to 50 failures and the 2 MiB message limit. Both listeners read the
same queue. Use one snapshot for counts and both peer lists for connectivity.

```json
{"v":1,"type":"health","scope":{"repository":"org/app","appId":"42"},"after":null}
{"v":1,"type":"health","peers":["peer-a"],"depth":1,"oldest":123,"retrying":0,"failed":1,"lastSuccess":null,"pressure":false,"failures":[{"id":"<64 lowercase hex digits>","generation":0,"source":"apple:42","reason":"refused"}],"more":false}
{"v":1,"type":"replay","scope":{"repository":"org/app","appId":"42"},"id":"<64 lowercase hex digits>","generation":0}
{"v":1,"type":"queued","id":"<64 lowercase hex digits>"}
```

Pipeline authorizes the repository and supplies its configured Apple app ID
or null. GitHub sources use the signed repository name in lowercase. Null scope
is for operators only and includes unknown sources, legacy rows and the admission
pressure flag. Older rows can lack an arrival timestamp and source. Times are
Unix milliseconds. Depth includes leases, retries and failures. Only open sockets
that have pulled work count as peers. Last success retains the latest acknowledgement
per source for seven days, pruned on acknowledgement. An acknowledgement clears
source and arrival metadata. No body, header or credential is returned.

When more is true, pass the last failure ID as after. A refused attempt or
expired lease at the retry limit needs investigation. Replay checks scope,
failure state and generation in one update. A mismatch returns stale with the
requested ID. Every successful replay, including the host CLI, increments the
generation. After an uncertain result read health again before acting.
