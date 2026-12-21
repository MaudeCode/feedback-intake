# Private feedback milestones

Run one scheduled, non-overlapping publisher job per app from the bridge image
with the command `node publisher/main.ts` (from source, `node intake/publisher/main.ts`).
It runs once and exits. Schedule it with fresh evidence before the previous
snapshot expires, for example every ten minutes. A failure exits nonzero with
a fixed diagnostic. Retry the job with current inputs. No background listener,
registration API or local persistent volume is needed.

## Trust boundaries

Enable following only on an app with an exact bridge inbox mapping. Give the job
a separate service account and a read-only filesystem. Limit outbound HTTPS to
the app's private intake publisher routes, the Kanvil feedback outcome route
and the relay signal route. Keep all mounts out of the bridge, sanitizer and
relay workloads. Never grant the publisher general ticket access, bridge
operator access, a deployment key, APNs credentials or subscription storage.
Disable request and header capture, IP logging, tracing, debugging and crash
dumps across the entire path. Monitor job exit status and aggregate freshness
only. A request path at the restricted upstream contains a private report UUID.

Mount two read-only JSON files and set the following environment variables to
their paths. Replace files atomically between runs.

* `PUBLISHER_CONFIG` (16 KiB maximum) follows [Config](../intake/publisher/worker.ts).
  Supply `appSlug`, the pinned inbox project UUID `inboxId`, and bare HTTPS
  origins `intake`, `kanvil` and `relay`. Use a random 32-byte per-app
  `publisherToken` encoded as hex. Set `FEEDBACK_PUBLISHER_<UPPERCASE_SLUG>`
  on intake to the lowercase SHA-256 hex digest of its text.
  `feedbackToken` is the dedicated feedback-only reader key pinned to the
  inbox and destination. `privatePem` is the active P-256 publisher key and
  `keyId` is its public pin name. `topic` and `signalKey` follow the
  [relay protocol](background-updates.md).
* `PUBLISHER_EVIDENCE` (8 MiB maximum) follows [Evidence](../intake/publisher/milestones.ts).
  The trusted release evidence producer supplies the complete `main`,
  `consistent` and `changes` output of Xenon's `node scripts/distribution.mjs fixes`
  on fresh origin/main and reconciled releases. Bind this snapshot to `appSlug`
  and `observedAt` (Unix milliseconds when verified). Never re-date stale data.
  Add private `links` from verified delivery records, each with a destination
  ticket UUID `targetId`, numeric `pr`, exact merge SHA `commit` and public
  release note `anchor`. Keep links off the public site. An empty array allows
  ordinary progress without fix claims. Neither upstream alone binds these
  identities. Never infer a mapping from a title, ticket status or note text.

The job accepts only the pinned inbox and exact report identity. Missing,
cleared, withdrawn or inaccessible outcomes return to accepted. Only promotion
and confirmed duplication can advance to work or a fix. A completed target
needs a unique present merge. Each channel also needs one active verified
build, a publication date, version, build number, SHA and matching hosted
anchor. Reopening, reassignment, reverts and withdrawn builds supersede the
previous observation. An older lifecycle revision, transient error or stale
evidence aborts the batch. Access loss clears current claims on reconciliation.
The public feed fails closed when the last snapshot expires.

## Snapshot and retention

Only expose GET `/v1/apps/{appSlug}/updates` and its common continuation
`/v1/apps/{appSlug}/updates/{generation}-{page}` for feed reads. Keep POST
`/v1/publisher/{appSlug}/{scan,commit,signalled}` private. All readers fetch
the same pages, with no query, authorization, cookies or receipt identifiers.
Reject credential-bearing requests at the edge before cache lookup. Allow
public caching for at most 60 seconds with mandatory revalidation. Never
serve stale responses. A mixed generation or HTTP 409 means discard the
partial result and restart from the first page on the next refresh.

One app supports 128 active receipts. Additional submissions still deliver
with `withoutFollow`. Drain any larger existing population before enabling
the worker. Each pass reads at most 128 outcomes (2 KiB each) with a shared
120-second network deadline. A commit checks the complete active, acknowledged
set, receipt identities and generation in one transaction. Re-encrypt and
shuffle every slot on each new generation. The pending signal is durable.
Only the topic and generation go to the relay, which coalesces wakes. A
repeated generation after a lost response is safe. Refreshes alone need no wake.

The receipt row holds the last four observations, lifecycle revision and
one padded envelope. No target or build SHA enters the history. Revocation
deletes the row and expiry excludes it immediately at origin. The ordinary
receipt sweep removes expired rows. No old snapshot archive exists.
Cached ciphertext can survive removal for the cache lifetime and copies
already downloaded cannot be recalled. Ciphertexts expire at the earlier of
receipt expiry and one hour after evidence verification. Audience size,
update timing and network addresses can still reveal activity.

Call `feedbackFeed()` once and reuse its result with each local
`updateReader(requestId:after:)`. Call `match(_:publishers:now:)` off the main
actor with independently provisioned pins. Persist a match and its revision
atomically, replacing the prior window. The final event is authoritative.
Ignore nil matches and discard replies for forgotten reports. Never use the
unauthenticated page generation alone to advance a cursor. The default
transport bounds each page to 72 KiB, at most eight pages of 16 envelopes.
Each local reader attempts at most 128 opens. Custom transports must enforce
the same byte, redirect and credential restrictions.

The [v1 envelope](../README.md#update-envelope-v1) carries the generation as
its authenticated revision. ASCII spaces pad the message to 3056 bytes before
sealing. The payload is UTF-8 JSON with `expiresAt` in Unix milliseconds and
ordered `events` matching [FeedbackMilestone](../swift/Sources/FeedbackIntakeClient/FeedbackFeed.swift).
The [synthetic fixture](../intake/tests/feed-v1.json) contains disposable keys
and a third-generation snapshot after a same-version beta rebuild.

Distribute the next pin before rotating the key and key ID together. Retain
the old pin through snapshot expiry. Never rewind the generation counter.
Stop the job and remove its publisher token to disable writes. Disable
following to stop origin reads and new enrollment. Keep revocation available.
