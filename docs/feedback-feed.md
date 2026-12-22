# Private feedback milestones

Run one publisher service per app from the bridge image with the command
`node publisher/main.ts` (from source, `node intake/publisher/main.ts`). It
reconciles once at start and again on each signed trigger: build evidence,
scan, commit and signal. Each service that changes the feed's inputs sends a
trigger, so no schedule is needed.

* `POST /v1/triggers/github` takes a repository webhook signed with
  `X-Hub-Signature-256` (`push`, `release` and `workflow_run`; `ping` is
  acknowledged without a run).
* `POST /v1/triggers/kanvil` takes a Kanvil project-destination webhook signed
  with `Kanvil-Signature` over `Kanvil-Timestamp`, within five minutes of that
  timestamp.

A verified trigger answers 202 before the run, since GitHub abandons a delivery
after ten seconds and never redelivers on its own. A bad signature answers 401.
Payloads are never read: every run rebuilds all inputs, so a replayed or
reordered event cannot move the feed backwards. Runs never overlap. Triggers
during a run share one queued rerun. A failed run logs a fixed diagnostic and
retries itself with backoff from one minute to one hour. A run that finds
follows still waiting for the bridge's inbox acknowledgement reruns on the
same backoff until they are mapped. `GET /metrics`
exposes only the last success and failure times and a failure count.
No registration API or persistent volume is needed.

## Trust boundaries

Enable following only on an app with an exact bridge inbox mapping. Give the
service a separate service account and a read-only filesystem. Limit outbound
HTTPS to the app's private intake publisher routes, the Kanvil feedback outcome
route and the relay signal route. Expose only the GitHub trigger path
publicly; GitHub payloads are public repository data. Keep the Kanvil trigger
and metrics private. Keep all mounts out of the bridge, sanitizer and
relay workloads. Never grant the publisher general ticket access, bridge
operator access, a deployment key, APNs credentials or subscription storage.
Disable request and header capture, IP logging, tracing, debugging and crash
dumps across the entire path. Monitor the aggregate metrics only. A request path at the restricted upstream contains a private report UUID.

Mount a read-only JSON file and set `PUBLISHER_CONFIG` to its path. Restart
the service to apply a change.

* `PUBLISHER_CONFIG` (16 KiB maximum) follows [Config](../intake/publisher/worker.ts).
  Supply `appSlug`, the pinned inbox project UUID `inboxId`, and bare HTTPS
  origins `intake`, `kanvil` and `relay`. Use a random 32-byte per-app
  `publisherToken` encoded as hex. Set `FEEDBACK_PUBLISHER_<UPPERCASE_SLUG>`
  on intake to the lowercase SHA-256 hex digest of its text.
  `feedbackToken` is the dedicated feedback-only reader key pinned to the
  inbox and destination. `privatePem` is the active P-256 publisher key and
  `keyId` is its public pin name. `topic` and `signalKey` follow the
  [relay protocol](background-updates.md). `githubSecret` and `kanvilSecret`
  (at least 32 characters each) are the two webhook secrets. `evidence` is the
  HTTPS or `127.0.0.1` URL the service POSTs to for each run's evidence.
* The evidence response (8 MiB maximum) follows [Evidence](../intake/publisher/milestones.ts).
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
evidence aborts the batch. Access loss clears current claims on reconciliation;
withdrawal and access loss reach the publisher as Kanvil triggers. An entry
stays valid until its receipt expires or a newer generation replaces it.

## Buckets

### Bucket prefix

This is the one definition of a bucket; the relay, the publisher and the Swift
client link here. A receipt's **bucket key** is the SHA-256 of its raw public
key: the 65-byte uncompressed P-256 point, base64url-decoded from the receipt's
`publicKey`. A **bucket prefix** is the leading `depth` bits of that digest,
written as `0`/`1` text with the most significant bit first. Depth 0 is the
empty prefix `""`, which holds every receipt. Depth ranges from 0 to 24.

The feed's depth only grows. Intake estimates the active population from the
256 lowest bucket keys and grows the depth to `ceil(log2(n / 32))` once the
mean bucket passes 40 receipts, so a bucket holds about 32. A smaller
population never shrinks it.

### Reading a bucket

* GET `/v1/apps/{appSlug}/buckets` answers `{"depth": n}`, the depth readers
  fetch at.
* GET `/v1/apps/{appSlug}/buckets/p{prefix}` answers
  `{"bucket": "<prefix>", "envelopes": [...]}` with exactly 64 envelopes: the
  bucket's live entries and dummies. At depth 0 the path is `/buckets/p`.

Dummies have a fresh P-256 `enc` and 3072 random ciphertext bytes, so nobody,
including us, can tell them from sealed entries. Envelopes are ordered by
`enc`, which changes on every reseal, so a slot tracks nothing. A revoked or
expired entry is replaced by an unused dummy. Both routes send a strong
`ETag`; repeat it in `If-None-Match` to get 304 while the bucket is unchanged.
HTTP 409 means the prefix is not at the current depth, or the bucket has not
been committed since the depth grew. Refetch the depth
and retry on the next refresh.

A bucket with more than 64 live entries is served without dummies, which
reveals its size. At a mean of 32 that is very rare.

### Publishing a bucket

POST `/v1/publisher/{appSlug}/scan` with `{"bucket": "<prefix>"}` returns that
bucket's receipts and `depth`, the depth to commit at. A prefix at any other
depth returns no receipts; scan `{"bucket": ""}` first to learn the depth.
POST `commit` with the same `bucket`, the bucket's complete acknowledged set as
`entries` and 64 fresh `dummies` (see `dummyFeedbackUpdate`), all under one
`keyId`. Each commit is its own transaction, rewrites only that bucket, takes
the next feed generation and must be at the current target depth. The first
commit at a deeper depth moves readers to it; commit every bucket at that
depth before signalling. A bucket scan answers `committed: false` until then.

Each run, the publisher scans every bucket at the depth, reads the outcomes
that changed (see below), and commits only the buckets whose receipts changed,
need resealing under a new key, or are not yet committed at the depth, empty
ones included. A commit's `wake` names the buckets its `changes` alert; intake
keeps them with the pending signal until `signalled`.

### Guarantee and residual risks

Each single operator learns no more than with the v1 feed, plus which bucket a
token or network address reads. Even if intake, publisher and relay all
collude, a token maps to about 32 receipts, not one report. Residual risks:
enrollment timing, network-address correlation on fetch (a CDN or Oblivious
HTTP would help), sybil dilution (bounded by App Attest), intersection over
time (let leases lapse rather than unsubscribing at once), and the public
timing of bucket changes.

## Snapshot and retention

The v1 whole feed stays for Xenon 1.8.0 builds until the owner retires it.
Only expose GET `/v1/apps/{appSlug}/updates`, its common continuation
`/v1/apps/{appSlug}/updates/{generation}-{page}` and the bucket routes above
for feed reads. Keep POST
`/v1/publisher/{appSlug}/{scan,commit,signalled,cursor}` private. All readers fetch
the same pages, with no query, authorization, cookies or receipt identifiers.
Reject credential-bearing requests at the edge before cache lookup. Allow
public caching for at most 60 seconds with mandatory revalidation. Never
serve stale responses. A mixed generation or HTTP 409 means discard the
partial result and restart from the first page on the next refresh.

Admission has no receipt cap. Bucket entries and the v1 snapshot are stored
apart: a bucket commit never changes a v1 page, whose generation stays the one
its entries were sealed at, as Xenon 1.8.0 requires. While 1.8.0 is supported
the publisher commits both. A scan or commit without `bucket` (the v1 path)
fails above 128 active receipts, so past 128 the v1 snapshot stops updating:
its entries stay until their receipts expire and later followers get none.
Each pass first lists the reports whose outcome changed since the saved
Kanvil cursor (`list_feedback_outcomes`, pages of 500). It reads
`get_feedback_outcome` (2 KiB each, eight at a time) only for followed
reports that are listed with a new revision or whose receipt state keeps no
outcome; every other receipt reconciles against the outcome its state kept.
A scan returns the cursor as `cursor`; after every commit of the run lands,
POST `cursor` with the final `generation` saves it, and intake drops it if a
commit came in between. A run without a cursor reads every followed outcome,
then saves the cursor its list returned. A 410 (a cursor from another route),
any other failed list, or more than 200 pages reads every followed outcome
for that run and clears the cursor, so the next run starts over. All Kanvil
calls share a 120-second network deadline. A commit checks the complete active, acknowledged
set, receipt identities and generation in one transaction. Re-encrypt and
shuffle every v1 slot on each new v1 generation. The pending signal is durable.
After a run's commits the publisher sends one v2 signal with the final
generation and the buckets that alerted, which the relay coalesces. A v1
milestone names its receipt's bucket; every v1 device follows `""`, so it
wakes. A pending signal without named buckets (from before buckets) goes out
as v1 and wakes every device. A repeated generation after a lost response is
safe. Only a newly reached
`ticketCreated`, `confirmedExisting`, `inProgress`, `closedWithoutFix` or
`available` milestone wakes devices. `closedWithoutFix` always carries its
reason; a target cancelled after promotion closes with `no_action`. `fixReady`
stays in the feed without a wake, so fix alerts wait until an update is
available. Other changes reach devices on their next refresh.

The receipt row holds the last four observations, lifecycle revision and
one padded envelope. No target or build SHA enters the history. Revocation
deletes the row and expiry excludes it immediately at origin. The ordinary
receipt sweep removes expired rows. No old snapshot archive exists.
Cached ciphertext can survive removal for the cache lifetime and copies
already downloaded cannot be recalled. Ciphertexts expire with their receipt. Audience size,
update timing and network addresses can still reveal activity.

Load each local `updateReader(requestId:after:)`, call
`feedbackBuckets(for:previous:)` once per refresh with all of them, and keep
its result to pass as `previous` next time: the depth and every unchanged
bucket then revalidate with `If-None-Match`, and only the readers' own buckets
are fetched. `bucketPrefix(depth:)` on a reader with the result's `depth`
gives the prefix to register with the relay; register again when the depth
grows. A bucket answering 409 is left out until the next refresh. Builds that
still read the v1 whole feed call `feedbackFeed()` once instead. Call
`match(_:publishers:now:)` with either result off the main actor with
independently provisioned pins. A bucket match takes the envelope's
authenticated revision, the generation that bucket was committed at; a v1
match also requires it to equal the page generation. Persist a match and its
revision atomically, replacing the prior window. The final event is
authoritative. Ignore nil matches and discard replies for forgotten reports.
Never use an unauthenticated generation alone to advance a cursor. The
default transport bounds each response to 1070 KiB, enough for a bucket page
of 256 envelopes (see "Reading a bucket"); a v1 page must still fit 72 KiB, at most eight pages of 16
envelopes. Each local reader attempts at most 256 opens. Custom transports must
enforce the same byte, redirect and credential restrictions.

The [v1 envelope](../README.md#update-envelope-v1) carries the generation as
its authenticated revision. ASCII spaces pad the message to 3056 bytes before
sealing. The payload is UTF-8 JSON with `expiresAt` in Unix milliseconds and
ordered `events` matching [FeedbackMilestone](../swift/Sources/FeedbackIntakeClient/FeedbackFeed.swift).
The [synthetic fixture](../intake/tests/feed-v1.json) contains disposable keys,
their 24-bit bucket prefixes and a third-generation snapshot after a
same-version beta rebuild.

Distribute the next pin before rotating the key and key ID together. Retain
the old pin until every receipt sealed under it has expired or been resealed. Never rewind the generation counter.
Stop the service and remove its publisher token to disable writes. Disable
following to stop origin reads and new enrollment. Keep revocation available.
