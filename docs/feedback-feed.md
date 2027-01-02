# Private feedback milestones

Run one publisher service per app from the bridge image with the command
`node publisher/main.ts` (from source, `node intake/publisher/main.ts`). It
reconciles once at start and again on each signed trigger: build evidence,
scan, commit and signal. Each service that changes the feed's inputs sends a
trigger, so no schedule is needed.

* Configure the GitHub repository webhook to send `push`, `release` and
  `workflow_run` to `POST /v1/triggers/github`. The service verifies
  `X-Hub-Signature-256` and acknowledges `ping` without a run. Every other
  verified GitHub event triggers reconciliation.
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
same backoff until they are mapped.

The `PORT` environment variable sets the listening port (default `8080`).
`GET /healthz` returns HTTP 200 with the text `ok` as a liveness check.
`GET /metrics` exposes only the last success and failure times and a failure count.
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
  on intake to the SHA-256 hex digest of its text. Replace hyphens in the
  uppercase slug with underscores. If two apps with following enabled map
  to the same variable, intake refuses publication for both.
  `feedbackToken` is the dedicated feedback-only reader key pinned to the
  inbox and destination. `privatePem` is the active P-256 publisher key and
  `keyId` is its public pin name. Optional `previousKeys` maps retired key IDs to
  their public points (base64 of the 65-byte uncompressed point), so a depth
  signed before a [rotation](#signed-depth) stays valid. `topic` and `signalKey` follow the
  [relay protocol](background-updates.md). `githubSecret` and `kanvilSecret`
  (at least 32 characters each) are the two webhook secrets. `evidence` is the
  HTTPS or `127.0.0.1` URL the service POSTs to for each run's evidence.
* The evidence response (8 MiB maximum) follows [Evidence](../intake/publisher/milestones.ts).
  The trusted release evidence producer supplies the complete `main`,
  `consistent` and `changes` output of Xenon's `node scripts/distribution.mjs fixes`
  on fresh origin/main and reconciled releases. Bind this snapshot to `appSlug`
  and `observedAt` (Unix milliseconds when verified). Never re-date stale data.
  Add private `links` from verified delivery records, each with a destination
  ticket UUID `targetId`, numeric `pr`, exact merge SHA `commit`, changelog
  `fragment` file name such as `XEN-123.json` and public release note `anchor`,
  which is `null` when that fragment skipped its note. Each `changes` record
  names its own `fragment`. Keep links off the public site. An empty array allows
  ordinary progress without fix claims. Add private `finished`, the target IDs
  whose tickets were done without an app change. Neither upstream alone binds
  these identities. Never infer a mapping or a finished target from a title,
  ticket status or note text. A link without `fragment` is matched by its
  `anchor`, and evidence without `finished` resolves nothing.

The job accepts only the pinned inbox and exact report identity. Missing,
cleared, withdrawn or inaccessible outcomes return to accepted. Only promotion
and confirmed duplication can advance to work or a fix. A completed target
needs one unique merge, whose `changes` hold one record per changelog fragment;
the link's `fragment` picks the target's own. That record is `present` and holds
the link's `anchor`, or is `skipped` with no anchors when the link's is `null`.
Each channel also needs one active verified build with a publication date,
version, build number and SHA. For a present change, the build and the hosted
page must also list the link's anchor.

A release omits `note` when there is none to point at: the change skipped its
note, or its build lists no anchors at all because it was published before notes
carried them. The second needs a link with a `fragment`. A build that lists other
anchors but not the link's own proves nothing.

A completed target in `finished` with no link becomes `resolved`, with no
channels and no reason. Any link rules that out, even one that proves no
release. A completed target with neither keeps its ticket stage. Clients that
predate `resolved` and releases without a note ignore a snapshot holding either
and keep the last status they showed.

Reopening, reassignment, reverts and withdrawn builds
supersede the previous observation. An older lifecycle revision, transient
error or stale evidence aborts the batch. Access loss clears current claims on
reconciliation; withdrawal and access loss reach the publisher as Kanvil
triggers. An entry stays valid until its receipt [expires](#receipt-expiry) or a
newer generation replaces it.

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
population never shrinks it. The publisher applies the same rule to the
receipts it scans and grows the feed no deeper than they justify.

### Signed depth

A depth far above what the population justifies would make a bucket prefix name
its receipt. Intake holds no publisher key, so the publisher vouches for the
depth and readers check it before they derive a prefix. The signature is ECDSA
over P-256 and SHA-256 with the publisher key readers already pin, as the
64-byte `r || s` in standard padded Base64. The exact ASCII bytes signed are

```text
feedback-depth/v1:<appSlug>:<generation>:<depth>
```

with no whitespace or final newline. `generation` is the feed generation of the
commit that carried the signature, and both numbers are plain decimal. The same
key authenticates envelopes through HPKE, whose input starts with
`feedback-update/v1`, so neither use can stand in for the other. The `depth`
vector in the [synthetic fixture](../intake/tests/feed-v1.json) comes from the
TypeScript publisher.

The publisher counts the distinct receipts whose bucket key falls in the bucket
they were scanned from, including those still waiting for the bridge. It signs
a depth only if the growth rule gives that depth for that count, or if it
already signed that depth for this feed. It checks the earlier signature itself,
under its current key or one in `previousKeys`. When it cannot sign, it logs
`Feedback depth not signed; too few receipts justify it` and keeps publishing,
so readers that check no signature still get updates.

The first commit at a new depth carries its signature, so readers never see a
new depth unsigned. An unchanged depth keeps its signature. A feed whose depth
is unsigned, or signed under a retired key, gets one commit for it on the next
run, with no wake.

An intake that invents receipts can still raise the count. To get a depth signed
that way it needs more than 16 distinct made-up receipts per bucket on average.

**Deprecation window.** `depth` keeps its meaning and the other fields are
additions, so a client released before signed depths still gets updates. Such a
client is supported until 2027-07-01. After that date the service may stop
serving readers that ignore the signature. No feature turns off on that date by
itself.

### Reading a bucket

* GET `/v1/apps/{appSlug}/buckets` answers
  `{"depth": n, "generation": g, "keyId": "<id>", "signature": "<base64>"}`, the
  depth readers fetch at and its [signature](#signed-depth). It answers
  `{"depth": n}` alone while the publisher has not signed that depth.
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
bucket's receipts and its depth as `depth`. Scan `{"bucket": ""}` first: unless
the feed stays at depth 0, it returns no receipts and the target depth, the
deepest one to commit at. It also returns `readerDepth`, the depth readers fetch
at now, and its `signedDepth`. A bucket can be scanned and committed at
`readerDepth`, the target or any depth between them. At any other depth a scan
returns no receipts.
POST `commit` with the same `bucket`, the bucket's complete acknowledged set as
`entries` and 64 fresh `dummies` (see `dummyFeedbackUpdate`), all under one
`keyId`. An optional `depthSignature` (`keyId` and `signature`) vouches for the
bucket's depth at the commit's generation. Each commit is its own transaction,
rewrites only that bucket and takes the next feed generation. The first
commit at a deeper depth moves readers to it; commit every bucket at that
depth before signalling. A bucket scan answers `committed: false` until then.

Each run, the publisher scans every bucket at the depth, reads the outcomes
that changed (see below), and commits only the buckets whose receipts changed,
need resealing under a new key or with a new expiry, or are not yet committed at
the depth, empty ones included. It commits one unchanged bucket when only the
depth's signature is missing. Deploy intake before the publisher: an older intake
refuses a commit that carries a signature. A commit with `changes` marks its bucket alerted
at the commit's generation, and a scan of that bucket answers `alert: true` until
POST `signalled` carries that generation or a later one.

### Guarantee and residual risks

Each single operator learns no more than one feed shared by every reader would
reveal, plus which bucket a token or network address reads. Even if intake, publisher and relay all
collude, a token maps to about 32 receipts, not one report. Residual risks:
enrollment timing, network-address correlation on fetch (a CDN or Oblivious
HTTP would help), sybil dilution (bounded by App Attest), intersection over
time (let leases lapse rather than unsubscribing at once), and the public
timing of bucket changes.

## Snapshot and retention

Only expose the bucket routes above for feed reads. Keep POST
`/v1/publisher/{appSlug}/{scan,commit,signalled,cursor}` private. All readers fetch
the same pages, with no query, authorization, cookies or receipt identifiers.
Reject credential-bearing requests at the edge before cache lookup. Allow
public caching for at most 60 seconds with mandatory revalidation. Never
serve stale responses.

Admission has no receipt cap.
Each pass first lists the reports whose outcome changed since the saved
Kanvil cursor (`list_feedback_outcomes`, pages of 500). It reads
`get_feedback_outcome` (2 KiB each, eight at a time) only for followed
reports that are listed with a new revision or whose receipt state keeps no
outcome; every other receipt reconciles against the outcome its state kept.
A scan returns the cursor as `cursor`; after every commit of the run lands,
POST `cursor` with the final `generation` saves it, and intake drops it if a
commit came in between. A run without a cursor reads every followed outcome,
then saves the cursor its list returned. A 401 from either Kanvil route stops
the run and preserves receipt history and the cursor. A 403 or 404 for one
report still means its outcome is unavailable. Other list failures, including
a 410 (a cursor from another route) or more than 200 pages, trigger a full
read and clear the cursor so the next run starts over.

Each Intake, Kanvil and Relay request in `publish()` has its own 30-second
deadline. If any bucket's depth or generation
differs from the initial scan, the run stops before publishing or signalling.
Commit requests can carry up to 2.5 MiB. A commit checks its bucket's complete
active, acknowledged set, receipt identities and generation in one transaction.

An alerted bucket stays pending in intake until a signal for it succeeds, so a
failed run's wakes go out with the next run. After a run's commits the
publisher sends v2 signals naming every pending bucket, sorted, at most 512 to
a signal. Chunk `i` signals generation × 32768 + `i` (2^24 buckets make at
most 32768 chunks), so a retry at the same generation repeats the chunks the
relay already took, which answer 409, and sends the rest. Then it POSTs
`signalled` with the run's generation. No signal wakes every device. An alert
still pending when the depth grows goes with its bucket; those devices see
the change on their next foreground refresh. A repeated generation after a
lost response is safe. Only a newly reached
`ticketCreated`, `confirmedExisting`, `inProgress`, `closedWithoutFix`,
`resolved` or `available` milestone wakes devices. For an already available fix,
only a newly added channel triggers another event and wake. A rebuild or
note correction updates the last event in place. `closedWithoutFix` always carries its
reason; a target cancelled after promotion closes with `no_action`. `fixReady`
stays in the feed without a wake, so fix alerts wait until an update is
available. Other changes reach devices on their next refresh.

### Receipt expiry

A receipt does not expire while its report is open. `closedWithoutFix` and
`resolved` are final, and so is `available` once its `channels` include every
live channel: the receipt expires 90 days after the evidence that first showed
the current one as final. The same evidence again, or a new build of the same
fix, keeps that time. Another final status starts the 90 days again, and a report
that reopens before they end stops expiring.

A channel is live when any change in the evidence has an `available` build on it.
The service does not know which channel a device uses, so a fix that is only on
TestFlight does not expire while the App Store is live without it. A channel that
goes live without the fix stops a running 90 days, and they start again when it
has the fix.

The publisher decides this on each run and sends it as each entry's `validUntil`.
The commit stores that value as the receipt's `expiresAt` in the transaction that
stores the envelope sealed with it, so the receipt, the envelope and the sweep
agree. An open receipt holds 9007199254740991, the largest safe integer, so
`expiresAt` stays a number for every reader. A new expiry alone reseals the entry
and wakes nobody.

A receipt from when all receipts expired 90 days after admission takes this rule
on the first run. If its report is already final, its 90 days start at that run.
Deploy intake before the publisher: an older intake refuses a commit that extends
a receipt.

Open receipts count toward the depth for as long as they live, so buckets stay at
about 32 receipts, well below the 256 a read stops at.

### Stored data

On the server, `feedbackFollows.bucketPublication.state` holds the last four
observations, the lifecycle revision and the time the report reached its
current final status, if any. It also caches the last reconciled Kanvil
`Outcome`, including `targetId` when present. This lets the publisher match
new release evidence to an unchanged outcome without fetching it again when
the cursor shows no change. If the outcome is too large to cache, the next
run fetches it again.

The publisher seals `expiresAt`, `events` and an optional Xenon
[Contributor grant](#xenon-contributor-grants) in the padded envelope. Each event contains `stage`, optional `reason` and
`channels`. No target ID or build SHA enters the sealed payload.

Revocation deletes the row and expiry excludes it immediately at origin. The ordinary
receipt sweep removes expired rows. No old snapshot archive exists.
Cached ciphertext can survive removal for the cache lifetime and copies
already downloaded cannot be recalled. Ciphertexts expire with their receipt. Audience size,
update timing and network addresses can still reveal activity.

Load each local `updateReader(requestId:after:)`, call
`feedbackBuckets(for:publishers:previous:)` once per refresh with all of them and
the independently provisioned pins, and keep its result to pass as `previous`
next time: the depth and every unchanged bucket then revalidate with
`If-None-Match`, and only the readers' own buckets are fetched. It throws
`FeedbackRefusal.invalid` before any bucket request when no pinned key signed the
depth for this app, or when the signature's generation is older than that of
`previous`. Keep using `previous` then. Without a `previous` it accepts any depth
the publisher signed for the app; an older one is shallower, so it names fewer
receipts, not more. `bucketPrefix(depth:)` on a reader with the result's `depth`
gives the prefix to register with the relay; register again when the depth
grows. A bucket answering 409 is left out until the next refresh. Call
`match(_:publishers:now:)` with the result and the same pins off the main actor. A match takes the envelope's authenticated
revision, the generation its bucket was committed at. Persist a match and its
revision atomically, replacing the prior window. The final event is
authoritative. Ignore nil matches and discard replies for forgotten reports.
Never use an unauthenticated generation alone to advance a cursor. The
default transport bounds each response to 1070 KiB, enough for a bucket page
of 256 envelopes (see "Reading a bucket"). Each local reader attempts at most 256 opens. Custom transports must
enforce the same byte, redirect and credential restrictions.

The [v1 envelope](../README.md#update-envelope-v1) carries its bucket commit's
generation as its authenticated revision. ASCII spaces pad the message to 3056 bytes before
sealing. The payload is UTF-8 JSON with `expiresAt` in Unix milliseconds and
ordered `events` matching [FeedbackMilestone](../swift/Sources/FeedbackIntakeClient/FeedbackFeed.swift).
The [synthetic fixture](../intake/tests/feed-v1.json) contains disposable keys,
their 24-bit bucket prefixes and a third-generation snapshot: `resolved`, then
a release without a note, then a rebuild with one.

Distribute the next pin before rotating the key and key ID together. Retain
the old pin until every receipt sealed under it has expired or been resealed, and
the depth is signed under the new key. Put the old public point in `previousKeys`
when you rotate: a feed that has lost receipts since its depth grew cannot be
signed again without it. Leave out a key that was compromised. Never rewind the generation counter.
Stop the service and remove its publisher token to disable writes. Disable
following to stop origin reads and new enrollment. Keep revocation available.

## Xenon Contributor grants

An available update alone never proves credit. Only the Xenon publisher can
issue a grant. Intake's private scan supplies `submittedAt` in Unix milliseconds
from the follow's Convex `_creationTime`. Admission creates the report and follow
in one transaction. The timestamp survives report cleanup and ignores the
client's `issuedAt`. Only live, acknowledged follows enter the scan. The commit
rechecks that set, including expiry and revocation.

A promoted or confirmed duplicate report needs a done target, a unique verified
fix as above and no conflicting `finished` record. Each private change may
include `landedAt`, the UTC ISO instant from the first-parent commit's committer
time. All fragments of that merge must agree. Submission must strictly precede
landing. Only verified channels whose available build was published at or
after landing and by observation qualify. Missing or contradictory evidence
earns nothing. Never substitute the ticket date, author date or first observation.

Reconciliation repeats this decision for every active receipt, even when the
outcome cursor has not moved. Earlier reports with surviving evidence qualify
on the next run. No expired receipt or missing history is reconstructed.
The private state keeps a signer identity and channel marker. A changed
marker reseals the bucket without adding events, resetting expiry or triggering
a wake. Unchanged inputs produce no extra commit. A correction or lost signer
removes the grant from the next snapshot. It cannot recall proof already saved.

### Wire format and verification

The optional top-level `contributor` string is inside the authenticated v1
payload. The exact ASCII bytes signed by Ed25519 are

```text
feedback-reward/v1:xenon:contributor:<keyId>:<subject>:<channels>
```

Append a colon and the standard padded Base64 signature (64 bytes before
encoding). No whitespace or final newline. The key ID has 1–32 ASCII letters,
digits, underscores or hyphens. The subject is standard padded Base64 of
SHA-256 over UTF-8 `feedback-contributor/v1`, one LF byte and the receipt's
65-byte uncompressed public point. Channels are exactly `testflight`, `store`
or `testflight,store`. The award carries no report, target, build, account,
contact or device identifier. Deduplicate by subject across reseals, channel
additions and pin rotations. Never log, display, export or accept pasted proof.
There is no redemption route.

Call `matchAsync(_:publishers:contributorPins:now:)` or its synchronous overload
with separately provisioned raw 32-byte Ed25519 public keys by ID. The reader
requires a fresh authenticated Xenon snapshot, a matching local receipt subject
and signed channels present on its current available event. A missing, invalid
or unknown grant leaves the ordinary events usable. Existing readers ignore
the extra field. Check the installation channel and that the report is still
followed after suspension before saving proof and advancing the revision.
Use `FeedbackContributorGrant(restoring:pins:)` only to reverify proof already
imported into trusted storage. Restoration needs no receipt or network access.

### Synthetic verification and later rollout

Run `pnpm --filter @maudecode/feedback-intake exec vitest run tests/publisher-worker.test.ts -t Contributor`
and `swift test --filter testContributor`. The publisher tests generate disposable
Ed25519 pairs in memory. The `reward` vector in [feed-v1.json](../intake/tests/feed-v1.json)
is a TypeScript publisher envelope for the first synthetic receipt, with both
release channels and public pins only. Its signing key was discarded.

For a separately approved rollout, first deploy the private intake scan and
verify the evidence producer preserves `landedAt`. Ship the verifier and pins
before enabling signing. Provision a dedicated Ed25519 pair outside the
repository. Mount the optional `contributor` object with a new `keyId` and
PKCS#8 PEM `privatePem` only in Xenon's publisher config. Keep it separate
from the publisher's P-256 key. Reload the publisher and verify a controlled
early and late report, ordinary status, unchanged padding and no extra wake.
Absence, a wrong key type or unreadable PEM disables issuance. To roll back,
remove that object and reload. For rotation, ship the next public pin first,
then switch both signing fields together. Retain trusted previous public pins
for durable awards beyond feed expiry. Remove a compromised pin explicitly
and treat its proofs as untrusted.
