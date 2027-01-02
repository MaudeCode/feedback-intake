<img src="assets/icon.svg" alt="Feedback Intake icon" width="84" />

# feedback-intake

Centralized user feedback infrastructure for MaudeCode and kil.dev iOS and web applications:

- **`intake/`** — Multi-app Convex Cloud backend gated by Apple App Attest for verified iOS submissions (attachments + MetricKit diagnostics) and rate-limited unverified submissions for static web support forms.
- **`bridge/`** — Outbound-only multi-source Kanvil intake bridge and isolated no-egress media sanitizer (`sharp` + `ffmpeg`) packaged as `ghcr.io/maudecode/feedback-bridge`. Watches multiple Convex queues (shared multi-app intake plus legacy relays such as Talaria Relay) and creates quarantined tickets in cluster-internal Kanvil Inbox projects.
- **`relay/`** — [Standalone APNs background update relay](docs/background-updates.md) packaged as `ghcr.io/maudecode/feedback-relay`. Sends generic wakes for signed changes to the feed buckets each device follows.
- **`swift/` (`Package.swift`)** — Reusable Swift 6 `FeedbackIntakeClient` SwiftPM library covering Apple App Attest registration, [one-time report tokens](docs/one-time-tokens.md), idempotent report submission and retry, EXIF-free image preparation, attachment upload, and allowlisted MetricKit crash/hang collection.

## Setup

```sh
pnpm install --frozen-lockfile
git config core.hooksPath .githooks
```

## Deploying intake address limits

Leave `INTAKE_CLIENT_ADDRESS_SOURCE` unset in production until you verify the proxy chain.
Choosing a proxy address or a missing header can make **all new installs of an app
share one 10-challenge-per-hour budget**. Further registrations then receive HTTP 429.
Unverified feedback allows five reports per address per app per hour.

On a development Convex deployment behind the same proxies, compare the address
headers received from two networks with known, distinct public addresses. Repeat
with forged forwarding headers. Select a source only if it matches the real caller
on both networks and the supplied values cannot change it. Record only the header
name, position and result. Never log addresses. If none qualifies, leave it unset.

- `cf-connecting-ip` uses only `CF-Connecting-IP`.
- `x-forwarded-for-first` and `x-forwarded-for-last` use only the first or last
  nonempty entry in `X-Forwarded-For`, respectively.
- With a selected source, missing or empty values share the `unknown` budget.
  Unset or unrecognized settings preserve the existing order of `CF-Connecting-IP`,
  the first `X-Forwarded-For` entry, then `X-Real-IP`. Missing addresses skip the
  address limit. App-wide limits still apply.

Set a private random `RATE_LIMIT_IP_PEPPER` in Convex for HMAC-SHA256 address keys.
It defaults to `FEEDBACK_OPERATOR_TOKEN_SHA256`. Changing the effective key starts
fresh address budgets. Without either key, challenges and feedback still work for
configured apps, but known addresses have no address budget and operator access
remains disabled. Attested submissions omit the address digest entirely.

## App Attest environments

Registration and signed feedback accept production keys by default, including TestFlight and App Store builds. Send the 32-byte key ID exactly as Apple returns it, in standard padded base64.

For development builds, set `"allowDevelopmentAttest": true` on the individual app in `INTAKE_APPS_JSON`, or set `APP_ATTEST_ALLOW_DEVELOPMENT=1` for an entire development deployment. Removing both opt-ins also disables assertions from previously registered development keys.

## One-time report tokens

A client with a token issuer sends each verified report with a one-time token instead of its App Attest key ID, so
the intake cannot link two reports from one install. Set `FEEDBACK_TOKEN_ISSUER_KEYS_<APP>` on the deployment to
enable it for an app. Older clients can keep sending their key ID until 1 July 2027. See
[One-time report tokens](docs/one-time-tokens.md) for the protocol, limits and key rotation.

## Anonymous verified reports

An app entry in `INTAKE_APPS_JSON` can set `"anonymousVerifiedReports": true`. For that app, App Attest verified iOS reports keep no installation or App Attest identifier:

- `installId` is optional. When a legacy client still sends it, the intake drops it before fingerprinting and storage, and stores neither an install hash nor the attestation key ID on the report. Key registration, assertion counters and rate limits keep their own tables.
- `/v1/feedback/pending` exports these reports without `installId`, including reports queued before the flag was set, and the bridge then leaves out the `Install SHA-256` ticket row. Retries of reports stored before the flag still deduplicate.
- Unverified (web) reports and every other app still require `installId`.

Roll out in this order: deploy the intake with the flag set and the bridge, then ship an app build whose `FeedbackSubmissionPayload` omits `installId`.

## TestFlight feedback intake

Enrolled apps can route App Store Connect TestFlight screenshot and crash feedback through `/v1/apps/<appSlug>/testflight` into their mapped Kanvil Inbox and clear verified Apple submissions automatically. See [docs/testflight.md](docs/testflight.md) for per-app onboarding, secret references, smoke checks, delivery health, and rollback.

## Private native receipts

Following is off by default. Roll out the intake and bridge together before enabling
`"allowFollowing": true` for an app with Apple identities in `INTAKE_APPS_JSON`.
Only an explicit `FeedbackClient.deliverFollowing` call for an attested iOS report
requests a receipt. The ordinary delivery API, web and TestFlight flows stay separate.
The eight-character reference is for display only.

Persist the original typed draft and request UUID until confirmation. Retry that same
draft after a lost response or partial upload. Use the default fresh UUID when editing.
The client rejects a changed draft under a pending UUID. It checks the feedback
OPTIONS response for `X-Feedback-Follow: 1` and pins that decision before POST.
A legacy server receives the original format and confirmation says `unsupported`.
An explicit decline yields `withoutFollow`. Only `accepted` enables updates.
Keep the request UUID for later reading and revocation. The default store uses
non-migrating, unlocked-device Keychain items. Custom stores must provide the same
protection and atomic insertion. Custom transports must enforce HTTPS and reject redirects.

Each signed body includes a v1 follow request with a fresh uncompressed P-256 point,
issue time in Unix milliseconds and SHA-256 of an independent random 32-byte secret's
unpadded base64url text. The point and digest also use unpadded base64url. First
admission allows a day of delay and five minutes of clock skew. A matching receipt
can recover an earlier acceptance even after the delivered report is gone.
The receipt stores the app, request and report IDs, submission digest, public point,
revocation verifier and expiry. The operator acknowledgement adds the exact Inbox
project and ticket IDs. The bridge sees only a request for that identity.
Report, file and diagnostic retention stays unchanged. Undelivered receipts are
discarded with abandoned reports. Any other receipt lives as long as its report is
open. It expires 90 days after the report reaches a final status, which for a fix means
it is on every channel the app is live on. It stops expiring if the report reopens or a
channel goes live without the fix before then. Expiry stops sealing immediately and the
regular sweep purges rows. Revoking a receipt deletes it at once, whatever its age.

Call `revokeFollow(requestId:)` to send the secret only in the HTTPS JSON body at
`POST /v1/apps/{appId}/follow/revoke`. Intake hashes it before the database mutation,
deletes the matching row and gives the same acknowledgement on repeat.
Retry an unconfirmed revocation before dropping the local key. Do not log request
bodies, receipts or keys.

### Update envelope v1

Use RFC 9180 Auth mode with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM.
Use a fresh encapsulation per envelope, empty AAD and UTF-8 info
`feedback-update/v1\n{appId}\n{keyId}` with LF separators. The envelope contains
`version`, `keyId`, `enc` and `ciphertext`. The encrypted JSON contains a positive
UInt32 `revision` and a `payload` of at most 4096 bytes. Binary envelope and payload
fields use padded standard base64. Readers bound the entire envelope to 8192 bytes.
Provision trusted uncompressed publisher points independently. Distribute the next pin
before switching the sender key, then retire the old pin after the overlap.
Use `updateReader(requestId:after:)` with the last applied revision. Persist the
advanced revision with the accepted payload across launches and key rotations.
Publishers must reread the live receipt and compare the previous revision atomically
at publication. Discard work on deletion, expiry or a concurrent revision change.

[The synthetic v1 vector](intake/tests/update-v1.json) is reproduced by the server
test and opened by the Swift test. Its deterministic test keys must never be used
for real reports.

See [Private feedback milestones](docs/feedback-feed.md) for publication, anonymous reads, rotation and retention.
