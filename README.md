# feedback-intake

Centralized user feedback infrastructure for MaudeCode and kil.dev iOS and web applications:

- **`intake/`** — Multi-app Convex Cloud backend gated by Apple App Attest for verified iOS submissions (attachments + MetricKit diagnostics) and rate-limited unverified submissions for static web support forms.
- **`bridge/`** — Outbound-only multi-source Kanvil intake bridge and isolated no-egress media sanitizer (`sharp` + `ffmpeg`) packaged as `ghcr.io/maudecode/feedback-bridge`. Watches multiple Convex queues (shared multi-app intake plus legacy relays such as Talaria Relay) and creates quarantined tickets in cluster-internal Kanvil Inbox projects.
- **`relay/`** — [Standalone APNs background update relay](docs/background-updates.md) packaged as `ghcr.io/maudecode/feedback-relay`. Sends generic wakes for signed app-wide feed updates.
- **`swift/` (`Package.swift`)** — Reusable Swift 6 `FeedbackIntakeClient` SwiftPM library covering Apple App Attest registration and assertion, idempotent report submission and retry, EXIF-free image preparation, attachment upload, and allowlisted MetricKit crash/hang collection.

## Setup

```sh
pnpm install --frozen-lockfile
git config core.hooksPath .githooks
```

## Anonymous verified reports

An app entry in `INTAKE_APPS_JSON` can set `"anonymousVerifiedReports": true`. For that app, App Attest verified iOS reports keep no installation or App Attest identifier:

- `installId` is optional. When a legacy client still sends it, the intake drops it before fingerprinting and storage, and stores neither an install hash nor the attestation key ID on the report. Key registration, assertion counters and rate limits keep their own tables.
- `/v1/feedback/pending` exports these reports without `installId`, including reports queued before the flag was set, and the bridge then leaves out the `Install SHA-256` ticket row. Retries of reports stored before the flag still deduplicate.
- Unverified (web) reports and every other app still require `installId`.

Roll out in this order: deploy the intake with the flag set and the bridge, then ship an app build whose `FeedbackSubmissionPayload` omits `installId`.

## TestFlight feedback intake

Enrolled apps can route App Store Connect TestFlight screenshot and crash feedback through `/v1/apps/<appSlug>/testflight` into their mapped Kanvil Inbox and clear verified Apple submissions automatically. See [docs/testflight.md](docs/testflight.md) for per-app onboarding, secret references, smoke checks, delivery health, and rollback.
