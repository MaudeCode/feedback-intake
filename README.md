# feedback-intake

Centralized user feedback infrastructure for MaudeCode and kil.dev iOS and web applications:

- **`intake/`** — Multi-app Convex Cloud backend gated by Apple App Attest for verified iOS submissions (attachments + MetricKit diagnostics) and rate-limited unverified submissions for static web support forms.
- **`bridge/`** — Outbound-only multi-source Kanvil intake bridge and isolated no-egress media sanitizer (`sharp` + `ffmpeg`) packaged as `ghcr.io/maudecode/feedback-bridge`. Watches multiple Convex queues (shared multi-app intake plus legacy relays such as Talaria Relay) and creates quarantined tickets in cluster-internal Kanvil Inbox projects.
- **`swift/` (`Package.swift`)** — Reusable Swift 6 `FeedbackIntakeClient` SwiftPM library covering Apple App Attest registration and assertion, idempotent report submission and retry, EXIF-free image preparation, attachment upload, and allowlisted MetricKit crash/hang collection.

## Setup

```sh
pnpm install --frozen-lockfile
git config core.hooksPath .githooks
```
