# TestFlight feedback intake runbook

Automatic intake for Apple TestFlight screenshot and crash feedback across enrolled apps. Each enrolled app uses its own App Store Connect webhook pointing at Convex, reuses the existing per-app queue and outbound bridge to its mapped Kanvil Inbox project, verifies the ticket receipt and stored attachments, then deletes the corresponding Apple submission and confirms its absence.

## Architecture

1. **Webhook ingress (`intake/convex/http/public.ts`)** — `POST https://<deployment>.convex.site/v1/apps/<appSlug>/testflight` verifies `x-apple-signature` (`hmacsha256=<hex>`) against the bounded raw body (64 KiB max) using that app's configured webhook secret. Signed `webhookPingCreated` events return `200` with no side effects. Valid `betaFeedbackScreenshotSubmissionCreated` and `betaFeedbackCrashSubmissionCreated` events persist a deduplicated `testflightSubmissions` record before returning `202`.
2. **Async Apple fetch & ownership verification (`intake/convex/testflightActions.ts`)** — Authenticates to App Store Connect API using server-side ES256 JWT credentials, fetches the submission and its related build (`?include=app,preReleaseVersion`), independently confirms both the numeric `appStoreConnectAppId` and `bundleId`, downloads screenshots into Convex storage, or fetches and redacts crash logs (recording confirmed 404/empty absence without mistaking retrieval failures for absence). Tester emails, tester IDs, installation/device identifiers, credentials, and signed asset URLs are never persisted or exported.
3. **Quarantined Kanvil delivery & read-back (`bridge/bridge.ts`)** — The existing outbound bridge pulls pending reports for each app, sanitizes screenshots in the isolated no-egress sanitizer container, creates one quarantined `user-report` ticket per `(appSlug, submissionType, submissionId)` via deterministic `requestId`, uploads screenshots and redacted `testflight-crash-log.txt`, verifies the Kanvil delivery receipt and attachment list, and sends a verified `/ack`. TestFlight reports are labeled `unverified` and `from-testflight` (never App Attest verified) and carry explicit quarantine and non-consent provenance notices.
4. **Verified Apple cleanup (`intake/convex/testflightActions.ts`)** — Only a verified `/ack` transitions the submission to `cleanup_pending` and deletes the single matching Apple submission (`DELETE /v1/betaFeedback.../{id}`), followed by a fresh `GET` read to confirm `404`/`410` absence. Ambiguous deletes, 5xx errors, or interrupted runs retry independently with exponential backoff (1m -> 2m -> 5m -> 15m -> 30m -> 60m) and a 5-minute lease-recovery cron sweep.

## Webhook admission and screenshot hosts

A signed submission older than seven days or more than five minutes ahead of the server clock returns `401`. Submissions without a timestamp are still accepted. New submissions share fixed 24-hour windows of 200 per app and 500 across apps. A duplicate returns `202` without using another slot. A full window returns `429` with `Retry-After` in seconds and leaves the submission eligible for retry.

Screenshot downloads require HTTPS and reject IP literals and local names before fetching. Until a real screenshot confirms the CDN host, intake accepts other public hosts and logs only the hostname when it falls outside the expected Apple domains and configured API host.

## Secret references

Keep all Apple credentials and webhook secrets in Convex deployment environment variables only—never in `bridge/`, `sanitizer.ts`, client apps, Git, or logs. Store source secrets in your secret manager and set them by reference (`op read ...`) during deployment:

| Convex env var | Purpose | Secret manager reference convention |
| --- | --- | --- |
| `APP_STORE_CONNECT_ISSUER_ID` | App Store Connect API key issuer UUID | `op://<vault>/app-store-connect-api/issuer-id` |
| `APP_STORE_CONNECT_KEY_ID` | App Store Connect API key ID (Admin, App Manager, or Developer role for DELETE) | `op://<vault>/app-store-connect-api/key-id` |
| `APP_STORE_CONNECT_PRIVATE_KEY` | ES256 PKCS#8 `.p8` private key (raw PEM, `\n`-escaped PEM, or base64-encoded PEM) | `op://<vault>/app-store-connect-api/private-key` |
| `TESTFLIGHT_WEBHOOK_SECRET_<APP>` | Per-app webhook signing secret configured in App Store Connect | `op://<vault>/testflight-webhook-<app>/signing-secret` |

## Per-app onboarding

Enrolling a new app requires configuration only—no code changes:

1. **Add the app's `testflight` block to `INTAKE_APPS_JSON`** in Convex:

   ```json
   [
     {
       "appId": "xenon",
       "appleAppIds": ["TEAMID.com.example.xenon"],
       "anonymousVerifiedReports": true,
       "testflight": {
         "enabled": true,
         "appStoreConnectAppId": "6740000001",
         "bundleId": "com.example.xenon",
         "webhookSecretEnv": "TESTFLIGHT_WEBHOOK_SECRET_XENON"
       }
     }
   ]
   ```

2. **Set the per-app signing secret** in Convex. Use the variable named by `webhookSecretEnv` or the default `TESTFLIGHT_WEBHOOK_SECRET_<APP>`. Inline `webhookSecret` values in `INTAKE_APPS_JSON` are ignored.

   ```sh
   npx convex env set TESTFLIGHT_WEBHOOK_SECRET_XENON "$(op read 'op://<vault>/testflight-webhook-xenon/signing-secret')"
   ```

3. **Verify bridge routing** — Deploy Kanvil with `get_intake_receipt` (KAN-153) before upgrading the bridge and enabling delivery in Apple. Map the app's `appId` to its Inbox project UUID and intake-only key in `BRIDGE_SOURCES` or `BRIDGE_SOURCES_FILE`. For a report still held under that key, the bridge checks `GET /api/v1/projects/{projectId}/tickets/{ticketId}/intake-receipt` against the ticket ID, key, project ID and SHA-256 of the exact UTF-8 description it submitted. It checks files through the sibling `/attachments` route. An older server or mismatched receipt leaves the Apple copy intact and the report pending for retry. Keep general ticket reads disabled.
4. **Create a separate App Store Connect webhook** for the app (keep any changelog or release webhooks independent):
   - URL: `https://<deployment>.convex.site/v1/apps/<appSlug>/testflight` (for Xenon: `/v1/apps/xenon/testflight`)
   - Secret: the per-app signing secret stored above
   - App scope: only this single app
   - Event types: `BETA_FEEDBACK_SCREENSHOT_SUBMISSION_CREATED` and `BETA_FEEDBACK_CRASH_SUBMISSION_CREATED`

## Apple test delivery and smoke checks

- **Apple test delivery (`webhookPingCreated`):** Trigger a test delivery from App Store Connect Webhooks. The endpoint validates `x-apple-signature` and responds `200 {"status":"ok","eventType":"webhookPingCreated"}` without writing database rows or queueing reports.
- **Unsigned refusal check:** Send an unsigned `POST` to `/v1/apps/<appSlug>/testflight` and confirm `401 {"error":"unauthorized"}`.
- **Local synthetic checks (no live Apple account or device required):**

  ```sh
  pnpm run lint
  pnpm run format:check
  pnpm run test:rules
  pnpm --filter @maudecode/feedback-intake check
  pnpm --filter @maudecode/feedback-bridge check
  bridge/build-image.sh feedback-bridge:check /tmp/feedback-bridge-check
  ```

## Delivery health and observability

All status endpoints require `Authorization: Bearer <token>` and omit credentials, emails, and signed URLs. Use the operator token for intake. Whenever `HEALTH_PORT` is configured, set a dedicated `DELIVERYZ_TOKEN` for the bridge and use it for `/deliveryz`, including in single-source mode.

- **`GET /v1/feedback/queue-status?appId=<appSlug>`** — Reports `oldestPendingCreatedAt`, `lastSuccessfulDeliveryAt`, `failureStage`, and an optional `testflight` summary (`pendingFetch`, `failedFetch`, `pendingCleanup`, `failedCleanup`) whenever TestFlight fetch or cleanup work is pending or failing.
- **`GET /v1/testflight/status?appId=<appSlug>`** — Lists active or failing TestFlight submissions (`submissionType`, `submissionId`, `status`, `attempts`, `cleanupAttempts`, `ticketKey`, `lastError`, `receivedAt`, `verifiedAt`, `nextAttemptAt`).
- **Bridge `GET /deliveryz`** — Aggregates per-source health from `queue-status` and returns `503` (`status: "degraded"`) when any failure stage is active:
  - `apple_fetch`: Apple submission, build, screenshot, or crash log retrieval failed; Apple submission remains intact and retries with backoff.
  - `sanitization` / `attachment_transfer` / `ticket_creation` / `verification`: Bridge failed to sanitize evidence, create the ticket, upload attachments, or verify Kanvil read-back; `/ack` is withheld and the Apple submission remains intact.
  - `apple_cleanup`: Kanvil ticket is verified and delivered, while Apple `DELETE` or fresh `GET` absence confirmation is retrying independently with backoff (the delivered ticket is never recreated).

## Disabling intake and rollback

- **Pause one app (preserves in-flight cleanup):** Set `"enabled": false` inside that app's `testflight` object in `INTAKE_APPS_JSON`. New webhooks for that app immediately return `404` with no side effects while already-verified cleanups can finish safely.
- **Global kill switch (immediate stop for all apps):**

  ```sh
  npx convex env set TESTFLIGHT_INTAKE_DISABLED 1
  ```

  All `/v1/apps/<appSlug>/testflight` webhook requests immediately return `503 {"error":"testflight_disabled"}` and new fetches pause without dropping queued or Apple-side submissions. Unset or set to `0` to resume.
- **Full rollback:** Disable or delete the App Store Connect webhook for the app, set `testflight.enabled: false`, wait for `GET /v1/testflight/status` to report `pendingCleanup: 0`, and redeploy the previous release if needed. Existing web, native App Attest, and legacy relay sources continue unaffected.
