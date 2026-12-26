# Agent instructions

Before editing anything, read and apply the
[working agreement](https://github.com/MaudeCode/.github/blob/main/REPOSITORIES.md#working-agreement). This file adds
only what is local to this repository. A change to a shared rule goes to that page, not here.

**Tracker.** Kanvil project `FBK`. Scopes:

- `bridge`: multi-source Kanvil intake bridge and isolated media sanitizer (`bridge/`), separately packaged background update relay (`relay/`)
- `intake`: multi-app Convex Cloud Apple App Attest intake (`intake/`)
- `swift`: reusable Swift `FeedbackIntakeClient` package (`Package.swift`, `swift/`)
- `tooling`: CI (`.github/`, `.githooks/`), workspace tooling (`package.json`, `pnpm-workspace.yaml`), docs, and this file

**Local rules.**

- Keep private hostnames, personal names, local paths, and secret values out of all committed files.
- `bridge/` and `relay/` each keep their own `package-lock.json` alongside the root `pnpm-lock.yaml` so the minimal Docker image installs production dependencies with `npm ci --omit=dev`. Update both lockfiles when changing either service package manifest.
- `sanitizer.ts` must never hold or accept any Relay, Intake, or Kanvil credentials; it runs in a separate no-egress container.

**Validation.** Run `pnpm install --frozen-lockfile`, then:

- `pnpm run lint` and `pnpm run format:check` for linting and formatting
- `pnpm run test:rules` for the test rules checked by both `tooling / lint` and `swift / test` in CI
- `pnpm --filter @maudecode/feedback-bridge check` for `bridge/`
- `bridge/build-image.sh feedback-bridge:check /tmp/feedback-bridge-check` for OCI image and real sharp/ffmpeg smoke verification
- `pnpm --filter @maudecode/feedback-relay check` and `relay/build-image.sh feedback-relay:check /tmp/feedback-relay-check` for `relay/`
- `pnpm --filter @maudecode/feedback-intake check` for `intake/`
- `swift test` for `swift/`
- `git config core.hooksPath .githooks` turns on the pre-push hook.
