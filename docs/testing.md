# Testing guide

Every test in this repository follows the test-audit defect rules enforced by `maudecode-ci rules` and `maudecode-ci test-durations`.

## Rules and local helpers

- **clock:** Never sleep or assert wall-clock elapsed time. Pass a fixed `now` to the publisher's `authorize` and `publish` functions and to Swift's `FeedbackDiagnosticStore.record` and `recent`.
  - The bridge's `verifyKanvilTestFlightDelivery` and `sourceDeliveryStatus` read `Date.now()` directly. For time-sensitive assertions there or in Convex, use Vitest's `vi.useFakeTimers({ now })`, advance with `vi.setSystemTime(...)` and restore `vi.useRealTimers()` in teardown.
  - Pass a fixed `now` closure to Swift's `deliverFollowing` when creating a receipt. Assert the posted `issuedAt` in milliseconds and check that retries reuse the stored value.
- **snapshot:** Wait on the settled request, emitted response, or committed Convex row, never on a fixed delay.
- **unheld:** Hold concurrent async operations with explicit deferred promises or `AbortController` / actor gates and drain background tasks before asserting counts.
- **ready:** Start local test HTTP servers on ephemeral port `0` (`server.listen(0, "127.0.0.1")`) and await the listening callback before sending requests.
- **leak:** Close every HTTP server, abort every watch loop, and remove temporary directories in `afterEach` or `finally`. In Swift tests, inject a `FeedbackClient.Transport` closure scoped to each test and store temporary files in a per-test directory removed in teardown.
- **host:** Tests never contact live Apple, Convex, or Kanvil endpoints. `intake/` uses synthetic X.509 App Attest chains via `@peculiar/x509` and `convex-test`; `swift/` uses injectable attestor and HTTP transport fakes.
- **fake:** Fakes implement the real wire contract (status codes, headers, idempotency, refusal codes) rather than asserting spy call arguments alone.
- **vacuous:** Every refusal test proves both the refused caller's exact status/error/no-side-effect and an authorized caller's success.
