# Testing guide

Every test in this repository follows the test-audit defect rules enforced by `maudecode-ci rules` and `maudecode-ci test-durations`.

## Rules and local helpers

- **clock:** Never sleep or assert wall-clock elapsed time. Pass an explicit `now` timestamp or injectable clock (`() => number`) to `bridge/` and `intake/` functions and `FeedbackDiagnosticStore` / `FeedbackTransport` in `swift/`.
- **snapshot:** Wait on the settled request, emitted response, or committed Convex row, never on a fixed delay.
- **unheld:** Hold concurrent async operations with explicit deferred promises or `AbortController` / actor gates and drain background tasks before asserting counts.
- **ready:** Start local test HTTP servers on ephemeral port `0` (`server.listen(0, "127.0.0.1")`) and await the listening callback before sending requests.
- **leak:** Close every HTTP server, abort every watch loop, and remove temporary directories in `afterEach` or `finally`. In Swift tests, use injectable `URLSession` / protocol transport doubles scoped per test instance instead of process-wide static stubs, and store temporary files in a per-test directory removed in teardown.
- **host:** Tests never contact live Apple, Convex, or Kanvil endpoints. `intake/` uses synthetic X.509 App Attest chains via `@peculiar/x509` and `convex-test`; `swift/` uses injectable attestor and HTTP transport fakes.
- **fake:** Fakes implement the real wire contract (status codes, headers, idempotency, refusal codes) rather than asserting spy call arguments alone.
- **vacuous:** Every refusal test proves both the refused caller's exact status/error/no-side-effect and an authorized caller's success.
