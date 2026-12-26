import { describe, expect, it, vi } from "vitest";
import { createHash, createHmac } from "node:crypto";
import { submit } from "../convex/feedback";
import { publisherPost, publisherSetup } from "./publisherFixture";
import { followRequest, inbox, setupFollow } from "./followFixture";
import { dummyFeedbackUpdate } from "../publisher/updates";
import { configuredApps } from "../convex/lib/apps";
import { api, internal } from "../convex/_generated/api";
import {
  type Backend,
  appsConfig,
  imageAttachment,
  diagnostics,
  png,
  upload,
  storedReports,
  expectError,
  createBackend,
  registerDevice,
  makeReport,
  operatorToken,
  now,
  leonidaAppleId,
  xenonAppleId,
} from "./intakeFixture";

describe("multi-app feedback intake", () => {
  it("isolates reports, App Attest keys, pendingSignal, and queue-status per appId", async () => {
    const backend = createBackend();
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const leonida = await registerDevice(backend, "leonida", leonidaAppleId);

    // Unknown app is refused.
    expect(
      (
        await backend.fetch("/v1/apps/unknown/feedback", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(makeReport()),
        })
      ).status,
    ).toBe(404);

    // A key registered for xenon is refused on leonida.
    const crossBody = JSON.stringify(makeReport());
    const crossHash = createHash("sha256").update(crossBody).digest("base64url");
    const crossAssertion = await xenon.device.assert(
      `POST\n/v1/apps/leonida/feedback\n${crossHash}`,
      {
        appId: xenonAppleId,
      },
    );
    expect(
      (
        await backend.fetch("/v1/apps/leonida/feedback", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-feedback-key-id": xenon.device.keyId,
            "x-feedback-assertion": crossAssertion,
          },
          body: crossBody,
        })
      ).status,
    ).toBe(401);

    // CORS preflight succeeds for feedback routes.
    const preflight = await backend.fetch("/v1/apps/xenon/feedback", { method: "OPTIONS" });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe("*");

    // Submit one report to each app, plus an idempotent retry of the Xenon report.
    const xenonReport = makeReport({ title: "Xenon report" });
    const xenonRes = await xenon.submit(xenonReport);
    expect(xenonRes.status).toBe(202);
    const { reportId: xenonId } = (await xenonRes.json()) as { reportId: string };

    const xenonRetryRes = await xenon.submit(xenonReport);
    expect(xenonRetryRes.status).toBe(202);
    expect(((await xenonRetryRes.json()) as { reportId: string }).reportId).toBe(xenonId);

    // Replaying an already-used assertion counter is rejected.
    const replayBody = JSON.stringify(makeReport({ title: "Replay" }));
    const replayHash = createHash("sha256").update(replayBody).digest("base64url");
    const replayAssertion = await xenon.device.assert(
      `POST\n/v1/apps/xenon/feedback\n${replayHash}`,
      {
        appId: xenonAppleId,
      },
    );
    expect(
      (
        await backend.fetch("/v1/apps/xenon/feedback", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-feedback-key-id": xenon.device.keyId,
            "x-feedback-assertion": replayAssertion,
          },
          body: replayBody,
        })
      ).status,
    ).toBe(202);
    expect(
      (
        await backend.fetch("/v1/apps/xenon/feedback", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-feedback-key-id": xenon.device.keyId,
            "x-feedback-assertion": replayAssertion,
          },
          body: replayBody,
        })
      ).status,
    ).toBe(401);

    const leonidaRes = await leonida.submit(makeReport({ title: "Leonida report" }));
    expect(leonidaRes.status).toBe(202);
    const { reportId: leonidaId } = (await leonidaRes.json()) as { reportId: string };

    // Operator pendingSignal and /pending filter cleanly by appId.
    const xenonPending = await backend.query(api.feedback.pendingSignal, {
      token: operatorToken,
      appId: "xenon",
    });
    expect(xenonPending).toHaveLength(2);
    expect(xenonPending[0]).toBe(xenonId);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "leonida" }),
    ).toEqual([leonidaId]);
    expect(await backend.query(api.feedback.pendingSignal, { token: operatorToken })).toHaveLength(
      3,
    );

    const pendingXenon = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(pendingXenon.status).toBe(200);
    const { reports } = (await pendingXenon.json()) as {
      reports: Array<{ reportId: string; appId: string; tier: string }>;
    };
    expect(reports).toHaveLength(2);
    expect(reports[0]).toMatchObject({ reportId: xenonId, appId: "xenon", tier: "verified" });
  });

  it("defers failed deliveries with failureStage, reports queue-status, and resumes after backoff", async () => {
    const backend = createBackend();
    const res = await backend.fetch("/v1/apps/xenon/feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(makeReport({ client: { platform: "web" } })),
    });
    const { reportId } = (await res.json()) as { reportId: string };

    const deferRes = await backend.fetch(`/v1/feedback/${reportId}/defer`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ failureStage: "ticket_creation" }),
    });
    expect(deferRes.status).toBe(204);

    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([]);
    const statusRes = await backend.fetch("/v1/feedback/queue-status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(await statusRes.json()).toEqual({
      oldestPendingCreatedAt: now,
      lastSuccessfulDeliveryAt: null,
      failureStage: "ticket_creation",
    });

    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([reportId]);
  });

  it("lists plain pending reports without per-report attachment or follow reads", async () => {
    const backend = createBackend(true);
    for (let i = 0; i < 3; i++) {
      const response = await backend.fetch("/v1/apps/xenon/feedback", {
        method: "POST",
        body: JSON.stringify(makeReport({ client: { platform: "web" } })),
      });
      expect(response.status).toBe(202);
    }
    const pending = await backend.run((ctx) =>
      ctx.runQuery(
        internal.feedback.listPending,
        { limit: 3 },
        { transactionLimits: { databaseQueries: 1 } },
      ),
    );
    expect(pending.map((report) => report.attachments)).toEqual([[], [], []]);
  });

  it("reuses parsed app definitions until the raw environment changes", () => {
    const apps = configuredApps();
    expect(apps.get("xenon")?.anonymousVerifiedReports).toBe(true);
    expect(configuredApps()).toBe(apps);
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig(false));
    expect(configuredApps().get("xenon")?.anonymousVerifiedReports).toBe(false);
    vi.stubEnv("INTAKE_APPS_JSON", "invalid");
    expect(configuredApps().size).toBe(0);
  });

  it("drains stale diagnostic chunks in bounded transactions across report expiry", async () => {
    // Convex charges both the scan and each delete. Allow one split-report probe, not a second scan.
    const backend = createBackend({ bytesRead: 9 * 1024 * 1024 });
    const bytes = new ArrayBuffer(512 * 1024);
    const day = 86_400_000;
    await backend.run(async ({ db }) => {
      for (let i = 0; i < 7; i++) {
        const createdAt = now - (i < 3 ? 31 : 8) * day;
        const reportId = await db.insert("feedbackReports", {
          appSlug: "xenon",
          requestId: String(i),
          payloadHash: "hash",
          tier: "verified",
          payload: {
            ...makeReport(),
            kind: "bug",
            client: { platform: "ios" },
            server: { webVersion: "1" },
          },
          hasDiagnosticReports: true,
          createdAt,
          queuedAt: createdAt,
          ...(i === 0
            ? { status: "delivered" as const, deliveredAt: createdAt }
            : { status: "pending" as const }),
        });
        for (let index = 0; index < 3; index++)
          await db.insert("feedbackDiagnosticChunks", { reportId, index, bytes, createdAt });
      }
      await db.insert("feedbackAttachmentUsage", { storedBytes: 21 * bytes.byteLength });
    });
    const usage = () => backend.run(({ db }) => db.query("feedbackAttachmentUsage").unique());
    await backend.mutation(internal.cleanup.prune, {});
    expect((await usage())?.storedBytes).toBe(13 * bytes.byteLength);
    expect(
      (await storedReports(backend, "xenon")).find((r) => r.requestId === "2")
        ?.hasDiagnosticReports,
    ).toBe(true);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await backend.run(({ db }) => db.query("feedbackDiagnosticChunks").first())).toBeNull();
    expect((await usage())?.storedBytes).toBe(0);
    const remaining = await storedReports(backend, "xenon");
    expect(remaining.map((r) => r.requestId)).toEqual(["3", "4", "5", "6"]);
    expect(remaining.some((r) => r.hasDiagnosticReports)).toBe(false);
  });

  it("recovers overdue uploads without losing stored evidence or a follow", async () => {
    const { backend, submit, rows, ack } = await setupFollow();
    const { follow } = followRequest();
    const report = makeReport({
      follow,
      attachments: [imageAttachment(), imageAttachment()],
      client: { platform: "ios", diagnosticReports: diagnostics() },
    });
    const { reportId, attachments } = await (await submit(report)).json();
    expect((await upload(backend, reportId, attachments[0].uploadToken)).status).toBe(200);
    const pending = () => backend.query(internal.feedback.listPending, { limit: 2 });
    // Move the clock without running the scheduled close.
    vi.setSystemTime(now + 3_600_000);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await pending()).toEqual([]);
    const fresh = await (await submit(makeReport({ attachments: [imageAttachment()] }))).json();
    vi.setSystemTime(now + 3_600_001);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await pending()).toMatchObject([
      {
        reportId,
        createdAt: now,
        requiresInboxIdentity: true,
        attachments: [{ status: "stored" }, { status: "missing" }],
      },
    ]);
    const slots = await backend.run(({ db }) => db.query("feedbackAttachments").collect());
    const missing = slots.find((slot) => slot.reportId === reportId && slot.index === 1);
    expect(missing?.status).toBe("missing");
    expect(missing?.tokenHash).toBeUndefined();
    const stored = await backend.fetch(`/v1/feedback/${reportId}/attachments/0`, {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(Buffer.from(await stored.arrayBuffer())).toEqual(png);
    expect(
      await backend.query(internal.attachments.getDiagnosticReports, { reportId }),
    ).toHaveLength(1);
    expect(await rows()).toMatchObject([{ reportId, publicKey: follow.publicKey }]);
    expect((await upload(backend, fresh.reportId, fresh.attachments[0].uploadToken)).status).toBe(
      200,
    );
    expect((await ack(reportId, inbox)).status).toBe(200);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await pending()).toMatchObject([{ reportId: fresh.reportId }]);
  });

  it("continues upload recovery when a full batch leaves more reports", async () => {
    const backend = createBackend(true);
    const createdAt = now - 3_600_001;
    await backend.run(async ({ db }) => {
      for (let i = 0; i < 101; i++) {
        const report = makeReport();
        const reportId = await db.insert("feedbackReports", {
          appSlug: "xenon",
          requestId: report.requestId,
          payloadHash: "hash",
          tier: "verified",
          payload: {
            ...report,
            kind: "bug",
            client: { platform: "ios" },
            server: { webVersion: "1" },
            attachments: [imageAttachment()],
          },
          status: "uploading",
          createdAt,
          queuedAt: createdAt,
        });
        await db.insert("feedbackAttachments", {
          reportId,
          appSlug: "xenon",
          index: 0,
          ...imageAttachment(),
          createdAt,
          status: "awaiting",
          tokenHash: "expired",
          uploadExpiresAt: createdAt + 1_800_000,
        });
      }
    });
    const count = async () =>
      (await storedReports(backend, "xenon")).filter((r) => r.status === "pending").length;
    await backend.mutation(internal.cleanup.prune, {});
    expect(await count()).toBe(100);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await count()).toBe(101);
  });

  it("limits feed commit clock skew to five minutes and preserves the observed head", async () => {
    const { backend } = await publisherSetup(0);
    const post = publisherPost(backend);
    const dummies = Array(64).fill(await dummyFeedbackUpdate("first"));
    const commit = async (generation: number, observedAt: number) =>
      (
        await post("commit", {
          generation,
          observedAt,
          changes: false,
          bucket: "",
          entries: [],
          dummies,
        })
      ).status;
    // Move beyond the fixture's commits so Convex's monotonic clock starts at this exact tick.
    const at = now + 1_000;
    vi.setSystemTime(at);
    expect(await commit(1, at + 300_001)).toBe(409);
    expect(await commit(1, at + 300_000)).toBe(200);
    expect(await commit(2, at + 299_999)).toBe(409);
    expect(await commit(2, at + 300_000)).toBe(200);
  });

  it("prunes expired delivered reports on schedule", async () => {
    const backend = createBackend();
    const res = await backend.fetch("/v1/apps/xenon/feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(makeReport({ client: { platform: "web" } })),
    });
    const { reportId } = (await res.json()) as { reportId: string };
    await backend.fetch(`/v1/feedback/${reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ ticketKey: "XENIN-2" }),
    });

    vi.setSystemTime(now + 8 * 24 * 60 * 60 * 1_000);
    const pruned = await backend.mutation(internal.cleanup.prune, {});
    expect(pruned.deleted).toBeGreaterThanOrEqual(1);
    const statusRes = await backend.fetch("/v1/feedback/queue-status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(await statusRes.json()).toEqual({
      oldestPendingCreatedAt: null,
      lastSuccessfulDeliveryAt: now,
      failureStage: null,
    });
  });
});

it.each([
  ["installation", 3],
  ["address", 5],
] as const)("limits unverified reports per %s for one hour", async (scope, limit) => {
  const backend = createBackend();
  const installId = makeReport().installId;
  const send = (i: number) =>
    backend.fetch("/v1/apps/xenon/feedback", {
      method: "POST",
      headers: { "x-forwarded-for": scope === "address" ? "192.0.2.1" : `192.0.2.${i + 1}` },
      body: JSON.stringify(
        makeReport({ client: { platform: "web" }, ...(scope === "installation" && { installId }) }),
      ),
    });
  for (let i = 0; i < limit; i++) expect((await send(i)).status).toBe(202);
  const limited = await send(limit);
  await expectError(limited, 429, "rate_limited");
  expect(limited.headers.get("retry-after")).toBe("3600");
  expect(await storedReports(backend, "xenon")).toHaveLength(limit);
  vi.setSystemTime(now + 3_600_000);
  expect((await send(limit)).status).toBe(202);
});

const challenge = (backend: Backend, headers: Record<string, string>) =>
  backend.fetch("/v1/apps/xenon/attest/challenge", { method: "POST", headers });
const webReport = (backend: Backend, headers: Record<string, string>) =>
  backend.fetch("/v1/apps/xenon/feedback", {
    method: "POST",
    headers,
    body: JSON.stringify(makeReport({ client: { platform: "web" } })),
  });

it("keeps separate default challenge budgets behind a proxy and skips absent addresses", async () => {
  const backend = createBackend();
  for (let i = 1; i <= 11; i++) {
    const headers = { "x-forwarded-for": `192.0.2.${i}, 192.0.2.100` };
    expect((await challenge(backend, headers)).status).toBe(200);
    expect((await challenge(backend, {})).status).toBe(200);
  }
  const rows = await backend.run(({ db }) => db.query("rateLimits").collect());
  expect(rows.filter((row) => row.key.startsWith("attest:xenon:address:"))).toHaveLength(11);
  expect(rows).toContainEqual(
    expect.objectContaining({ key: "attest:xenon:global", attempts: 22 }),
  );
});

it.each([
  ["cf-connecting-ip", "192.0.2.1"],
  ["x-forwarded-for-first", "192.0.2.2"],
  ["x-forwarded-for-last", "192.0.2.3"],
  ["unrecognized", "192.0.2.1"],
])("keys both address budgets with the selected %s value", async (source, ip) => {
  vi.stubEnv("INTAKE_CLIENT_ADDRESS_SOURCE", ` ${source} `);
  vi.stubEnv("RATE_LIMIT_IP_PEPPER", " synthetic-pepper ");
  const backend = createBackend();
  const headers = {
    "cf-connecting-ip": "192.0.2.1",
    "x-forwarded-for": ", 192.0.2.2, 192.0.2.3, ,",
    "x-real-ip": "192.0.2.4",
  };
  expect((await challenge(backend, headers)).status).toBe(200);
  expect((await webReport(backend, headers)).status).toBe(202);
  const rows = await backend.run(({ db }) => db.query("rateLimits").collect());
  const digest = createHmac("sha256", "synthetic-pepper").update(ip).digest("hex");
  expect(
    rows
      .map((row) => row.key)
      .filter((key) => key.includes(":address:"))
      .sort(),
  ).toEqual([`attest:xenon:address:${digest}`, `feedback:xenon:address:${digest}`]);
});

it("uses the operator digest as the fallback address key", async () => {
  const backend = createBackend();
  const ip = "192.0.2.5";
  const hash = createHash("sha256").update(operatorToken).digest("hex");
  vi.stubEnv("FEEDBACK_OPERATOR_TOKEN_SHA256", ` ${hash} `);
  expect((await challenge(backend, { "x-real-ip": ip })).status).toBe(200);
  const rows = await backend.run(({ db }) => db.query("rateLimits").collect());
  const digest = createHmac("sha256", hash).update(ip).digest("hex");
  expect(rows.map((row) => row.key)).toContain(`attest:xenon:address:${digest}`);
});

it("accepts challenges and feedback without either secret while operator access stays closed", async () => {
  vi.stubEnv("FEEDBACK_OPERATOR_TOKEN_SHA256", undefined);
  const backend = createBackend();
  const headers = { "cf-connecting-ip": "192.0.2.1" };
  expect.soft((await challenge(backend, headers)).status).toBe(200);
  expect.soft((await webReport(backend, headers)).status).toBe(202);
  const rows = await backend.run(({ db }) => db.query("rateLimits").collect());
  expect(rows.some((row) => row.key.includes(":address:"))).toBe(false);
  await expectError(
    await backend.fetch("/v1/feedback/pending", {
      headers: { authorization: `Bearer ${operatorToken}` },
    }),
    404,
    "not_found",
  );
});

it("shares unknown address budgets only when the selected header is missing", async () => {
  vi.stubEnv("INTAKE_CLIENT_ADDRESS_SOURCE", "cf-connecting-ip");
  const backend = createBackend();
  const other = (i: number) => ({ "x-forwarded-for": `192.0.2.${i}` });
  for (let i = 1; i <= 10; i++) expect((await challenge(backend, other(i))).status).toBe(200);
  for (let i = 1; i <= 5; i++) expect((await webReport(backend, other(i))).status).toBe(202);
  expect.soft((await challenge(backend, other(11))).status).toBe(429);
  expect.soft((await webReport(backend, other(6))).status).toBe(429);
  const known = { "cf-connecting-ip": "192.0.2.12" };
  expect((await challenge(backend, known)).status).toBe(200);
  expect((await webReport(backend, known)).status).toBe(202);
});

it("keeps address hashes out of attested mutation arguments", async () => {
  const backend = createBackend();
  const xenon = await registerDevice(backend, "xenon", xenonAppleId);
  // Observe the real mutation input. Stored reports omit the digest even if HTTP leaked it.
  const handler = vi.spyOn(
    submit as typeof submit & { _handler: (ctx: unknown, args: unknown) => unknown },
    "_handler",
  );
  try {
    const headers = { "cf-connecting-ip": "192.0.2.1" };
    expect((await webReport(backend, headers)).status).toBe(202);
    expect((await xenon.submit(makeReport(), headers)).status).toBe(202);
    expect(handler.mock.calls[0][1]).toHaveProperty("addressHash");
    expect(handler.mock.calls[1][1]).toHaveProperty("attested");
    expect(handler.mock.calls[1][1]).not.toHaveProperty("addressHash");
  } finally {
    handler.mockRestore();
  }
});

it("rejects extra publisher segments and empty bucket queries", async () => {
  const { backend } = await publisherSetup(0);
  const post = publisherPost(backend);
  expect((await post("scan", { bucket: "" })).status).toBe(200);
  expect.soft((await post("scan/extra", { bucket: "" })).status).toBe(404);
  const path = "/v1/apps/xenon/buckets";
  expect((await backend.fetch(path)).status).toBe(200);
  expect.soft((await backend.fetch(path + "?")).status).toBe(400);
});

it("prevents caching challenges, upload tokens, uploads and operator responses", async () => {
  const backend = createBackend();
  const xenon = await registerDevice(backend, "xenon", xenonAppleId);
  const response = await xenon.submit(makeReport({ attachments: [imageAttachment()] }));
  expect(response.status).toBe(202);
  const { reportId, attachments } = await response.json();
  const headers = { authorization: `Bearer ${operatorToken}` };
  const responses = [
    await challenge(backend, {}),
    response,
    await upload(backend, reportId, attachments[0].uploadToken),
    await backend.fetch(`/v1/feedback/${reportId}/attachments/0`, { headers }),
    await backend.fetch("/v1/testflight/status", { headers }),
    await backend.fetch("/v1/feedback/pending"),
  ];
  await backend.finishAllScheduledFunctions(vi.runAllTimers);
  expect(responses.map((r) => r.status)).toEqual([200, 202, 200, 200, 200, 401]);
  for (const result of responses) expect(result.headers.get("cache-control")).toBe("no-store");
});
