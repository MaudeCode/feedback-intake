import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { publish } from "../publisher/worker";
import { depthFor } from "../convex/lib/feed";
import { dummyFeedbackUpdate } from "../convex/lib/updates";
import type { Evidence, Outcome } from "../publisher/milestones";
import {
  generateKeyPairSync,
  createHmac,
  createECDH,
  type ECDH,
  createHash,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api, internal } from "../convex/_generated/api";
import { configuredApps } from "../convex/lib/apps";
import schema from "../convex/schema";
import { createAuthority, createDevice, type Authority } from "./appAttestDevice";

const modules = import.meta.glob("../convex/**/*.ts");
const operatorToken = "synthetic-operator-token";
const operatorHash = createHash("sha256").update(operatorToken).digest("hex");
const xenonAppleId = "TEAM123456.dev.kil.xenon";
const leonidaAppleId = "TEAM123456.dev.kil.leonidaatlas";
const now = 1_800_000_000_000;

const appsConfig = (anonymousXenon = true) =>
  JSON.stringify([
    { appId: "xenon", appleAppIds: [xenonAppleId], anonymousVerifiedReports: anonymousXenon },
    { appId: "leonida", appleAppIds: [leonidaAppleId] },
  ]);

let authority: Authority;

beforeEach(async () => {
  vi.useFakeTimers({ now });
  authority = await createAuthority(now);
  vi.stubEnv("FEEDBACK_OPERATOR_TOKEN_SHA256", operatorHash);
  vi.stubEnv("INTAKE_APPS_JSON", appsConfig());
  vi.stubEnv("APP_ATTEST_ROOT_CA_DER_BASE64", Buffer.from(authority.root).toString("base64"));
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

function makeReport(overrides: Record<string, unknown> = {}) {
  return {
    requestId: randomUUID(),
    installId: randomUUID(),
    kind: "bug",
    title: "Dark Page inverts photo",
    body: "Photo turned negative on example.com.",
    client: {
      platform: "ios",
      appVersion: "1.0.0",
      osVersion: "iOS 18.2",
      deviceModel: "iPhone18,1",
    },
    diagnostics: "Shields: standard\nDark Page: on",
    ...overrides,
  };
}

async function registerDevice(
  backend: ReturnType<typeof convexTest>,
  appSlug: string,
  appleAppId: string,
) {
  const device = await createDevice();
  const challengeRes = await backend.fetch(`/v1/apps/${appSlug}/attest/challenge`, {
    method: "POST",
  });
  expect(challengeRes.status).toBe(200);
  const { challenge } = (await challengeRes.json()) as { challenge: string };
  const attestation = await device.attest(authority, challenge, now, { appId: appleAppId });
  const regRes = await backend.fetch(`/v1/apps/${appSlug}/attest/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ keyId: device.keyId, challenge, attestation }),
  });
  expect(regRes.status).toBe(200);
  return {
    device,
    async submit(payload: unknown) {
      const body = JSON.stringify(payload);
      const path = `/v1/apps/${appSlug}/feedback`;
      const bodyHash = createHash("sha256").update(body).digest("base64url");
      const assertion = await device.assert(`POST\n${path}\n${bodyHash}`, { appId: appleAppId });
      return await backend.fetch(path, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-feedback-key-id": device.keyId,
          "x-feedback-assertion": assertion,
        },
        body,
      });
    },
  };
}

describe("multi-app feedback intake", () => {
  it("isolates reports, App Attest keys, pendingSignal, and queue-status per appId", async () => {
    const backend = convexTest(schema, modules);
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

  it("handles attested image attachments and refuses attachments or MetricKit diagnostics on unverified reports", async () => {
    const backend = convexTest(schema, modules);
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const png = Buffer.concat([
      Buffer.from("89504e470d0a1a0a", "hex"),
      Buffer.from("synthetic-png-bytes"),
    ]);
    const sha256 = createHash("sha256").update(png).digest("hex");

    // Unverified report with attachment accepts text and refuses the attachment with reason "tier".
    const unverifiedRes = await backend.fetch("/v1/apps/xenon/feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(
        makeReport({
          client: { platform: "web" },
          attachments: [{ contentType: "image/png", bytes: png.length, sha256 }],
        }),
      ),
    });
    expect(unverifiedRes.status).toBe(202);
    const unverifiedJson = (await unverifiedRes.json()) as {
      reportId: string;
      attachments: Array<{ index: number; status: string; reason?: string }>;
    };
    expect(unverifiedJson.attachments).toEqual([{ index: 0, status: "refused", reason: "tier" }]);

    // Unverified report with MetricKit diagnosticReports is rejected with 401.
    const unverifiedDiag = await backend.fetch("/v1/apps/xenon/feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(
        makeReport({
          client: {
            platform: "ios",
            diagnosticReports: [
              {
                kind: "crash",
                start: "2026-12-10T00:00:00Z",
                end: "2026-12-10T01:00:00Z",
                build: "10",
                frames: [],
              },
            ],
          },
        }),
      ),
    });
    expect(unverifiedDiag.status).toBe(401);

    // Verified report with attachment + MetricKit diagnosticReports (>512 KiB to verify multi-chunk storage).
    const frames = Array.from(
      { length: 6_000 },
      (_, i) => `00000000-0000-4000-8000-000000000001 + ${i * 16}`,
    );
    const diagPayload = [
      {
        kind: "crash",
        start: "2026-12-10T00:00:00Z",
        end: "2026-12-10T01:00:00Z",
        build: "42",
        frames,
      },
    ];
    const verifiedRes = await xenon.submit(
      makeReport({
        client: { platform: "ios", appVersion: "1.0.0", diagnosticReports: diagPayload },
        attachments: [{ contentType: "image/png", bytes: png.length, sha256 }],
      }),
    );
    expect(verifiedRes.status).toBe(202);
    const accepted = (await verifiedRes.json()) as {
      reportId: string;
      attachments: Array<{ index: number; status: string; uploadToken?: string }>;
    };
    expect(accepted.attachments[0]?.status).toBe("accepted");

    // Still uploading, so not in pending yet.
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([unverifiedJson.reportId]);

    // Upload the image using the single-use uploadToken.
    const uploadRes = await backend.fetch(
      `/v1/apps/xenon/feedback/${accepted.reportId}/attachments/0`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${accepted.attachments[0]!.uploadToken}`,
          "content-length": String(png.length),
        },
        body: png,
      },
    );
    expect(uploadRes.status).toBe(200);

    // Now pending with both attachment and diagnostic reports available to the operator.
    const pendingRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const pending = (await pendingRes.json()) as {
      reports: Array<{ reportId: string; hasDiagnosticReports?: boolean }>;
    };
    const item = pending.reports.find((r) => r.reportId === accepted.reportId);
    expect(item?.hasDiagnosticReports).toBe(true);

    const diagRes = await backend.fetch(`/v1/feedback/${accepted.reportId}/diagnostic-reports`, {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(diagRes.status).toBe(200);
    expect(await diagRes.json()).toEqual(diagPayload);

    const blobRes = await backend.fetch(`/v1/feedback/${accepted.reportId}/attachments/0`, {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(blobRes.status).toBe(200);
    expect(Buffer.from(await blobRes.arrayBuffer())).toEqual(png);

    // Ack marks delivered and deletes attachments + diagnostic chunks immediately.
    const ackRes = await backend.fetch(`/v1/feedback/${accepted.reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ ticketKey: "XENIN-1" }),
    });
    expect(ackRes.status).toBe(200);
    expect(
      (
        await backend.fetch(`/v1/feedback/${accepted.reportId}/diagnostic-reports`, {
          headers: { authorization: `Bearer ${operatorToken}` },
        })
      ).status,
    ).toBe(404);
    expect(
      (
        await backend.fetch(`/v1/feedback/${accepted.reportId}/attachments/0`, {
          headers: { authorization: `Bearer ${operatorToken}` },
        })
      ).status,
    ).toBe(404);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it("defers failed deliveries with failureStage, reports queue-status, and resumes after backoff", async () => {
    const backend = convexTest(schema, modules);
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
    const backend = convexTest({ schema, modules, transactionLimits: true });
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

  it("charges only admitted attachments in order against one shared byte budget", async () => {
    const backend = convexTest({ schema, modules, transactionLimits: { documentsWritten: 11 } });
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const key = "feedback-bytes:xenon:global";
    await backend.run(({ db }) =>
      db.insert("rateLimits", { key, attempts: 199_999_900, windowStartedAt: now }),
    );
    const response = await xenon.submit(
      makeReport({
        attachments: [70, 40, 30].map((bytes) => ({
          contentType: "image/png",
          bytes,
          sha256: "a".repeat(64),
        })),
      }),
    );
    expect(response.status).toBe(202);
    const { attachments } = await response.json();
    expect(attachments).toMatchObject([
      { status: "accepted" },
      { status: "refused", reason: "quota" },
      { status: "accepted" },
    ]);
    const rows = await backend.run(({ db }) => db.query("rateLimits").collect());
    expect(rows.find((row) => row.key === key)?.attempts).toBe(200_000_000);
    expect(rows.find((row) => row.key === "feedback-bytes:all:global")?.attempts).toBe(100);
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
    const backend = convexTest({
      schema,
      modules,
      transactionLimits: { bytesRead: 9 * 1024 * 1024 },
    });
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

  it("prunes expired delivered reports and stale pending reports on schedule", async () => {
    const backend = convexTest(schema, modules);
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

async function storedReports(backend: ReturnType<typeof convexTest>, appSlug: string) {
  const rows = await backend.run(async (ctx) => await ctx.db.query("feedbackReports").collect());
  return rows.filter((row) => row.appSlug === appSlug);
}

async function exportedPending(backend: ReturnType<typeof convexTest>, appId: string) {
  const response = await backend.fetch(`/v1/feedback/pending?limit=50&appId=${appId}`, {
    headers: { authorization: `Bearer ${operatorToken}` },
  });
  expect(response.status).toBe(200);
  const text = await response.text();
  return {
    text,
    reports: (
      JSON.parse(text) as {
        reports: Array<{ reportId: string; payload: Record<string, unknown> }>;
      }
    ).reports,
  };
}

function withoutInstallId(overrides: Record<string, unknown> = {}) {
  const { installId: _omitted, ...report } = makeReport(overrides);
  return report;
}

describe("anonymous verified Xenon iOS reports", () => {
  it("stores and exports no installation or App Attest identifier for new and legacy clients", async () => {
    const backend = convexTest(schema, modules);
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const png = Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.from("png")]);
    const diagnosticReports = [
      {
        kind: "hang",
        start: "2026-12-10T00:00:00Z",
        end: "2026-12-10T00:01:00Z",
        build: "7",
        frames: ["frame + 1"],
      },
    ];

    const fresh = await xenon.submit(
      withoutInstallId({
        client: { platform: "ios", appVersion: "2.0.0", diagnosticReports },
        attachments: [
          {
            contentType: "image/png",
            bytes: png.length,
            sha256: createHash("sha256").update(png).digest("hex"),
          },
        ],
      }),
    );
    expect(fresh.status).toBe(202);
    const accepted = (await fresh.json()) as {
      reportId: string;
      attachments: Array<{ uploadToken: string }>;
    };
    const upload = await backend.fetch(
      `/v1/apps/xenon/feedback/${accepted.reportId}/attachments/0`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${accepted.attachments[0]!.uploadToken}`,
          "content-length": String(png.length),
        },
        body: png,
      },
    );
    expect(upload.status).toBe(200);

    const legacyInstallId = randomUUID();
    const legacy = await xenon.submit(makeReport({ installId: legacyInstallId }));
    expect(legacy.status).toBe(202);

    const rows = await storedReports(backend, "xenon");
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row).toMatchObject({ tier: "verified" });
      expect(row).not.toHaveProperty("installHash");
      expect(row).not.toHaveProperty("keyId");
      expect(row.payload).not.toHaveProperty("installId");
    }
    expect(rows[0]!.payloadHash).not.toBe(rows[1]!.payloadHash);
    const stored = JSON.stringify(rows);
    expect(stored).not.toContain(xenon.device.keyId);
    expect(stored).not.toContain(legacyInstallId);

    const exported = await exportedPending(backend, "xenon");
    expect(exported.reports.map((report) => report.reportId).sort()).toEqual(
      rows.map((row) => row._id).sort(),
    );
    expect(exported.text).not.toContain(xenon.device.keyId);
    expect(exported.text).not.toContain(legacyInstallId);
    for (const report of exported.reports) expect(report.payload).not.toHaveProperty("installId");

    const diagnostics = await backend.fetch(
      `/v1/feedback/${accepted.reportId}/diagnostic-reports`,
      { headers: { authorization: `Bearer ${operatorToken}` } },
    );
    expect(await diagnostics.json()).toEqual(diagnosticReports);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it("deduplicates retries across the identifier cutover and refuses changed content", async () => {
    const backend = convexTest(schema, modules);
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig(false));
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const queued = makeReport({ title: "Queued before cutover" });
    const before = await xenon.submit(queued);
    expect(before.status).toBe(202);
    const { reportId: queuedId } = (await before.json()) as { reportId: string };
    expect(await storedReports(backend, "xenon")).toEqual([
      expect.objectContaining({ installHash: expect.any(String), keyId: xenon.device.keyId }),
    ]);

    vi.stubEnv("INTAKE_APPS_JSON", appsConfig(true));
    const queuedRetry = await xenon.submit(queued);
    expect(queuedRetry.status).toBe(202);
    expect(((await queuedRetry.json()) as { reportId: string }).reportId).toBe(queuedId);
    const exported = await exportedPending(backend, "xenon");
    expect(exported.reports).toHaveLength(1);
    expect(exported.reports[0]!.payload).not.toHaveProperty("installId");
    expect(exported.text).not.toContain(queued.installId);

    const report = withoutInstallId({ title: "After cutover" });
    const first = await xenon.submit(report);
    expect(first.status).toBe(202);
    const { reportId } = (await first.json()) as { reportId: string };
    for (const retry of [report, { ...report, installId: randomUUID() }]) {
      const response = await xenon.submit(retry);
      expect(response.status).toBe(202);
      expect(((await response.json()) as { reportId: string }).reportId).toBe(reportId);
    }
    expect((await xenon.submit({ ...report, title: "Changed" })).status).toBe(409);
    expect(await storedReports(backend, "xenon")).toHaveLength(2);
  });

  it("still refuses invalid assertions, exhausted key quotas, and unverified diagnostics", async () => {
    const backend = convexTest(schema, modules);
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const path = "/v1/apps/xenon/feedback";
    const body = JSON.stringify(withoutInstallId());
    const otherHash = createHash("sha256").update("other body").digest("base64url");
    const forged = await backend.fetch(path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-feedback-key-id": xenon.device.keyId,
        "x-feedback-assertion": await xenon.device.assert(`POST\n${path}\n${otherHash}`, {
          appId: xenonAppleId,
        }),
      },
      body,
    });
    expect(forged.status).toBe(401);
    expect(await storedReports(backend, "xenon")).toHaveLength(0);
    expect((await xenon.submit(JSON.parse(body))).status).toBe(202);

    const diagnosticReports = [
      {
        kind: "crash",
        start: "2026-12-10T00:00:00Z",
        end: "2026-12-10T01:00:00Z",
        build: "1",
        frames: [],
      },
    ];
    const unverified = (payload: unknown) =>
      backend.fetch(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
    expect(
      (await unverified(withoutInstallId({ client: { platform: "ios", diagnosticReports } })))
        .status,
    ).toBe(401);
    expect((await unverified(withoutInstallId())).status).toBe(400);
    expect((await unverified(makeReport())).status).toBe(202);

    for (let accepted = 1; accepted < 10; accepted += 1) {
      expect((await xenon.submit(withoutInstallId())).status).toBe(202);
    }
    const limited = await xenon.submit(withoutInstallId());
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBe("3600");
  });

  it("keeps installId required and install metadata outside verified Xenon iOS", async () => {
    const backend = convexTest(schema, modules);
    const leonida = await registerDevice(backend, "leonida", leonidaAppleId);
    expect((await leonida.submit(withoutInstallId())).status).toBe(400);
    const leonidaReport = makeReport();
    expect((await leonida.submit(leonidaReport)).status).toBe(202);
    expect(await storedReports(backend, "leonida")).toEqual([
      expect.objectContaining({ installHash: expect.any(String), keyId: leonida.device.keyId }),
    ]);
    expect((await exportedPending(backend, "leonida")).reports[0]!.payload).toMatchObject({
      installId: leonidaReport.installId,
    });

    const web = (payload: unknown) =>
      backend.fetch("/v1/apps/xenon/feedback", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
    expect((await web(withoutInstallId({ client: { platform: "web" } }))).status).toBe(400);
    const webReport = makeReport({ client: { platform: "web" } });
    expect((await web(webReport)).status).toBe(202);
    expect(await storedReports(backend, "xenon")).toEqual([
      expect.objectContaining({ tier: "unverified", installHash: expect.any(String) }),
    ]);
    expect((await exportedPending(backend, "xenon")).reports[0]!.payload).toMatchObject({
      installId: webReport.installId,
    });
  });
});

function followRequest() {
  const pair = createECDH("prime256v1");
  const secret = randomBytes(32).toString("base64url");
  return {
    secret,
    key: pair,
    follow: {
      version: 1,
      issuedAt: now,
      publicKey: pair.generateKeys().toString("base64url"),
      verifier: createHash("sha256").update(secret).digest("base64url"),
    },
  };
}

type SealedUpdate = { keyId: string; enc: string; ciphertext: string };

/** Opens a sealed update as its follower's device does; throws for any other envelope. */
async function openUpdate(key: ECDH, pin: string, { keyId, enc, ciphertext }: SealedUpdate) {
  const suite = new CipherSuite({
    kem: new DhkemP256HkdfSha256(),
    kdf: new HkdfSha256(),
    aead: new Aes256Gcm(),
  });
  const message = await suite.open(
    {
      recipientKey: await suite.kem.deserializePrivateKey(
        Buffer.from(key.getPrivateKey().toString("hex").padStart(64, "0"), "hex"),
      ),
      senderPublicKey: await suite.kem.deserializePublicKey(Buffer.from(pin, "base64")),
      info: Buffer.from(`feedback-update/v1\nxenon\n${keyId}`),
      enc: Buffer.from(enc, "base64"),
    },
    Buffer.from(ciphertext, "base64"),
  );
  const { revision, payload } = JSON.parse(Buffer.from(message).toString());
  return { revision, payload: JSON.parse(Buffer.from(payload, "base64").toString()) };
}

describe("private receipt", () => {
  const root = "/v1/apps/xenon";
  // A run's first signal is its generation × 32768; at depth 0 it names the one bucket, "".
  const wakeAll = (generation: number) => ({
    app: "app.example",
    generation: generation * 32768,
    prefixes: [""],
  });
  const day = 86_400_000;
  const inbox = { ticketId: "ticket-1", kanvilProjectId: "project-1" };

  async function setup(enabled = true) {
    vi.stubEnv(
      "INTAKE_APPS_JSON",
      JSON.stringify([
        {
          appId: "xenon",
          appleAppIds: [xenonAppleId],
          anonymousVerifiedReports: true,
          allowFollowing: enabled,
        },
      ]),
    );
    const backend = convexTest(schema, modules);
    const { submit } = await registerDevice(backend, "xenon", xenonAppleId);
    const rows = () => backend.run((ctx) => ctx.db.query("feedbackFollows").collect());
    const ack = (id: string, identity?: typeof inbox) =>
      backend.fetch(`/v1/feedback/${id}/ack`, {
        method: "POST",
        headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
        body: JSON.stringify({ ticketKey: "IN-1", inbox: identity }),
      });
    const revoke = (secret: string) =>
      backend.fetch(root + "/follow/revoke", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ secret }),
      });
    return { backend, submit, rows, ack, revoke };
  }

  async function publisherSetup(count = 1) {
    const { backend, submit, ack, revoke } = await setup();
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const config = {
      appSlug: "xenon",
      inboxId: randomUUID(),
      intake: "https://intake.example",
      kanvil: "https://tracker.example",
      publisherToken: "publisher",
      feedbackToken: "reader",
      relay: "https://wake.example",
      topic: "app.example",
      signalKey: "ab".repeat(32),
      keyId: "first",
      privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    };
    vi.stubEnv(
      "FEEDBACK_PUBLISHER_XENON",
      createHash("sha256").update(config.publisherToken).digest("hex"),
    );
    const devices = [];
    const targetId = randomUUID();
    const outcomes = new Map<string, Outcome>();
    let sendReport = submit;
    for (let i = 0; i < count; i++) {
      if (i && i % 10 === 0)
        sendReport = (await registerDevice(backend, "xenon", xenonAppleId)).submit;
      const device = followRequest();
      const ticketId = randomUUID();
      const { reportId } = await (await sendReport(makeReport({ follow: device.follow }))).json();
      expect((await ack(reportId, { ticketId, kanvilProjectId: config.inboxId })).status).toBe(200);
      devices.push(device);
      outcomes.set(ticketId, {
        reportId: ticketId,
        revision: 1,
        disposition: i ? "confirmed_duplicate" : "promoted",
        targetId,
        progress: "done",
      });
    }
    const commit = "b".repeat(40),
      anchor = "note-" + "1".repeat(32);
    const build = {
      channel: "testflight" as const,
      version: "1.2.0",
      number: "42",
      sha: "c".repeat(40),
      available: true,
      publishedAt: new Date(now - 1000).toISOString(),
      anchors: [anchor],
      hostedAnchors: [anchor],
    };
    const evidence: Evidence = {
      appSlug: "xenon",
      observedAt: now,
      main: build.sha,
      consistent: true,
      links: [{ targetId, commit, pr: 2, anchor }],
      changes: [{ commit, pr: 2, state: "present", anchors: [anchor], builds: [build] }],
    };
    const signals: unknown[] = [];
    const control = { failure: 0, relay: 202, beforeCommit: async () => {} };
    // Kanvil's change list: each cursor remembers the revisions it has listed.
    const cursors = new Map<string, Map<string, number>>();
    const reads: string[] = [];
    const send: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      const token = new Headers(init?.headers).get("authorization");
      if (url.origin === config.intake) {
        if (url.pathname.endsWith("/commit")) await control.beforeCommit();
        return backend.fetch(url.pathname, init);
      }
      if (url.origin === config.relay) {
        const body = JSON.parse(String(init?.body));
        const signed = ["v2", config.topic, body.generation, ...body.prefixes];
        const mac = createHmac("sha256", Buffer.from(config.signalKey, "hex"))
          .update(signed.join("\n"))
          .digest("hex");
        if (url.pathname !== "/v1/signal" || token !== "Bearer " + mac)
          return new Response(null, { status: 401 });
        signals.push(body);
        return new Response(null, { status: control.relay });
      }
      if (url.pathname === "/api/v1/projects/" + config.inboxId + "/feedback-outcomes") {
        if (token !== "Bearer reader") throw new Error("Unexpected request");
        if (control.failure) return new Response(null, { status: control.failure });
        const from = url.searchParams.get("cursor");
        const seen = from === null ? new Map<string, number>() : cursors.get(from);
        if (!seen) return new Response(null, { status: 410 });
        const cursor = "c" + cursors.size;
        cursors.set(cursor, new Map([...outcomes].map(([id, o]) => [id, o.revision])));
        const items = [...outcomes.values()]
          .filter((o) => seen.get(o.reportId) !== o.revision)
          .map(({ reportId, revision }) => ({ reportId, revision }));
        return Response.json({ items, cursor, hasMore: false });
      }
      const id = url.pathname.split("/").at(-2)!;
      reads.push(id);
      if (
        url.href !==
          config.kanvil +
            "/api/v1/projects/" +
            config.inboxId +
            "/tickets/" +
            id +
            "/feedback-outcome" ||
        token !== "Bearer reader"
      )
        throw new Error("Unexpected request");
      if (control.failure || !outcomes.has(id))
        return new Response(null, { status: control.failure || 404 });
      return Response.json(outcomes.get(id));
    };
    const run = () => publish(config, evidence, Date.now(), send);
    // The depth-0 bucket page; `sealed` counts the envelopes it serves for live receipts.
    const page = async () => (await backend.fetch(root + "/buckets/p")).json();
    const sealed = async () => {
      const follows = await backend.run((ctx) => ctx.db.query("feedbackFollows").collect());
      const encs = new Set(follows.map((f) => f.bucketPublication?.envelope.enc));
      return (await page()).envelopes.filter((e: { enc: string }) => encs.has(e.enc)).length;
    };
    /** The first receipt's current milestone. */
    const latest = async () =>
      JSON.parse(
        (await backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" })).receipts[0]
          .state!,
      ).events.at(-1);
    const key = publicKey.export({ format: "jwk" });
    const pin = Buffer.concat([
      Buffer.from([4]),
      Buffer.from(key.x!, "base64url"),
      Buffer.from(key.y!, "base64url"),
    ]).toString("base64");
    return {
      run,
      page,
      sealed,
      latest,
      devices,
      signals,
      control,
      config,
      evidence,
      build,
      outcomes,
      revoke,
      pin,
      backend,
      submit: sendReport,
      cursors,
      reads,
    };
  }

  it("reads only outcomes Kanvil lists as changed, and every outcome when the list fails", async () => {
    const { run, outcomes, reads, control, backend, cursors } = await publisherSetup(3);
    const ids = [...outcomes.keys()];
    const cursor = async () =>
      (await backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" })).cursor;
    const pass = async () => {
      reads.length = 0;
      await run();
      return reads.sort();
    };
    const change = (id: string) =>
      Object.assign(outcomes.get(id)!, { progress: "in_progress" }).revision++;
    // The first run has no cursor: it reads every outcome, then keeps the cursor it listed.
    expect(await pass()).toEqual([...ids].sort());
    expect(await cursor()).toBe("c0");
    change(ids[1]);
    expect(await pass()).toEqual([ids[1]]);
    // A failed commit leaves the cursor, so the next run reads the change again.
    change(ids[2]);
    control.beforeCommit = async () => {
      throw new Error("Intake down");
    };
    await expect(run()).rejects.toThrow();
    expect(await cursor()).toBe("c1");
    control.beforeCommit = async () => {};
    expect(await pass()).toEqual([ids[2]]);
    // A 410 for a foreign cursor reads every outcome and clears the cursor.
    cursors.clear();
    expect(await pass()).toEqual([...ids].sort());
    expect(await cursor()).toBeUndefined();
    expect(await pass()).toEqual([...ids].sort());
    expect(await cursor()).toBe("c0");
  });

  it("counts follows still waiting for the bridge's inbox acknowledgement", async () => {
    const { run, submit } = await publisherSetup();
    expect(await run()).toEqual({ awaiting: 0 });
    await submit(makeReport({ follow: followRequest().follow }));
    expect(await run()).toEqual({ awaiting: 1 });
  });

  it("publishes the same private history to two devices after a missed beta rebuild", async () => {
    const { run, page, signals, evidence, build, devices, pin } = await publisherSetup(2);
    await run();
    build.number = "43";
    await run();
    evidence.changes[0].builds.push({ ...build, channel: "store" });
    await run();
    const snapshot = await page();
    expect(snapshot).toEqual(await page());
    // Each run commits the depth-0 bucket: two sealed entries and 62 dummies.
    expect(snapshot.envelopes).toHaveLength(64);
    expect(signals).toEqual([1, 2, 3].map(wakeAll));
    for (const envelope of snapshot.envelopes) {
      expect(Object.keys(envelope).sort()).toEqual(["ciphertext", "enc", "keyId", "version"]);
      expect(envelope.ciphertext).toHaveLength(4096);
    }

    for (const { key } of devices) {
      const matches = await Promise.allSettled(
        snapshot.envelopes.map((item: SealedUpdate) => openUpdate(key, pin, item)),
      );
      const opened = matches.flatMap((m) => (m.status === "fulfilled" ? [m.value] : []));
      expect(opened).toHaveLength(1);
      expect(opened[0].revision).toBe(3);
      expect(opened[0].payload.events).toMatchObject([
        { stage: "accepted" },
        { channels: [{ build: "42" }] },
        { channels: [{ build: "43" }] },
        {
          stage: "available",
          channels: [
            { channel: "testflight", build: "43" },
            { channel: "store", build: "43" },
          ],
        },
      ]);
    }
  });

  it("reseals every slot under a rotated publisher key without waking devices", async () => {
    const { run, page, config, signals } = await publisherSetup(17);
    await run();
    const replacement = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    config.keyId = "next";
    config.privatePem = replacement.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    await run();
    const { envelopes } = await page();
    expect(new Set(envelopes.map((e: { keyId: string }) => e.keyId))).toEqual(new Set(["next"]));
    expect(signals).toHaveLength(1);
  });

  it("retries a lost wake without publishing twice or advancing on a failed read", async () => {
    const { run, control, signals, page } = await publisherSetup();
    control.relay = 503;
    await expect(run()).rejects.toThrow("Relay unavailable");
    const first = await page();
    control.relay = 409;
    await run();
    await run();
    control.failure = 503;
    await expect(run()).rejects.toThrow("Lifecycle unavailable");
    expect(await page()).toEqual(first);
    expect(signals).toEqual(Array(2).fill(wakeAll(1)));
  });

  it("splits a wake past 512 buckets into signals a retry repeats, never one for all", async () => {
    const { run, backend, signals, control } = await publisherSetup(0);
    // A head already at depth 10: 1024 buckets, 513 of them alerting.
    await backend.run((ctx) =>
      ctx.db.insert("feedbackFeeds", {
        appSlug: "xenon",
        generation: 0,
        observedAt: 0,
        depth: 10,
      }),
    );
    const dummies = [];
    for (let i = 0; i < 64; i++) dummies.push(await dummyFeedbackUpdate("first"));
    const buckets = Array.from({ length: 1024 }, (_, i) => i.toString(2).padStart(10, "0"));
    for (const [i, bucket] of buckets.entries()) {
      const body = { generation: i + 1, observedAt: 0, changes: i < 513, bucket, dummies };
      expect(
        await backend.mutation(internal.feed.commit, { appSlug: "xenon", ...body, entries: [] }),
      ).toBe(true);
    }
    control.relay = 503;
    await expect(run()).rejects.toThrow("Relay unavailable");
    control.relay = 202;
    await run();
    const chunk = (i: number) => ({
      app: "app.example",
      generation: 1024 * 32768 + i,
      prefixes: buckets.slice(512 * i, i ? 513 : 512),
    });
    expect(signals).toEqual([chunk(0), chunk(0), chunk(1)]);
    // Seeding 1024 buckets through the commit mutation takes seconds, within the 30-second budget.
  }, 20_000);

  it("wakes devices only when a report gains a milestone the app alerts on", async () => {
    const { run, backend, outcomes, signals, control, build, latest } = await publisherSetup();
    const [outcome] = outcomes.values();
    const set = (next: Partial<Outcome>) =>
      Object.assign(outcome, { targetId: undefined, progress: undefined, ...next }).revision++;
    build.available = false;
    await run();
    expect(await latest()).toEqual({ stage: "fixReady", channels: [] });
    outcome.revision++;
    await run();
    await run();
    for (const reason of ["cannot_reproduce", "out_of_scope", "no_action"]) {
      set({ disposition: "closed", reason });
      await run();
      expect(await latest()).toEqual({ stage: "closedWithoutFix", reason, channels: [] });
    }
    control.failure = 403;
    await run();
    control.failure = 0;
    const targetId = randomUUID();
    set({ disposition: "promoted", targetId, progress: "in_progress" });
    control.relay = 503;
    await expect(run()).rejects.toThrow("Relay unavailable");
    control.relay = 202;
    outcome.revision++;
    await run();
    set({ disposition: "promoted", targetId, progress: "cancelled" });
    await run();
    await run();
    expect(await latest()).toEqual({
      stage: "closedWithoutFix",
      reason: "no_action",
      channels: [],
    });
    expect(
      (await backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" })).generation,
    ).toBe(9);
    expect(signals).toEqual([3, 4, 5, 7, 8, 9].map(wakeAll));
  });

  it("drops revoked envelopes when revocation races publication and keeps the rest until receipt expiry", async () => {
    const feed = await publisherSetup(2);
    const { run, devices, control, sealed, revoke, build, evidence } = feed;
    vi.setSystemTime((evidence.observedAt = now + 100 * day));
    await run();
    expect(await sealed()).toBe(2);
    control.beforeCommit = async () => {
      await revoke(devices[0].secret);
    };
    build.available = false;
    await expect(run()).rejects.toThrow("Intake unavailable");
    expect(await sealed()).toBe(1);
    // The refused commit changed neither the kept receipt nor its envelope.
    const [expiresAt] = await validity(feed);
    expect(expiresAt).toBe(now + 190 * day);
    vi.setSystemTime(expiresAt - 1);
    expect(await sealed()).toBe(1);
    vi.setSystemTime(expiresAt);
    expect(await sealed()).toBe(0);
  });

  /** Each receipt's validity, once its row, its envelope and its sealed payload agree on it. */
  async function validity({ backend, devices, pin }: Awaited<ReturnType<typeof publisherSetup>>) {
    const rows = await backend.run((ctx) => ctx.db.query("feedbackFollows").collect());
    for (const { publicKey, expiresAt, bucketPublication } of rows) {
      const { key } = devices.find((d) => d.follow.publicKey === publicKey)!;
      const { envelope, validUntil } = bucketPublication!;
      const { payload } = await openUpdate(key, pin, envelope);
      expect([validUntil, payload.expiresAt]).toEqual([expiresAt, expiresAt]);
    }
    return rows.map((row) => row.expiresAt);
  }

  it("keeps an open report's updates going, then expires it 90 days after its fix", async () => {
    const feed = await publisherSetup();
    const { run, outcomes, evidence, build, latest, sealed, backend } = feed;
    const [outcome] = outcomes.values();
    const at = (days: number) => vi.setSystemTime((evidence.observedAt = now + days * day));
    outcome.progress = "open";
    await run();
    expect(await validity(feed)).toEqual([Number.MAX_SAFE_INTEGER]);

    at(200);
    await backend.mutation(internal.cleanup.prune, {});
    outcome.progress = "done";
    outcome.revision++;
    await run();
    expect((await latest()).stage).toBe("available");
    expect(await validity(feed)).toEqual([now + 290 * day]);
    // Neither the same evidence nor a rebuild of the same fix restarts the 90 days.
    at(230);
    await run();
    build.number = "43";
    await run();
    expect((await latest()).channels[0].build).toBe("43");
    expect(await validity(feed)).toEqual([now + 290 * day]);

    // The page and the sweep both keep the receipt until its expiry and both drop it then.
    vi.setSystemTime(now + 289 * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await sealed()).toBe(1);
    vi.setSystemTime(now + 290 * day);
    expect(await sealed()).toBe(0);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await validity(feed)).toEqual([]);
  });

  it.each([
    ["testflight", "store"],
    ["store", "testflight"],
  ] as const)(
    "expires a fix on %s only once it has also been on %s for 90 days, when both are live",
    async (first, second) => {
      const feed = await publisherSetup();
      const { run, evidence, build, latest, sealed, signals, backend } = feed;
      const at = (days: number) => vi.setSystemTime((evidence.observedAt = now + days * day));
      const [fix] = evidence.changes;
      fix.builds = [{ ...build, channel: first }];
      await run();
      expect(await validity(feed)).toEqual([now + 90 * day]);

      // The second channel goes live with another change: the 90 days stop, with no event or wake.
      at(80);
      const before = await latest();
      const other = { commit: "e".repeat(40), pr: 9, anchors: ["note-" + "2".repeat(32)] };
      evidence.changes.push({
        ...other,
        state: "present",
        builds: [
          { ...build, channel: second, anchors: other.anchors, hostedAnchors: other.anchors },
        ],
      });
      await run();
      expect(await validity(feed)).toEqual([Number.MAX_SAFE_INTEGER]);
      expect(await latest()).toEqual(before);
      expect(signals).toEqual([wakeAll(1)]);

      // Past the first channel's 90 days the receipt still gets the second channel's update.
      at(200);
      await backend.mutation(internal.cleanup.prune, {});
      fix.builds.push({ ...build, channel: second });
      await run();
      expect((await latest()).channels).toHaveLength(2);
      expect(signals).toEqual([1, 3].map(wakeAll));
      expect(await validity(feed)).toEqual([now + 290 * day]);
      // Neither the same evidence nor a rebuild of the same fix restarts the 90 days.
      at(230);
      await run();
      fix.builds[1].number = "43";
      await run();
      expect(await validity(feed)).toEqual([now + 290 * day]);

      vi.setSystemTime(now + 290 * day);
      expect(await sealed()).toBe(0);
      await backend.mutation(internal.cleanup.prune, {});
      expect(await validity(feed)).toEqual([]);
    },
  );

  it("starts the 90 days at each final status and stops them when a report reopens", async () => {
    const feed = await publisherSetup();
    const { run, outcomes, evidence, latest } = feed;
    const [outcome] = outcomes.values();
    evidence.links = [];
    evidence.finished = [outcome.targetId!];
    const open = Number.MAX_SAFE_INTEGER;
    const steps: [number, Partial<Outcome>, string, number][] = [
      [0, { progress: "done" }, "resolved", now + 90 * day],
      [80, { progress: "in_progress" }, "inProgress", open],
      [200, { progress: "cancelled" }, "closedWithoutFix", now + 290 * day],
      [210, { progress: "done" }, "resolved", now + 300 * day],
      [220, { progress: "open" }, "ticketCreated", open],
    ];
    for (const [days, next, stage, expiresAt] of steps) {
      vi.setSystemTime((evidence.observedAt = now + days * day));
      Object.assign(outcome, next).revision++;
      await run();
      expect((await latest()).stage).toBe(stage);
      expect(await validity(feed), stage).toEqual([expiresAt]);
    }
  });

  it("extends receipts issued under the 90-day rule on the first run, with no wake or event", async () => {
    const feed = await publisherSetup(2);
    const { run, outcomes, evidence, signals, backend } = feed;
    const [, closed] = outcomes.values();
    [...outcomes.values()][0].progress = "open";
    Object.assign(closed, { disposition: "closed", reason: "no_action", targetId: undefined });
    await run();
    const follows = () => backend.run((ctx) => ctx.db.query("feedbackFollows").collect());
    const events = async () =>
      (await follows()).map((f) => JSON.parse(f.bucketPublication!.state).events);
    const before = await events();
    // What the old rule stored: 90 days from admission, and no record of the final status's time.
    await backend.run(async (ctx) => {
      for (const { _id, bucketPublication: p } of await ctx.db.query("feedbackFollows").collect()) {
        const { closedAt: _, ...state } = JSON.parse(p!.state);
        const validUntil = now + 90 * day;
        await ctx.db.patch(_id, {
          expiresAt: validUntil,
          bucketPublication: { ...p!, state: JSON.stringify(state), validUntil },
        });
      }
    });
    vi.setSystemTime((evidence.observedAt = now + 89 * day));
    await run();
    expect(await validity(feed)).toEqual([Number.MAX_SAFE_INTEGER, now + 179 * day]);
    expect(await events()).toEqual(before);
    expect(signals).toEqual([wakeAll(1)]);
  });

  it("publishes newer corrections for reopening, reversion, reassignment and access loss", async () => {
    const { run, backend, outcomes, evidence, build, control } = await publisherSetup();
    const outcome = [...outcomes.values()][0];
    async function check(generation: number, stage: string) {
      await run();
      const scan = await backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" });
      expect(scan.generation).toBe(generation);
      expect(JSON.parse(scan.receipts[0].state!).events.at(-1).stage).toBe(stage);
    }
    await check(1, "available");
    build.available = false;
    await check(2, "fixReady");
    evidence.changes[0].state = "removed";
    await check(3, "ticketCreated");
    outcome.progress = "in_progress";
    outcome.revision++;
    await check(4, "inProgress");
    evidence.changes[0].state = "present";
    outcome.targetId = randomUUID();
    outcome.disposition = "confirmed_duplicate";
    outcome.progress = "done";
    outcome.revision++;
    await check(5, "confirmedExisting");
    outcome.revision--;
    await expect(run()).rejects.toThrow("Invalid lifecycle revision");
    outcomes.set(outcome.reportId, {
      reportId: outcome.reportId,
      revision: 4,
      disposition: "closed",
      reason: "cannot_reproduce",
    });
    await check(6, "closedWithoutFix");
    control.failure = 403;
    await check(7, "accepted");
  });

  it("corrects a stored report when its merge also carries another ticket's note", async () => {
    const { run, evidence, backend } = await publisherSetup();
    const stage = async () => {
      await run();
      const scan = await backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" });
      return JSON.parse(scan.receipts[0].state!).events.at(-1).stage;
    };
    const { links } = evidence;
    evidence.links = [];
    expect(await stage()).toBe("ticketCreated");
    evidence.links = links;
    const sibling = {
      ...evidence.changes[0],
      anchors: ["note-" + "2".repeat(32)],
      builds: [],
    };
    evidence.changes.unshift(sibling);
    expect(await stage()).toBe("available");
    sibling.state = "removed";
    evidence.changes[1].builds = [];
    expect(await stage()).toBe("fixReady");
    // The same pull request at another commit is a different merge.
    sibling.commit = "d".repeat(40);
    expect(await stage()).toBe("ticketCreated");
  });

  it("suppresses ambiguous release and merge claims", async () => {
    const { run, evidence, latest } = await publisherSetup();
    const change = evidence.changes[0];
    change.builds.push({ ...change.builds[0], number: "43" });
    await run();
    expect(await latest()).toEqual({ stage: "fixReady", channels: [] });
    evidence.links.push({ ...evidence.links[0], pr: 3 });
    await run();
    expect(await latest()).toEqual({ stage: "ticketCreated", channels: [] });
  });

  it("publishes a skipped note's release without a note, only from its own fragment's record", async () => {
    const { run, evidence, build, signals, latest } = await publisherSetup();
    const release = { channel: "testflight", version: "1.2.0", build: "42" };
    const [link] = evidence.links;
    const [noted] = evidence.changes;
    // One merge carries a fragment with a note and one that skipped its note.
    noted.fragment = link.fragment = "XEN-1.json";
    evidence.changes.push({
      ...noted,
      fragment: "XEN-2.json",
      state: "skipped",
      anchors: [],
      builds: [{ ...build, anchors: [], hostedAnchors: [] }],
    });
    await run();
    expect(await latest()).toEqual({
      stage: "available",
      channels: [{ ...release, note: link.anchor }],
    });
    evidence.links = [{ ...link, fragment: "XEN-2.json", anchor: null }];
    const available = { stage: "available", channels: [release] };
    await run();
    await run();
    expect(await latest()).toEqual(available);
    expect(signals).toEqual([1, 2].map(wakeAll));

    const proven = structuredClone(evidence);
    const refusals: [string, (skipped: Evidence["changes"][number]) => unknown][] = [
      ["ticketCreated", (c) => (c.state = "present")],
      ["ticketCreated", (c) => (c.state = "removed")],
      ["ticketCreated", (c) => (c.state = "ambiguous")],
      ["ticketCreated", (c) => (c.anchors = [link.anchor!])],
      ["ticketCreated", (c) => evidence.changes.push(c)],
      ["ticketCreated", () => delete evidence.links[0].fragment],
      ["fixReady", (c) => (c.builds[0].available = false)],
      ["fixReady", (c) => (c.builds[0].sha = "unverified")],
      ["fixReady", (c) => (c.builds[0].publishedAt = new Date(now + 1).toISOString())],
      ["fixReady", () => (evidence.consistent = false)],
    ];
    for (const [stage, change] of refusals) {
      Object.assign(evidence, structuredClone(proven));
      change(evidence.changes[1]);
      await run();
      expect(await latest(), String(change)).toEqual({ stage, channels: [] });
    }
    Object.assign(evidence, proven);
    await run();
    expect(await latest()).toEqual(available);
  });

  it("publishes a fix from before note anchors without a note, never past another build's notes", async () => {
    const { run, evidence, build, latest } = await publisherSetup();
    const [link] = evidence.links;
    build.anchors = build.hostedAnchors = [];
    // Without a fragment, a build has to name the link's note.
    await run();
    expect(await latest()).toEqual({ stage: "fixReady", channels: [] });
    evidence.changes[0].fragment = link.fragment = "XEN-1.json";
    await run();
    expect(await latest()).toEqual({
      stage: "available",
      channels: [{ channel: "testflight", version: "1.2.0", build: "42" }],
    });
    build.anchors = ["note-" + "2".repeat(32)];
    await run();
    expect(await latest()).toEqual({ stage: "fixReady", channels: [] });
  });

  it("resolves a finished ticket that needs no app change, and wakes once", async () => {
    const { run, evidence, outcomes, signals, latest } = await publisherSetup();
    const [outcome] = outcomes.values();
    const { links } = evidence;
    evidence.links = [];
    await run();
    expect(await latest()).toEqual({ stage: "ticketCreated", channels: [] });
    evidence.finished = [outcome.targetId!];
    await run();
    await run();
    expect(await latest()).toEqual({ stage: "resolved", channels: [] });
    outcome.progress = "open";
    outcome.revision++;
    await run();
    expect(await latest()).toEqual({ stage: "ticketCreated", channels: [] });
    expect(signals).toEqual([1, 2, 3].map(wakeAll));
    // A link means an app change, even one whose merge proves nothing.
    outcome.progress = "done";
    outcome.revision++;
    evidence.links = links;
    evidence.changes[0].state = "removed";
    await run();
    expect(await latest()).toEqual({ stage: "ticketCreated", channels: [] });
  });

  const bucketOf = (publicKey: string, depth: number) =>
    createHash("sha256")
      .update(Buffer.from(publicKey, "base64url"))
      .digest()[0]
      .toString(2)
      .padStart(8, "0")
      .slice(0, depth);

  it("reseals and wakes only the bucket whose report changed", async () => {
    const { run, backend, devices, outcomes, signals, control } = await publisherSetup(140);
    const buckets = ["000", "001", "010", "011", "100", "101", "110", "111"];
    await run();
    expect(signals).toEqual([{ app: "app.example", generation: 8 * 32768, prefixes: buckets }]);
    const read = (bucket: string, headers?: HeadersInit) =>
      backend.fetch(root + "/buckets/p" + bucket, { headers });
    const etags = new Map<string, string>();
    for (const bucket of buckets) {
      const response = await read(bucket);
      expect((await response.json()).envelopes).toHaveLength(64);
      etags.set(bucket, response.headers.get("etag")!);
    }

    const home = bucketOf(devices[0].follow.publicKey, 3);
    const [outcome] = outcomes.values();
    Object.assign(outcome, { progress: "in_progress" }).revision++;
    control.relay = 503;
    await expect(run()).rejects.toThrow("Relay unavailable");
    control.relay = 202;
    await run();
    const wake = { app: "app.example", generation: 9 * 32768, prefixes: [home] };
    expect(signals.slice(1)).toEqual([wake, wake]);
    for (const bucket of buckets)
      expect((await read(bucket, { "if-none-match": etags.get(bucket)! })).status).toBe(
        bucket === home ? 200 : 304,
      );
  });

  // Commits buckets the way the publisher does, with real-shaped synthetic entries.
  function bucketPublisher(backend: Awaited<ReturnType<typeof publisherSetup>>["backend"]) {
    const post = async (operation: string, body?: unknown) =>
      backend.fetch("/v1/publisher/xenon/" + operation, {
        method: "POST",
        headers: { authorization: "Bearer publisher" },
        ...(body !== undefined && { body: JSON.stringify(body) }),
      });
    const real = new Map<string, string>();
    async function commit(bucket: string) {
      const scan = await (await post("scan", { bucket })).json();
      const entries = [];
      for (const { publicKey, inbox, expiresAt } of scan.receipts) {
        const envelope = await dummyFeedbackUpdate("first");
        real.set(envelope.enc, bucket);
        entries.push({ publicKey, inbox, expiresAt, state: "{}", validUntil: expiresAt, envelope });
      }
      const dummies = [];
      for (let i = 0; i < 64; i++) dummies.push(await dummyFeedbackUpdate("first"));
      const generation = scan.generation + 1;
      const body = { generation, observedAt: Date.now(), changes: true, bucket, dummies, entries };
      return { scan, status: (await post("commit", body)).status };
    }
    return { commit, real };
  }

  it("pads each bucket to 64 slots and moves readers to a deeper bucket as receipts grow", async () => {
    expect([depthFor(40, 0), depthFor(41, 0), depthFor(140, 0), depthFor(1, 3)]).toEqual([
      0, 1, 3, 3,
    ]);
    const { backend, devices, revoke } = await publisherSetup(140);
    // Open receipts older than 90 days still count toward the depth.
    vi.setSystemTime(now + 200 * day);
    await backend.mutation(internal.cleanup.prune, {});
    const { commit, real } = bucketPublisher(backend);
    const read = (bucket: string, headers?: HeadersInit) =>
      backend.fetch(root + "/buckets/p" + bucket, { headers });

    expect(await (await backend.fetch(root + "/buckets")).json()).toEqual({ depth: 0 });
    const shallow = await commit("");
    expect([shallow.scan.depth, shallow.scan.receipts, shallow.status]).toEqual([3, [], 409]);
    const buckets = ["000", "001", "010", "011", "100", "101", "110", "111"];
    expect((await commit("000")).status).toBe(200);
    expect(await (await backend.fetch(root + "/buckets")).json()).toEqual({ depth: 3 });
    expect((await read("")).status).toBe(409);
    expect((await read("001")).status).toBe(409);
    for (const bucket of buckets.slice(1)) expect((await commit(bucket)).status).toBe(200);

    const pages = new Map<string, Response>();
    for (const bucket of buckets) pages.set(bucket, await read(bucket));
    let served = 0;
    for (const [bucket, response] of pages) {
      expect(response.headers.get("cache-control")).toBe("public, max-age=60, must-revalidate");
      const { envelopes } = await response.json();
      expect(envelopes).toHaveLength(64);
      const mine = envelopes.filter((e: { enc: string }) => real.get(e.enc) === bucket);
      expect(mine.length).toBe(
        devices.filter((d) => bucketOf(d.follow.publicKey, 3) === bucket).length,
      );
      served += mine.length;
    }
    expect(served).toBe(140);

    // A commit rewrites only its own bucket; a revoked receipt's slot becomes a dummy.
    const etag = (bucket: string) => pages.get(bucket)!.headers.get("etag")!;
    expect((await read("001", { "if-none-match": etag("001") })).status).toBe(304);
    const target = devices[0];
    const home = bucketOf(target.follow.publicKey, 3);
    const other = buckets.find((b) => b !== home)!;
    expect((await commit(home)).status).toBe(200);
    expect((await read(other, { "if-none-match": etag(other) })).status).toBe(304);
    expect((await read(home, { "if-none-match": etag(home) })).status).toBe(200);
    expect((await revoke(target.secret)).status).toBe(200);
    const after = (await (await read(home)).json()).envelopes;
    expect(after).toHaveLength(64);

    // Follows stored before bucket keys gain one from the cleanup cron.
    const [row] = await backend.run((ctx) => ctx.db.query("feedbackFollows").take(1));
    await backend.run((ctx) => ctx.db.patch(row._id, { bucket: undefined }));
    await backend.mutation(internal.cleanup.prune, {});
    expect((await backend.run((ctx) => ctx.db.get(row._id)))!.bucket).toBe(row.bucket);
  });

  it("serves one anonymous depth without credentials or query parameters", async () => {
    const { backend } = await setup();
    const path = root + "/buckets";
    const page = await backend.fetch(path);
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")).toContain("public, max-age=60");
    expect(await page.json()).toEqual({ depth: 0 });
    for (const headers of [{ cookie: "a=b" }, { authorization: "Bearer secret" }] as HeadersInit[])
      expect((await backend.fetch(path, { headers })).status).toBe(400);
    expect((await backend.fetch(path + "?id=1")).status).toBe(400);
  });

  it("authenticates a hyphenated publisher with a padded uppercase digest", async () => {
    const backend = convexTest(schema, modules);
    const app = { appId: "example-app", allowFollowing: true };
    vi.stubEnv("INTAKE_APPS_JSON", JSON.stringify([app]));
    const scan = (token: string) =>
      backend.fetch("/v1/publisher/example-app/scan", {
        method: "POST",
        headers: { authorization: "Bearer " + token },
        body: JSON.stringify({ bucket: "" }),
      });
    const digest = createHash("sha256").update("publisher").digest("hex");
    vi.stubEnv("FEEDBACK_PUBLISHER_EXAMPLE_APP", `  ${digest.toUpperCase()}  `);
    expect((await scan(operatorToken)).status).toBe(401);
    expect((await scan("publisher")).status).toBe(200);

    // A second app using the same environment name must never share the credential.
    vi.stubEnv("INTAKE_APPS_JSON", JSON.stringify([app, { ...app, appId: "example_app" }]));
    expect((await scan("publisher")).status).toBe(401);
  });

  it.each([
    ["defer", 4096, 204],
    ["ack", 16384, 200],
    ["follow/revoke", 128, 200],
  ] as const)(
    "rejects oversized %s before changing the report or receipt",
    async (route, limit, status) => {
      const { backend, submit, rows } = await setup();
      const { follow, secret } = followRequest();
      const accepted = await submit(makeReport({ follow }));
      const { reportId } = await accepted.json();
      const revoke = route === "follow/revoke";
      const path = revoke ? root + "/follow/revoke" : `/v1/feedback/${reportId}/${route}`;
      const body = JSON.stringify(
        revoke ? { secret } : route === "ack" ? { ticketKey: "IN-1", inbox } : {},
      );
      const post = (length: number) =>
        backend.fetch(path, {
          method: "POST",
          headers: revoke ? {} : { authorization: `Bearer ${operatorToken}` },
          body: body.padEnd(length),
        });

      const rejected = await post(limit + 1);
      expect(rejected.status).toBe(400);
      expect(await rejected.json()).toEqual({ error: "body_too_large" });
      expect(await rows()).toHaveLength(1);
      expect(
        await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
      ).toEqual([reportId]);
      expect((await post(limit)).status).toBe(status);
      await backend.finishAllScheduledFunctions(vi.runAllTimers);
    },
  );

  it("binds the receipt to the attested report and exact inbox across cleanup", async () => {
    const { backend, submit, rows, ack } = await setup();
    const { follow, secret } = followRequest();
    const report = makeReport({ follow, installId: undefined });
    const first = await submit(report);
    expect(first.status).toBe(202);
    const accepted = await first.json();
    expect(accepted).toMatchObject({ follow: "accepted" });
    expect(await (await submit(report)).json()).toEqual(accepted);
    expect(
      (
        await submit({
          ...report,
          follow: { ...follow, publicKey: followRequest().follow.publicKey },
        })
      ).status,
    ).toBe(409);
    expect((await submit({ ...report, follow: undefined })).status).toBe(409);
    // Disabling new follows must not strand a receipt already accepted for delivery.
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig());
    const pending = await backend.query(internal.feedback.listPending, { limit: 1 });
    expect(pending[0]).toMatchObject({ requiresInboxIdentity: true });
    for (const value of [follow.verifier, follow.publicKey, secret])
      expect(JSON.stringify(pending)).not.toContain(value);
    expect((await ack(accepted.reportId)).status).toBe(400);
    expect((await ack(accepted.reportId, inbox)).status).toBe(200);
    expect((await ack(accepted.reportId, { ...inbox, ticketId: "different" })).status).toBe(409);
    vi.setSystemTime(now + 8 * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await backend.run((ctx) => ctx.db.query("feedbackReports").collect())).toEqual([]);
    const saved = await rows();
    expect(saved).toHaveLength(1);
    expect(saved[0]).toMatchObject({ inbox, publicKey: follow.publicKey });
    for (const value of [secret, report.title, report.body, report.diagnostics])
      expect(JSON.stringify(saved)).not.toContain(value);
    expect(await (await submit(report)).json()).toEqual(accepted);
    expect(await backend.query(internal.feedback.listPending, { limit: 1 })).toEqual([]);
  });

  it("revokes only the matching receipt and never revives it on retry", async () => {
    const { submit, rows, revoke } = await setup();
    const a = followRequest(),
      b = followRequest();
    const report = makeReport({ follow: a.follow });
    for (const item of [report, makeReport({ follow: b.follow })])
      expect((await submit(item)).status).toBe(202);
    expect((await revoke(a.follow.verifier)).status).toBe(200);
    expect(await rows()).toHaveLength(2);
    expect((await revoke(a.secret)).status).toBe(200);
    expect((await revoke(a.secret)).status).toBe(200);
    expect(await (await submit(report)).json()).toMatchObject({ follow: "withoutFollow" });
    expect((await rows()).map((row) => row.publicKey)).toEqual([b.follow.publicKey]);
  });

  it("never queues a late retry twice, whether its receipt is live or expired", async () => {
    const { backend, submit, rows, ack } = await setup();
    const report = makeReport({ follow: followRequest().follow });
    const first = await submit(report);
    expect(first.status).toBe(202);
    expect((await ack((await first.json()).reportId, inbox)).status).toBe(200);
    vi.setSystemTime(now + 91 * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await (await submit(report)).json()).toMatchObject({ follow: "accepted" });
    const [{ _id }] = await rows();
    await backend.run((ctx) => ctx.db.patch(_id, { expiresAt: now + 91 * day }));
    expect((await submit(report)).status).toBe(409);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await rows()).toEqual([]);
    expect((await submit(report)).status).toBe(409);
    expect(await backend.query(internal.feedback.listPending, { limit: 1 })).toEqual([]);
  });

  it("refuses the attestation identity as a recipient", async () => {
    const { backend, submit, rows } = await setup();
    const key = await backend.run((ctx) => ctx.db.query("attestKeys").unique());
    const { follow } = followRequest();
    const report = makeReport({ follow });
    expect(
      (await submit({ ...report, follow: { ...follow, publicKey: key!.publicKey } })).status,
    ).toBe(401);
    expect(await rows()).toEqual([]);
    expect((await submit(report)).status).toBe(202);
  });

  it("requires verified native admission and explicit app enablement", async () => {
    const { backend, submit, rows } = await setup(false);
    const report = makeReport({ follow: followRequest().follow });
    expect(
      (await backend.fetch(root + "/feedback", { method: "POST", body: JSON.stringify(report) }))
        .status,
    ).toBe(401);
    expect((await submit({ ...report, client: { platform: "web" } })).status).toBe(401);
    expect(await (await submit(report)).json()).toMatchObject({ follow: "withoutFollow" });
    expect(await rows()).toEqual([]);
  });
});
