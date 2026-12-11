import { createHash, randomUUID } from "node:crypto";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api, internal } from "../convex/_generated/api";
import schema from "../convex/schema";
import { createAuthority, createDevice, type Authority } from "./appAttestDevice";

const modules = import.meta.glob("../convex/**/*.ts");
const operatorToken = "synthetic-operator-token";
const operatorHash = createHash("sha256").update(operatorToken).digest("hex");
const xenonAppleId = "TEAM123456.dev.kil.xenon";
const leonidaAppleId = "TEAM123456.dev.kil.leonidaatlas";
const now = 1_800_000_000_000;

const appsConfig = JSON.stringify([
  { appId: "xenon", appleAppIds: [xenonAppleId] },
  { appId: "leonida", appleAppIds: [leonidaAppleId] },
]);

let authority: Authority;

beforeEach(async () => {
  vi.useFakeTimers({ now });
  authority = await createAuthority(now);
  vi.stubEnv("FEEDBACK_OPERATOR_TOKEN_SHA256", operatorHash);
  vi.stubEnv("INTAKE_APPS_JSON", appsConfig);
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
