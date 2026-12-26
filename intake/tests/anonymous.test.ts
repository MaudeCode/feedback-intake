import { describe, expect, it, vi } from "vitest";
import { createHash, randomUUID } from "node:crypto";
import {
  type Backend,
  imageAttachment,
  upload,
  createBackend,
  registerDevice,
  makeReport,
  operatorToken,
  leonidaAppleId,
  xenonAppleId,
  storedReports,
  appsConfig,
} from "./intakeFixture";

async function exportedPending(backend: Backend, appId: string) {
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
    const backend = createBackend();
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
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
        attachments: [imageAttachment()],
      }),
    );
    expect(fresh.status).toBe(202);
    const accepted = (await fresh.json()) as {
      reportId: string;
      attachments: Array<{ uploadToken: string }>;
    };
    expect(
      (await upload(backend, accepted.reportId, accepted.attachments[0]!.uploadToken)).status,
    ).toBe(200);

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
    const backend = createBackend();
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
    const backend = createBackend();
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
    const backend = createBackend();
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
