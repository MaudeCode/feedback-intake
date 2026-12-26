import { makeFunctionReference } from "convex/server";
import { describe, expect, it, vi } from "vitest";

import { api, internal } from "../convex/_generated/api";
import {
  expectError,
  storedReports,
  now,
  png,
  upload,
  imageAttachment,
  createBackend,
  registerDevice,
  makeReport,
  operatorToken,
  xenonAppleId,
} from "./intakeFixture";

function diagnostics(frames: string[] = []) {
  return [
    {
      kind: "crash",
      start: "2026-12-10T00:00:00Z",
      end: "2026-12-10T01:00:00Z",
      build: "42",
      frames,
    },
  ];
}
const diagnosticReport = () =>
  makeReport({ client: { platform: "ios", diagnosticReports: diagnostics() } });
const imageReport = (bytes = png) => makeReport({ attachments: [imageAttachment(bytes)] });

async function acceptedImage(
  submit: Awaited<ReturnType<typeof registerDevice>>["submit"],
  bytes = png,
) {
  const response = await submit(imageReport(bytes));
  expect(response.status).toBe(202);
  const {
    reportId,
    attachments: [slot],
  } = await response.json();
  expect(slot).toMatchObject({
    status: "accepted",
    uploadToken: expect.any(String),
    expiresAt: Date.now() + 30 * 60_000,
  });
  return { reportId, token: slot.uploadToken };
}

async function openUpload(bytes = png) {
  const backend = createBackend();
  const { submit } = await registerDevice(backend, "xenon", xenonAppleId);
  const { reportId, token: issued } = await acceptedImage(submit, bytes);
  const put = (body = bytes, length = body.length, token = issued) =>
    upload(backend, reportId, token, body, length);
  const pending = () => backend.query(internal.feedback.listPending, { limit: 1 });
  return { backend, submit, put, pending, reportId };
}

describe("attachments", () => {
  it("fingerprints diagnostic changes without decoding the stored JSON again", async () => {
    const backend = createBackend();
    const { submit } = await registerDevice(backend, "xenon", xenonAppleId);
    const reports = diagnostics(["mémoire + 1"]);
    const report = makeReport({ client: { platform: "ios", diagnosticReports: reports } });
    const decode = vi.spyOn(TextDecoder.prototype, "decode");
    try {
      expect((await submit(report)).status).toBe(202);
      expect(decode).not.toHaveReturnedWith(JSON.stringify(reports));
    } finally {
      decode.mockRestore();
    }
    reports[0].frames[0] = "mémoire + 2";
    await expectError(await submit(report), 409, "idempotency_conflict");
    expect(await storedReports(backend, "xenon")).toHaveLength(1);
  });

  it("keeps unverified text while refusing images and rejects unverified diagnostics", async () => {
    const backend = createBackend();

    // Unverified report with attachment accepts text and refuses the attachment with reason "tier".
    const unverifiedRes = await backend.fetch("/v1/apps/xenon/feedback", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(
        makeReport({
          client: { platform: "web" },
          attachments: [imageAttachment()],
        }),
      ),
    });
    expect(unverifiedRes.status).toBe(202);
    const unverifiedJson = (await unverifiedRes.json()) as {
      reportId: string;
      attachments: Array<{ index: number; status: string; reason?: string }>;
    };
    expect(unverifiedJson.attachments).toEqual([{ index: 0, status: "refused", reason: "tier" }]);

    await expectError(
      await backend.fetch("/v1/apps/xenon/feedback", {
        method: "POST",
        body: JSON.stringify(diagnosticReport()),
      }),
      401,
      "unauthorized",
    );
    expect(await storedReports(backend, "xenon")).toHaveLength(1);
  });

  it("delivers verified images and diagnostics to the operator and erases them on acknowledgement", async () => {
    const backend = createBackend();
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const frames = Array.from(
      { length: 6_000 },
      (_, i) => `00000000-0000-4000-8000-000000000001 + ${i * 16}`,
    );
    const diagPayload = diagnostics(frames);
    const verifiedRes = await xenon.submit(
      makeReport({
        client: { platform: "ios", appVersion: "1.0.0", diagnosticReports: diagPayload },
        attachments: [imageAttachment()],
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
    ).toEqual([]);

    // Upload the image using the single-use uploadToken.
    const uploadRes = await upload(
      backend,
      accepted.reportId,
      accepted.attachments[0]!.uploadToken!,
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

  it("rejects an invalid token and consumes the issued token exactly once", async () => {
    const { backend, put, pending, reportId } = await openUpload();
    await expectError(await put(png, png.length, "wrong"), 401, "unauthorized");
    expect(await pending()).toEqual([]);
    expect((await put()).status).toBe(200);
    await expectError(await put(), 401, "unauthorized");
    expect(await pending()).toMatchObject([{ reportId, attachments: [{ status: "stored" }] }]);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it.each(["content length", "digest", "magic bytes"])(
    "refuses a mismatched %s without storing an image",
    async (fault) => {
      const bytes = Buffer.from(png);
      if (fault === "magic bytes") bytes[0] = 0;
      const { backend, put, pending, submit } = await openUpload(bytes);
      const sent = Buffer.from(bytes);
      if (fault === "digest") sent[sent.length - 1] ^= 1;
      await expectError(
        await put(sent, fault === "content length" ? sent.length + 1 : sent.length),
        400,
        "invalid_attachment",
      );
      expect(await pending()).toEqual([]);
      expect(await backend.run(({ db }) => db.system.query("_storage").collect())).toEqual([]);
      if (fault === "magic bytes") {
        // The declared digest matches the non-PNG bytes. A new manifest is required.
        const valid = await acceptedImage(submit);
        expect((await upload(backend, valid.reportId, valid.token)).status).toBe(200);
      } else expect((await put()).status).toBe(200);
      await backend.finishAllScheduledFunctions(vi.runAllTimers);
    },
  );

  it("refuses an expired token before the scheduled close runs", async () => {
    const { backend, put, pending, submit } = await openUpload();
    vi.setSystemTime(now + 30 * 60_000);
    await expectError(await put(), 410, "upload_expired");
    expect(await pending()).toEqual([]);
    const fresh = await acceptedImage(submit);
    expect((await upload(backend, fresh.reportId, fresh.token)).status).toBe(200);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it("queues an incomplete report with the missing slot when its upload window closes", async () => {
    const { backend, pending, reportId } = await openUpload();
    expect(await storedReports(backend, "xenon")).toMatchObject([{ status: "uploading" }]);
    await vi.advanceTimersByTimeAsync(30 * 60_000 - 1);
    expect(await pending()).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    await backend.finishInProgressScheduledFunctions();
    expect(await pending()).toMatchObject([{ reportId, attachments: [{ status: "missing" }] }]);
  });

  it("closes uploads queued before the move and schedules new deadlines under attachments", async () => {
    const { backend, reportId } = await openUpload();
    expect(await storedReports(backend, "xenon")).toMatchObject([{ status: "uploading" }]);

    await backend.mutation(makeFunctionReference<"mutation">("feedback:closeUploads"), {
      reportId,
    });
    expect(await storedReports(backend, "xenon")).toMatchObject([
      { _id: reportId, status: "pending" },
    ]);
    const slot = await backend.run(({ db }) => db.query("feedbackAttachments").unique());
    expect(slot).toMatchObject({ reportId, status: "missing" });
    expect(slot?.tokenHash).toBeUndefined();

    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    const job = await backend.run(({ db }) => db.system.query("_scheduled_functions").unique());
    expect(job).toMatchObject({ name: "attachments:closeUploads", args: [{ reportId }] });
  });

  it("disables uploads and diagnostics but keeps the report text", async () => {
    const { backend, put, submit } = await openUpload();
    vi.stubEnv("FEEDBACK_ATTACHMENTS_DISABLED", "1");
    await expectError(await put(), 503, "attachments_disabled");
    const text = await submit(imageReport());
    expect(text.status).toBe(202);
    expect((await text.json()).attachments).toEqual([
      { index: 0, status: "refused", reason: "disabled" },
    ]);
    await expectError(await submit(diagnosticReport()), 503, "attachments_disabled");
    expect(await storedReports(backend, "xenon")).toHaveLength(2);
    vi.stubEnv("FEEDBACK_ATTACHMENTS_DISABLED", "0");
    expect((await put()).status).toBe(200);
    expect((await submit(diagnosticReport())).status).toBe(202);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it("charges only admitted attachments in order against one shared byte budget", async () => {
    const backend = createBackend({ documentsWritten: 11 });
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

  it.each([
    ["per key", 50_000_000],
    ["per app", 200_000_000],
    ["across apps", 600_000_000],
    ["stored", 2_000_000_000],
  ] as const)(
    "refuses extra attachment and diagnostic bytes at the %s limit",
    async (scope, limit) => {
      const backend = createBackend();
      const { submit, device } = await registerDevice(backend, "xenon", xenonAppleId);
      expect((await submit(diagnosticReport())).status).toBe(202);
      // Start one image below the limit. Exactly that many bytes still fit.
      await backend.run(async ({ db }) => {
        if (scope === "stored") {
          const usage = await db.query("feedbackAttachmentUsage").unique();
          await db.patch(usage!._id, { storedBytes: limit - png.length });
        } else {
          const key = {
            "per key": "feedback-bytes:xenon:key:" + device.keyId,
            "per app": "feedback-bytes:xenon:global",
            "across apps": "feedback-bytes:all:global",
          }[scope];
          const budget = await db
            .query("rateLimits")
            .withIndex("by_key", (q) => q.eq("key", key))
            .unique();
          await db.patch(budget!._id, { attempts: limit - png.length });
        }
      });
      const { reportId, token } = await acceptedImage(submit);
      expect((await upload(backend, reportId, token)).status).toBe(200);
      const text = await submit(imageReport());
      expect(text.status).toBe(202);
      expect((await text.json()).attachments).toEqual([
        { index: 0, status: "refused", reason: "quota" },
      ]);
      const refused = await submit(diagnosticReport());
      await expectError(refused, 429, "rate_limited");
      expect(refused.headers.get("retry-after")).toBe(scope === "stored" ? "3600" : "86400");
      expect(await storedReports(backend, "xenon")).toHaveLength(3);
      await backend.finishAllScheduledFunctions(vi.runAllTimers);
    },
  );
});
