import { describe, expect, it, vi } from "vitest";

import { api, internal } from "../convex/_generated/api";
import {
  appsConfig,
  operatorToken,
  makeReport,
  expectError,
  storedReports,
  now,
} from "./intakeFixture";
import { followRequest, setupFollow, root, day, inbox } from "./followFixture";

describe("private receipt", () => {
  it.each([
    ["defer", 4096, 204],
    ["ack", 16384, 200],
    ["follow/revoke", 128, 200],
  ] as const)(
    "rejects oversized %s before changing the report or receipt",
    async (route, limit, status) => {
      const { backend, submit, rows } = await setupFollow();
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
    const { backend, submit, rows, ack } = await setupFollow();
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
    const { submit, rows, revoke } = await setupFollow();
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
    const { backend, submit, rows, ack } = await setupFollow();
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
    const { backend, submit, rows } = await setupFollow();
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
    const { backend, submit, rows } = await setupFollow(false);
    const report = makeReport({ follow: followRequest().follow });
    expect(
      (await backend.fetch(root + "/feedback", { method: "POST", body: JSON.stringify(report) }))
        .status,
    ).toBe(401);
    expect((await submit({ ...report, client: { platform: "web" } })).status).toBe(401);
    expect(await (await submit(report)).json()).toMatchObject({ follow: "withoutFollow" });
    expect(await rows()).toEqual([]);
  });
  it.each([
    ["oldest", now - day, -1],
    ["newest", now + 300_000, 1],
  ] as const)(
    "accepts the %s valid issue time and rejects one millisecond beyond it",
    async (_, edge, delta) => {
      const { backend, submit, rows } = await setupFollow();
      const { follow } = followRequest();
      const send = (issuedAt: number) => submit(makeReport({ follow: { ...follow, issuedAt } }));
      await expectError(await send(edge + delta), 409, "idempotency_conflict");
      expect(await rows()).toEqual([]);
      expect(await storedReports(backend, "xenon")).toEqual([]);
      expect(await (await send(edge)).json()).toMatchObject({ follow: "accepted" });
    },
  );

  it.each(["publicKey", "verifier"] as const)(
    "refuses reuse of just the %s by another report",
    async (field) => {
      const { backend, submit, rows } = await setupFollow();
      const first = followRequest().follow;
      const next = followRequest().follow;
      expect(await (await submit(makeReport({ follow: first }))).json()).toMatchObject({
        follow: "accepted",
      });
      await expectError(
        await submit(makeReport({ follow: { ...next, [field]: first[field] } })),
        409,
        "idempotency_conflict",
      );
      expect(await rows()).toMatchObject([
        { publicKey: first.publicKey, verifier: first.verifier },
      ]);
      expect(await storedReports(backend, "xenon")).toHaveLength(1);
      expect(await (await submit(makeReport({ follow: next }))).json()).toMatchObject({
        follow: "accepted",
      });
    },
  );

  it("rejects a correctly encoded point outside P-256", async () => {
    const { backend, submit, rows } = await setupFollow();
    const { follow } = followRequest();
    const point = Buffer.alloc(65);
    point[0] = 4;
    await expectError(
      await submit(makeReport({ follow: { ...follow, publicKey: point.toString("base64url") } })),
      400,
      "invalid_feedback",
    );
    expect(await rows()).toEqual([]);
    expect(await storedReports(backend, "xenon")).toEqual([]);
    expect(await (await submit(makeReport({ follow }))).json()).toMatchObject({
      follow: "accepted",
    });
  });

  it("prunes an undelivered receipt together with its pending report after 30 days", async () => {
    const { backend, submit, rows } = await setupFollow();
    const response = await submit(makeReport({ follow: followRequest().follow }));
    const { reportId } = await response.json();
    vi.setSystemTime(now + 30 * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await storedReports(backend, "xenon")).toMatchObject([
      { _id: reportId, status: "pending" },
    ]);
    expect(await rows()).toMatchObject([{ reportId }]);
    vi.setSystemTime(now + 30 * day + 1);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await storedReports(backend, "xenon")).toEqual([]);
    expect(await rows()).toEqual([]);
  });
});
