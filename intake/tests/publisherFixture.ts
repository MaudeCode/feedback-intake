import { createHash, createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import { expect, vi } from "vitest";
import { publish } from "../publisher/worker";
import type { Evidence, Outcome } from "../publisher/milestones";
import { internal } from "../convex/_generated/api";
import { type Backend, makeReport, registerDevice, xenonAppleId, now } from "./intakeFixture";
import { followRequest, setupFollow, root } from "./followFixture";

export function publisherPost(backend: Backend) {
  return (operation: string, body?: unknown) =>
    backend.fetch("/v1/publisher/xenon/" + operation, {
      method: "POST",
      headers: { authorization: "Bearer publisher" },
      ...(body !== undefined && { body: JSON.stringify(body) }),
    });
}

export async function publisherSetup(count = 1, limits?: Parameters<typeof setupFollow>[1]) {
  const { backend, submit, ack, revoke } = await setupFollow(true, limits);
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
  const run = (transport: typeof fetch = send) => publish(config, evidence, Date.now(), transport);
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
    send,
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
