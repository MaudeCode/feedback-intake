import { describe, expect, it, vi } from "vitest";
import { depthFor } from "../publisher/contract";
import { dummyFeedbackUpdate } from "../publisher/updates";
import { createHash } from "node:crypto";
import { internal } from "../convex/_generated/api";
import {
  createBackend,
  type Backend,
  makeReport,
  now,
  operatorToken,
  registerDevice,
  xenonAppleId,
} from "./intakeFixture";
import { root, day, followRequest, setupFollow } from "./followFixture";
import { publisherPost, publisherSetup } from "./publisherFixture";

describe("feed buckets", () => {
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
  function bucketPublisher(backend: Backend) {
    const post = publisherPost(backend);
    const real = new Map<string, string>();
    async function commit(bucket: string) {
      const response = await post("scan", { bucket });
      expect(response.status).toBe(200);
      const scan = await response.json();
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
    return { commit, real, post };
  }

  it("pads each bucket to 64 slots and moves readers to a deeper bucket as receipts grow", async () => {
    expect([depthFor(40, 0), depthFor(41, 0), depthFor(140, 0), depthFor(1, 3)]).toEqual([
      0, 1, 3, 3,
    ]);
    const limits = { documentsRead: 1000 };
    const { backend, devices, revoke } = await publisherSetup(140, limits);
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
    const count = (bucket: string) =>
      devices.filter((d) => bucketOf(d.follow.publicKey, 3) === bucket).length;
    for (const bucket of buckets.slice(1)) {
      // Read and patch this bucket's receipts and the feed head, with no global sample.
      limits.documentsRead = 2 * (count(bucket) + 1);
      expect((await commit(bucket)).status).toBe(200);
    }
    limits.documentsRead = 1000;

    const pages = new Map<string, Response>();
    for (const bucket of buckets) pages.set(bucket, await read(bucket));
    let served = 0;
    for (const [bucket, response] of pages) {
      expect(response.headers.get("cache-control")).toBe("public, max-age=60, must-revalidate");
      const { envelopes } = await response.json();
      expect(envelopes).toHaveLength(64);
      const mine = envelopes.filter((e: { enc: string }) => real.get(e.enc) === bucket);
      expect(mine.length).toBe(count(bucket));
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
    const changed = await read(home, { "if-none-match": etag(home) });
    expect(changed.status).toBe(200);
    const current = changed.headers.get("etag")!;
    const revoked = await backend.run(
      async ({ db }) =>
        (await db
          .query("feedbackFollows")
          .withIndex("by_key", (q) => q.eq("publicKey", target.follow.publicKey))
          .unique())!.bucketPublication!.envelope.enc,
    );
    expect((await revoke(target.secret)).status).toBe(200);
    const after = await read(home, { "if-none-match": current });
    expect(after.status).toBe(200);
    expect(after.headers.get("etag")).not.toBe(current);
    const { envelopes } = await after.json();
    expect(envelopes).toHaveLength(64);
    expect(envelopes).not.toContainEqual(expect.objectContaining({ enc: revoked }));
  });

  it("revalidates a matching bucket with only two reads until the exact expiry", async () => {
    const limits = { documentsRead: 100, bytesRead: 1024 * 1024 };
    const { backend, run } = await publisherSetup(1, limits);
    await run();
    const path = root + "/buckets/p";
    const first = await backend.fetch(path);
    const body = await first.text();
    const etag = '"' + createHash("sha256").update(body).digest("base64url") + '"';
    expect(first.headers.get("etag")).toBe(etag);
    const follow = await backend.run(({ db }) => db.query("feedbackFollows").unique());
    const { envelope, validUntil } = follow!.bucketPublication!;
    expect(JSON.parse(body).envelopes).toContainEqual(envelope);
    const poll = () => backend.fetch(path, { headers: { "if-none-match": etag } });
    vi.setSystemTime(validUntil - 1);
    limits.documentsRead = 2; // Feed head and bucket only.
    limits.bytesRead = 4096; // Exclude the padding as well as the follows.
    const hit = await poll();
    expect(hit.status).toBe(304);
    expect(hit.headers.get("etag")).toBe(etag);
    expect(hit.headers.get("cache-control")).toBe(first.headers.get("cache-control"));
    expect(await hit.text()).toBe("");
    limits.documentsRead = 100;
    limits.bytesRead = 1024 * 1024;
    vi.setSystemTime(validUntil);
    const expired = await poll();
    expect(expired.status).toBe(200);
    expect(expired.headers.get("etag")).not.toBe(etag);
    expect((await expired.json()).envelopes).not.toContainEqual(envelope);
  });

  it("reads inline padding until recommit and removes obsolete padding at the first split", async () => {
    const { backend } = await publisherSetup(40);
    const { commit, post } = bucketPublisher(backend);
    const path = root + "/buckets/p";
    const { ciphertext, enc, keyId, version } = await dummyFeedbackUpdate("first");
    const dummies = Array(64).fill({ ciphertext, enc, keyId, version });
    await backend.run(async ({ db }) => {
      const head = { appSlug: "xenon", depth: 0, generation: 1 };
      await db.insert("feedbackFeeds", { ...head, observedAt: now });
      await db.insert("feedbackBuckets", { ...head, prefix: "", dummies });
    });
    const legacy = JSON.stringify({ bucket: "", envelopes: dummies });
    const headers = {
      "if-none-match": '"' + createHash("sha256").update(legacy).digest("base64url") + '"',
    };
    expect(await (await backend.fetch(path)).text()).toBe(legacy);
    expect((await backend.fetch(path, { headers })).status).toBe(304);
    expect((await commit("")).status).toBe(200);
    const current = await backend.fetch(path, { headers });
    expect(current.status).toBe(200);

    const { submit } = await registerDevice(backend, "xenon", xenonAppleId);
    expect((await submit(makeReport({ follow: followRequest().follow }))).status).toBe(202);
    expect((await (await post("scan", { bucket: "" })).json()).depth).toBe(1);
    expect((await commit("0")).status).toBe(200);
    expect(
      (await backend.fetch(path, { headers: { "if-none-match": current.headers.get("etag")! } }))
        .status,
    ).toBe(409);
    expect(await backend.run(({ db }) => db.query("feedbackBucketPadding").collect())).toHaveLength(
      1,
    );
    expect((await backend.fetch(path + "0")).status).toBe(200);
  });

  it("serves anonymous bucket depth only for enabled apps", async () => {
    const { backend } = await setupFollow();
    const path = root + "/buckets";
    const page = await backend.fetch(path);
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")).toContain("public, max-age=60");
    expect(await page.json()).toEqual({ depth: 0 });
    for (const headers of [{ cookie: "a=b" }, { authorization: "Bearer secret" }] as HeadersInit[])
      expect((await backend.fetch(path, { headers })).status).toBe(400);
    expect((await backend.fetch(path + "?id=1")).status).toBe(400);

    const disabled = await setupFollow(false);
    expect((await disabled.backend.fetch(path)).status).toBe(404);
  });

  it("authenticates a hyphenated publisher with a padded uppercase digest", async () => {
    const backend = createBackend();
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

  it("accepts publisher commits up to 2.5 MiB", async () => {
    const { run, send, sealed } = await publisherSetup();
    await run(async (input, init) => {
      if (!String(input).endsWith("/commit")) return send(input, init);
      // Pad a valid ASCII commit with JSON whitespace to test the exact wire limit.
      const body = String(init?.body).padEnd(2_621_440);
      expect((await send(input, { ...init, body: body + " " })).status).toBe(413);
      const response = await send(input, { ...init, body });
      expect(response.status).toBe(200);
      return response;
    });
    expect(await sealed()).toBe(1);
  });

  it("rejects unknown publisher operations and scans above 960 KiB", async () => {
    const { backend } = await publisherSetup();
    const { post } = bucketPublisher(backend);
    const scan = { bucket: "" };
    expect((await post("unknown", scan)).status).toBe(404);
    const padding = "x".repeat(960 * 1024 - JSON.stringify({ ...scan, padding: "" }).length);
    expect((await post("scan", { ...scan, padding: padding + "x" })).status).toBe(413);
    expect((await post("scan", { ...scan, padding })).status).toBe(200);
  });

  it("retains the last accepted publisher cursor when the next exceeds 1024 characters", async () => {
    const { backend, run } = await publisherSetup();
    await run();
    const { post } = bucketPublisher(backend);
    const scan = async () => (await post("scan", { bucket: "" })).json();
    const { generation } = await scan();
    const cursor = "c".repeat(1024);
    expect((await post("cursor", { generation, cursor })).status).toBe(200);
    expect((await post("cursor", { generation, cursor: cursor + "x" })).status).toBe(400);
    expect((await scan()).cursor).toBe(cursor);
  });
});
