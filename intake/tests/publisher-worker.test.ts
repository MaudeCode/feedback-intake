import { reconcile, type Evidence, type Outcome } from "../publisher/milestones";
import * as updates from "../publisher/updates";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  verify,
  type ECDH,
} from "node:crypto";
import { internal } from "../convex/_generated/api";
import { bucketKey } from "../convex/lib/feed";
import { makeReport, now } from "./intakeFixture";
import { followRequest, day, root } from "./followFixture";
import { publisherSetup } from "./publisherFixture";
import feedV1 from "./feed-v1.json";
import signalV2 from "./signal-v2.json";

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

describe("publisher worker", () => {
  // A run's first signal is its generation × 32768; at depth 0 it names the one bucket, "".
  const wakeAll = (generation: number) => ({
    app: "app.example",
    generation: generation * 32768,
    prefixes: [""],
  });
  it("shares one release lookup across followers while counting live channels from other merges", async () => {
    const feed = await publisherSetup(3);
    const { evidence, build, run, latest } = feed;
    const anchor = "note-" + "2".repeat(32);
    const other = { commit: "e".repeat(40), pr: 9 };
    evidence.links.push({ ...other, targetId: randomUUID(), anchor });
    evidence.changes.push({
      ...other,
      state: "present",
      anchors: [anchor],
      builds: [{ ...build, channel: "store", anchors: [anchor], hostedAnchors: [anchor] }],
    });
    const links = evidence.links;
    let reads = 0;
    Object.defineProperty(evidence, "links", {
      get() {
        reads++;
        return links;
      },
    });
    await run();
    expect((await latest()).channels).toMatchObject([{ channel: "testflight", build: "42" }]);
    expect(await validity(feed)).toEqual(Array(3).fill(Number.MAX_SAFE_INTEGER));
    expect(reads).toBe(1);
  });

  it("gives every publisher request its own 30 second deadline", async () => {
    const { run, send } = await publisherSetup();
    const timeout = vi.spyOn(AbortSignal, "timeout");
    onTestFinished(() => timeout.mockRestore());
    const requests: (AbortSignal | null | undefined)[] = [];
    await run(async (input, init) => {
      requests.push(init?.signal);
      return send(input, init);
    });
    expect(new Set(requests).size).toBe(requests.length);
    const deadlines = timeout.mock.results.flatMap((result, i) =>
      timeout.mock.calls[i][0] === 30_000 ? [result.value] : [],
    );
    for (const signal of requests) expect(deadlines).toContain(signal);
  });

  it("seals padding and receipts concurrently within a bucket", async () => {
    const { run, sealed } = await publisherSetup(2);
    const { dummyFeedbackUpdate, sealFeedbackUpdate } = updates;
    let padding = 0,
      entries = 0,
      peakPadding = 0,
      peakEntries = 0;
    onTestFinished(() => {
      vi.restoreAllMocks();
    });
    vi.spyOn(updates, "dummyFeedbackUpdate").mockImplementation(async (id) => {
      peakPadding = Math.max(peakPadding, ++padding);
      try {
        return await dummyFeedbackUpdate(id);
      } finally {
        padding--;
      }
    });
    vi.spyOn(updates, "sealFeedbackUpdate").mockImplementation(async (...args) => {
      peakEntries = Math.max(peakEntries, ++entries);
      try {
        return await sealFeedbackUpdate(...args);
      } finally {
        entries--;
      }
    });
    await run();
    expect(await sealed()).toBe(2);
    expect([peakPadding, peakEntries]).toEqual([64, 2]);
  });

  it("starts the next bucket's padding during the preceding commit", async () => {
    const { run, backend, control } = await publisherSetup(0);
    await backend.run(({ db }) =>
      db.insert("feedbackFeeds", {
        appSlug: "xenon",
        depth: 1,
        generation: 0,
        observedAt: 0,
      }),
    );
    const padding = vi.spyOn(updates, "dummyFeedbackUpdate");
    onTestFinished(() => padding.mockRestore());
    const counts: number[] = [];
    control.beforeCommit = async () => {
      await Promise.resolve();
      counts.push(padding.mock.calls.length);
    };
    await run();
    expect(counts).toEqual([128, 128]);
  });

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

  it.each(["feedback-outcomes", "feedback-outcome"])(
    "preserves receipts and the cursor on a 401 from %s",
    async (route) => {
      const { run, send, backend, outcomes, signals } = await publisherSetup();
      const scan = () => backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" });
      await run();
      const before = await scan();
      expect(before.cursor).toBe("c0");
      const [outcome] = outcomes.values();
      outcome.revision++;
      outcome.progress = "in_progress";
      const denied: typeof fetch = (input, init) =>
        new URL(String(input)).pathname.endsWith("/" + route)
          ? Promise.resolve(new Response(null, { status: 401 }))
          : send(input, init);
      await expect(run(denied)).rejects.toThrow("Lifecycle unavailable");
      expect(await scan()).toEqual(before);
      expect(signals).toEqual([wakeAll(1)]);
    },
  );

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
    expect(signals).toEqual([1, 3].map(wakeAll));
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
        { stage: "available", channels: [{ channel: "testflight", build: "43" }] },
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

  async function rewardFeed(count = 1) {
    const feed = await publisherSetup(count);
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const signer = {
      keyId: "r".repeat(32),
      privatePem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    };
    const { evidence, build, backend, devices, pin } = feed;
    vi.setSystemTime((evidence.observedAt = now + day));
    build.publishedAt = new Date(now + 5000).toISOString();
    const snapshots = async () => {
      const rows = await backend.run((ctx) => ctx.db.query("feedbackFollows").collect());
      return Promise.all(
        devices.map(({ key, follow }) => {
          const row = rows.find((r) => r.publicKey === follow.publicKey)!;
          return openUpdate(key, pin, row.bucketPublication!.envelope);
        }),
      );
    };
    return { ...feed, signer, publicKey, snapshots };
  }

  it("backfills Contributor for early promotions and duplicates without extending or waking", async () => {
    const { config, signer, publicKey, evidence, run, signals, reads, devices, snapshots, page } =
      await rewardFeed(2);
    Object.assign(config, { contributor: signer });
    await run();
    const before = await snapshots();
    expect(before.map((s) => s.payload.contributor)).toEqual([undefined, undefined]);
    evidence.changes[0].landedAt = new Date(now + 1000).toISOString();
    vi.setSystemTime(++evidence.observedAt);
    await run();
    for (const [i, { payload }] of (await snapshots()).entries()) {
      expect(payload.contributor).toBeTypeOf("string");
      const subject = createHash("sha256")
        .update("feedback-contributor/v1\n")
        .update(devices[i].key.getPublicKey())
        .digest("base64");
      const message = `feedback-reward/v1:xenon:contributor:${signer.keyId}:${subject}:testflight`;
      const signature = payload.contributor.slice(message.length + 1);
      expect(payload).toEqual({ ...before[i].payload, contributor: message + ":" + signature });
      expect(verify(null, Buffer.from(message), publicKey, Buffer.from(signature, "base64"))).toBe(
        true,
      );
    }
    const unchanged = await page();
    await run();
    expect(await page()).toEqual(unchanged);
    expect(reads).toHaveLength(2);
    expect(signals).toEqual([wakeAll(1)]);
  });

  it("denies Contributor without both early submission and a uniquely shipped fix", async () => {
    const { evidence, outcomes, build } = await rewardFeed();
    const [done] = outcomes.values();
    const [change] = evidence.changes;
    const landed = now + 1000;
    change.landedAt = new Date(landed).toISOString();
    const credit = (outcome: Outcome | null, patch: Partial<Evidence> = {}, submittedAt = now) =>
      reconcile(undefined, outcome, { ...evidence, ...patch }, { submittedAt, signer: "next" })
        .eligible;
    expect(credit(done)).toBe("testflight");
    for (const at of [landed, landed + 1, NaN, 0]) expect(credit(done, {}, at)).toBe("");
    for (const outcome of [
      null,
      { ...done, disposition: "withdrawn" },
      { ...done, disposition: "closed", reason: "no_action" },
      { ...done, progress: "open" },
      { ...done, progress: "in_progress" },
      { ...done, targetId: randomUUID() },
    ])
      expect(credit(outcome)).toBe("");
    for (const patch of [
      { appSlug: "other" },
      { consistent: false },
      { links: [] },
      { links: [], finished: [done.targetId!] },
      { finished: [done.targetId!] },
      { links: [...evidence.links, ...evidence.links] },
      { changes: [change, { ...change, anchors: [], landedAt: undefined }] },
      { changes: [{ ...change, state: "removed" }] },
      { changes: [{ ...change, landedAt: "not a date" }] },
      { changes: [{ ...change, builds: [{ ...build, available: false }] }] },
      { changes: [{ ...change, builds: [{ ...build, hostedAnchors: [] }] }] },
      { changes: [{ ...change, builds: [build, build] }] },
      {
        changes: [
          {
            ...change,
            builds: [
              { ...build, publishedAt: new Date(evidence.observedAt).toISOString().slice(0, 10) },
            ],
          },
        ],
      },
    ])
      expect(credit(done, patch)).toBe("");
    change.builds.push({ ...build, channel: "store" });
    build.publishedAt = new Date(landed - 1).toISOString();
    expect(credit(done)).toBe("store");
  });

  it("uses server admission for Contributor even when a late duplicate claims an early clock", async () => {
    // followRequest always claims 'now'. The server admits both reports after the fix.
    vi.setSystemTime(now + 2000);
    const { config, signer, evidence, snapshots, run } = await rewardFeed(2);
    Object.assign(config, { contributor: signer });
    const [fix] = evidence.changes;
    fix.landedAt = new Date(now + 1000).toISOString();
    await run();
    const [, late] = await snapshots();
    expect(late.payload.events.at(-1).stage).toBe("available");
    expect(late.payload.contributor).toBeUndefined();
    fix.landedAt = new Date(now + 3000).toISOString();
    await run();
    const [, early] = await snapshots();
    expect(early.payload.contributor).toContain(":testflight:");
  });

  it("keeps ordinary updates during signer loss and rotates grants without a wake", async () => {
    const { run, config, signer, evidence, snapshots, signals } = await rewardFeed();
    evidence.changes[0].landedAt = new Date(now + 1000).toISOString();
    const synced = async () => {
      await run();
      const [{ payload }] = await snapshots();
      expect(payload.events.at(-1).stage).toBe("available");
      return payload.contributor;
    };
    expect(await synced()).toBeUndefined();
    Object.assign(config, { contributor: signer });
    expect(await synced()).toContain(":" + signer.keyId + ":");
    signer.keyId = "next";
    expect(await synced()).toContain(":next:");
    signer.privatePem = config.privatePem;
    expect(await synced()).toBeUndefined();
    signer.privatePem = "malformed";
    expect(await synced()).toBeUndefined();
    expect(signals).toEqual([wakeAll(1)]);
  });

  it("fits Contributor and four maximum two-channel events in a padded bucket", async () => {
    const { backend, run, signer, config, build, evidence, snapshots } = await rewardFeed();
    const [change] = evidence.changes;
    change.landedAt = new Date(now + 1000).toISOString();
    build.version = "12345678.12345678.12345678";
    build.number = "123456789012.12345678.12345678";
    change.builds.push({ ...build, channel: "store" });
    await run();
    await backend.run(async ({ db }) => {
      const row = await db.query("feedbackFollows").unique();
      const publication = row!.bucketPublication!;
      const history = JSON.parse(publication.state);
      history.events = Array(4).fill(history.events.at(-1));
      await db.patch(row!._id, {
        bucketPublication: { ...publication, state: JSON.stringify(history) },
      });
      const head = await db.query("feedbackFeeds").unique();
      await db.patch(head!._id, { generation: 0xfffffffe });
    });
    Object.assign(config, { contributor: signer });
    await run();
    const [{ revision, payload }] = await snapshots();
    expect(revision).toBe(0xffffffff);
    expect(payload.events).toHaveLength(4);
    expect(payload.contributor).toContain(":testflight,store:");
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

  type Feed = Awaited<ReturnType<typeof publisherSetup>>;
  type DepthAnswer = { depth: number; generation: number; keyId: string; signature: string };
  const depthAnswer = async ({ backend }: Feed): Promise<DepthAnswer> =>
    (await backend.fetch(root + "/buckets")).json();
  /** Checks a depth answer the way a reader does, against its pinned publisher point. */
  function signedBy(pin: string, { depth, generation, signature }: DepthAnswer) {
    const point = Buffer.from(pin, "base64");
    const [x, y] = [point.subarray(1, 33), point.subarray(33)].map((n) => n.toString("base64url"));
    const key = createPublicKey({ key: { kty: "EC", crv: "P-256", x, y }, format: "jwk" });
    return verify(
      "sha256",
      Buffer.from(`feedback-depth/v1:xenon:${generation}:${depth}`),
      { key, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature ?? "", "base64"),
    );
  }

  it("signs the depth in the shared reader vector", () => {
    expect(signedBy(feedV1.depth.publisher, feedV1.depth.answer)).toBe(true);
  });

  it.each([0, 1])(
    "signs an existing feed's unchanged depth once, with %i receipts and no wake",
    async (count) => {
      const feed = await publisherSetup(count);
      const { run, backend, signals, pin } = feed;
      await run();
      // A feed published before depths were signed.
      await backend.run(async ({ db }) => {
        const {
          _id,
          _creationTime,
          signedDepth: _,
          ...head
        } = (await db.query("feedbackFeeds").unique())!;
        await db.replace(_id, head);
      });
      const woken = signals.length;
      expect(await depthAnswer(feed)).toEqual({ depth: 0 });
      await run();
      const answer = await depthAnswer(feed);
      expect(answer).toMatchObject({ depth: 0, generation: 2, keyId: "first" });
      expect(signedBy(pin, answer)).toBe(true);
      await run();
      expect(await depthAnswer(feed)).toEqual(answer);
      expect(signals).toHaveLength(woken);
    },
  );

  it("publishes at an inflated depth without signing it, even beside a relabelled signature", async () => {
    const feed = await publisherSetup(2);
    const { run, backend } = feed;
    await run();
    const honest = await depthAnswer(feed);
    await backend.run(async ({ db }) => {
      const head = await db.query("feedbackFeeds").unique();
      await db.patch(head!._id, { depth: 3, signedDepth: { ...honest, depth: 3 } });
    });
    const proofs: unknown[] = [];
    await run(async (input, init) => {
      if (String(input).endsWith("/commit"))
        proofs.push(JSON.parse(String(init?.body)).depthSignature);
      return feed.send(input, init);
    });
    expect(proofs).toEqual(Array(8).fill(undefined));
  });

  it("grows the depth only as far as its scanned receipts justify, signed from the first commit", async () => {
    const feed = await publisherSetup(1);
    const { run, backend, control, pin } = feed;
    // 300 live receipts crowd the lowest bucket keys, so intake estimates over 1,000.
    const keys: { publicKey: string; bucket: number }[] = [];
    for (let high = 0; keys.length < 299;) {
      const publicKey = randomBytes(65).toString("base64url");
      const bucket = await bucketKey(publicKey);
      if (bucket < 2 ** 30 || high++ < 41) keys.push({ publicKey, bucket });
    }
    await backend.run(async ({ db }) => {
      const {
        _id,
        _creationTime,
        inbox: _,
        ...follow
      } = (await db.query("feedbackFollows").unique())!;
      for (const key of keys) await db.insert("feedbackFollows", { ...follow, ...key });
    });
    const scan = await backend.query(internal.feed.scan, { appSlug: "xenon", bucket: "" });
    expect(scan.depth).toBeGreaterThan(4);
    const served: DepthAnswer[] = [];
    control.beforeCommit = async () => void served.push(await depthAnswer(feed));
    await run();
    served.push(await depthAnswer(feed));
    expect(served.map((a) => a.depth)).toEqual([0, ...Array(16).fill(4)]);
    for (const answer of served.slice(1)) expect(signedBy(pin, answer)).toBe(true);
  });

  it("keeps a signed depth after receipts leave, and across a key rotation that pins the old key", async () => {
    const feed = await publisherSetup(41);
    const { run, config, devices, revoke, pin } = feed;
    await run();
    const grown = await depthAnswer(feed);
    expect(grown.depth).toBe(1);
    expect((await revoke(devices[0].secret)).status).toBe(200);
    await run();
    expect(await depthAnswer(feed)).toEqual(grown);

    const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    config.keyId = "next";
    config.privatePem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    await run();
    // The new key cannot vouch for a depth it has no proof of; the old signature stays.
    expect(await depthAnswer(feed)).toEqual(grown);
    Object.assign(config, { previousKeys: { first: pin } });
    await run();
    expect(await depthAnswer(feed)).toMatchObject({ depth: 1, keyId: "next" });
  });

  async function pendingWake(depth: number, alertCount: number) {
    const setup = await publisherSetup(0);
    const buckets = Array.from({ length: 2 ** depth }, (_, i) =>
      i.toString(2).padStart(depth, "0"),
    );
    await setup.backend.run(async ({ db }) => {
      const feed = { appSlug: "xenon", depth };
      await db.insert("feedbackFeeds", { ...feed, generation: buckets.length, observedAt: 0 });
      for (const [i, prefix] of buckets.entries()) {
        // Scans read alert generations, never the padding served to bucket readers.
        await db.insert("feedbackBuckets", {
          ...feed,
          prefix,
          generation: i + 1,
          dummies: [],
          ...(i < alertCount && { alerted: i + 1 }),
        });
      }
    });
    return { ...setup, buckets };
  }

  it.each(["depth", "generation"])(
    "leaves pending wakes intact when %s changes during a bucket scan",
    async (field) => {
      const { run, send, signals } = await pendingWake(1, 1);
      const writes: string[] = [];
      const drift: typeof fetch = async (input, init) => {
        const path = new URL(String(input)).pathname;
        if (init?.method === "POST" && !path.endsWith("/scan")) writes.push(path);
        const response = await send(input, init);
        if (!path.endsWith("/scan") || JSON.parse(String(init?.body)).bucket !== "1")
          return response;
        const scan = await response.json();
        return Response.json({ ...scan, [field]: scan[field] + 1, committed: false });
      };
      await expect(run(drift)).rejects.toThrow("Feed changed during scan");
      expect(writes).toEqual([]);
      await run();
      expect(signals).toEqual([{ app: "app.example", generation: 2 * 32768, prefixes: ["0"] }]);
    },
  );

  it("posts the signed v2 signal from the shared relay vector", async () => {
    const { run, send, config } = await pendingWake(1, 2);
    const { signalKey, mac, ...body } = signalV2;
    config.topic = body.app;
    config.signalKey = signalKey;
    const requests: Request[] = [];
    await run(async (input, init) => {
      if (String(input) !== config.relay + "/v1/signal") return send(input, init);
      requests.push(new Request(input, init));
      return new Response(null, { status: 202 });
    });
    expect(requests).toHaveLength(1);
    const [request] = requests;
    expect(request.method).toBe("POST");
    expect(request.headers.get("authorization")).toBe("Bearer " + mac);
    expect(await request.json()).toEqual(body);
  });

  it("splits a wake past 512 buckets into signals a retry repeats, never one for all", async () => {
    const { run, send, backend, signals, control, config, buckets } = await pendingWake(10, 513);
    // With no receipts and no prior signal, all scans in each group return
    // identical JSON. Reuse one real HTTP response per group on each pass.
    const publishWake = async () => {
      const rows = await backend.run(({ db }) => db.query("feedbackBuckets").collect());
      const groups = new Map(rows.map((row) => [row.prefix, row.alerted !== undefined]));
      const scans = new Map<boolean, Promise<unknown>>();
      await run(async (input, init) => {
        if (String(input) === config.intake + "/v1/publisher/xenon/scan") {
          const { bucket } = JSON.parse(String(init?.body));
          const group = groups.get(bucket);
          if (group !== undefined) {
            let response = scans.get(group);
            if (!response) {
              response = send(input, init).then((result) => {
                expect(result.status).toBe(200);
                return result.json();
              });
              scans.set(group, response);
            }
            return Response.json(await response);
          }
        }
        return send(input, init);
      });
    };
    control.relay = 503;
    await expect(publishWake()).rejects.toThrow("Relay unavailable");
    control.relay = 202;
    await publishWake();
    const chunk = (i: number) => ({
      app: "app.example",
      generation: 1024 * 32768 + i,
      prefixes: buckets.slice(512 * i, i ? 513 : 512),
    });
    expect(signals).toEqual([chunk(0), chunk(0), chunk(1)]);
  });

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
    expect(signals).toEqual([wakeAll(1)]);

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
});
