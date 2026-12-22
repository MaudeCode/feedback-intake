import { createHmac, createPrivateKey, createPublicKey, randomInt } from "node:crypto";
import { dummyFeedbackUpdate, sealFeedbackUpdate } from "../convex/lib/updates.ts";
import { cachedOutcome, reconcile, uuid, type Evidence, type Outcome } from "./milestones.ts";
import type { internal } from "../convex/_generated/api";
import type { FunctionReturnType } from "convex/server";

type Scan = FunctionReturnType<typeof internal.feed.scan>;
export type Config = {
  appSlug: string;
  inboxId: string;
  intake: string;
  publisherToken: string;
  kanvil: string;
  feedbackToken: string;
  keyId: string;
  privatePem: string;
  relay: string;
  topic: string;
  signalKey: string;
};

export async function boundedJSON<T>(response: Response, max: number): Promise<T> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Missing body");
  const chunks: Uint8Array[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    max -= value.length;
    if (max < 0) {
      await reader.cancel();
      throw new Error("Response exceeds budget");
    }
    chunks.push(value);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function publisherKey(pem: string) {
  const key = createPrivateKey(pem);
  const algorithm = { name: "ECDH", namedCurve: "P-256" };
  return {
    privateKey: await crypto.subtle.importKey(
      "jwk",
      key.export({ format: "jwk" }),
      algorithm,
      false,
      ["deriveBits"],
    ),
    publicKey: await crypto.subtle.importKey(
      "jwk",
      createPublicKey(key).export({ format: "jwk" }),
      algorithm,
      true,
      [],
    ),
  };
}

export async function publish(
  c: Config,
  evidence: Evidence,
  now = Date.now(),
  send: typeof fetch = fetch,
) {
  const { appSlug, inboxId, topic: app } = c;
  for (const origin of [c.intake, c.kanvil, c.relay]) {
    const url = new URL(origin);
    if (url.origin !== origin || url.protocol !== "https:")
      throw new Error("Invalid service origin");
  }
  if (
    !/^[a-z0-9][a-z0-9_-]{0,63}$/u.test(appSlug) ||
    !uuid.test(inboxId) ||
    !/^[A-Za-z0-9.-]{1,255}$/u.test(app) ||
    !/^[a-f0-9]{64}$/u.test(c.signalKey) ||
    !c.feedbackToken ||
    !c.publisherToken ||
    c.publisherToken === c.feedbackToken
  )
    throw new Error("Invalid configuration");
  const signal = AbortSignal.timeout(120_000);
  const request = (url: string, token: string, body?: unknown) =>
    send(url, {
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      signal,
      headers: { authorization: "Bearer " + token, "content-type": "application/json" },
      ...(body !== undefined && { method: "POST", body: JSON.stringify(body) }),
    });
  async function intake(operation: string, body: unknown = {}) {
    const res = await request(
      c.intake + "/v1/publisher/" + appSlug + "/" + operation,
      c.publisherToken,
      body,
    );
    if (res.status !== 200) {
      await res.body?.cancel();
      throw new Error("Intake unavailable");
    }
    await res.body?.cancel();
  }
  const scan = async (bucket?: string) => {
    const res = await request(
      c.intake + "/v1/publisher/" + appSlug + "/scan",
      c.publisherToken,
      bucket === undefined ? {} : { bucket },
    );
    // Past 128 active receipts the v1 whole feed refuses the scan and stops updating.
    if (bucket === undefined && res.status === 400) {
      await res.body?.cancel();
      return null;
    }
    if (res.status !== 200) {
      await res.body?.cancel();
      throw new Error("Intake unavailable");
    }
    return boundedJSON<Scan>(res, 1024 * 1024);
  };
  const head = (await scan(""))!;
  async function wake(generation: number, prefixes?: string[]) {
    // v2 wakes the devices following a changed bucket, and every v1 device (Xenon 1.8.0).
    // Without named buckets, v1 wakes every device.
    const signed = prefixes ? ["v2", app, generation, ...prefixes] : ["v1", app, generation];
    const mac = createHmac("sha256", Buffer.from(c.signalKey, "hex"))
      .update(signed.join("\n"))
      .digest("hex");
    const response = await request(c.relay + "/v1/signal", mac, {
      app,
      generation,
      ...(prefixes && { prefixes }),
    });
    await response.body?.cancel();
    if (response.status !== 202 && response.status !== 409) throw new Error("Relay unavailable");
    await intake("signalled", { generation });
  }
  const { observedAt } = evidence;
  if (
    evidence.appSlug !== appSlug ||
    !Number.isSafeInteger(observedAt) ||
    observedAt < head.observedAt ||
    observedAt > now
  )
    throw new Error("Invalid evidence");

  const { depth } = head;
  const prefixes = Array.from({ length: 2 ** depth }, (_, i) =>
    depth ? i.toString(2).padStart(depth, "0") : "",
  );
  const buckets = depth ? await pool(prefixes, (p) => scan(p).then((s) => s!)) : [head];
  const v1 = await scan();
  const feeds = [...buckets, ...(v1 ? [v1] : [])];
  const reports = new Map<string, Scan["receipts"][number]["inbox"]>();
  // The outcome every receipt of a report last reconciled; null when one lacks it or they differ.
  const cached = new Map<string, Outcome | null>();
  for (const { receipts } of feeds)
    for (const { inbox, state } of receipts) {
      if (inbox.kanvilProjectId !== inboxId || !uuid.test(inbox.ticketId))
        throw new Error("Unexpected inbox");
      const id = inbox.ticketId;
      reports.set(id, inbox);
      const kept = cachedOutcome(state);
      const prior = cached.get(id);
      const same = prior === undefined || JSON.stringify(prior) === JSON.stringify(kept);
      cached.set(id, kept && same ? kept : null);
    }
  // Read only the outcomes Kanvil lists as changed since the saved cursor. Without a cursor
  // or a usable list, read every followed report's outcome, eight at a time.
  const listing = await changes(head.cursor).catch(() => null);
  const full = head.cursor === undefined || !listing;
  if (head.cursor !== undefined && !listing)
    console.warn("Feedback change list unavailable; reading every outcome");
  const read = [...reports.keys()].filter((id) => {
    const kept = cached.get(id);
    const listed = listing?.revisions.get(id);
    return full || !kept || (listed !== undefined && listed !== kept.revision);
  });
  const outcomes = new Map<string, Outcome | null>(
    [...reports.keys()].map((id) => [id, cached.get(id)!]),
  );
  for (const [id, fresh] of await pool(read, async (id) => [id, await outcome(id)] as const))
    outcomes.set(id, fresh);
  async function changes(cursor?: string) {
    const revisions = new Map<string, number>();
    // ponytail: at most 200 pages of 500 changes per run; past that the run reads every outcome.
    for (let page = 0; page < 200; page++) {
      const url = new URL(c.kanvil + "/api/v1/projects/" + inboxId + "/feedback-outcomes");
      url.searchParams.set("limit", "500");
      if (cursor !== undefined) url.searchParams.set("cursor", cursor);
      const res = await request(url.href, c.feedbackToken);
      // 410 means a cursor from another route: list again from the start next run.
      if (res.status !== 200) {
        await res.body?.cancel();
        throw new Error("Change list unavailable");
      }
      const list = await boundedJSON<{
        items: { reportId: string; revision: number }[];
        cursor: string;
        hasMore: boolean;
      }>(res, 128 * 1024);
      if (
        !Array.isArray(list?.items) ||
        typeof list.cursor !== "string" ||
        !list.cursor ||
        list.cursor.length > 1024 ||
        typeof list.hasMore !== "boolean"
      )
        throw new Error("Invalid change list");
      for (const { reportId, revision } of list.items) {
        if (typeof reportId !== "string" || !Number.isSafeInteger(revision))
          throw new Error("Invalid change list");
        revisions.set(reportId, revision);
      }
      cursor = list.cursor;
      if (!list.hasMore) return { cursor, revisions };
    }
    throw new Error("Change list too long");
  }
  async function outcome(id: string) {
    const res = await request(
      c.kanvil + "/api/v1/projects/" + inboxId + "/tickets/" + id + "/feedback-outcome",
      c.feedbackToken,
    );
    if (res.status === 200) {
      const outcome = await boundedJSON<Outcome>(res, 2048);
      if (outcome?.reportId !== id) throw new Error("Mismatched report");
      return outcome;
    }
    await res.body?.cancel();
    if (![401, 403, 404].includes(res.status)) throw new Error("Lifecycle unavailable");
    return null;
  }
  function reseal(receipts: Scan["receipts"]) {
    let changes = false,
      renew = false;
    const alerting: string[] = [];
    const entries = receipts.map((receipt) => {
      const { inbox, publicKey, expiresAt } = receipt;
      const {
        state,
        events,
        alert: alerts,
      } = reconcile(receipt.state, outcomes.get(inbox.ticketId)!, evidence);
      // Entries stay valid until the receipt expires or a newer generation replaces them.
      const validUntil = expiresAt;
      changes ||= state !== receipt.state;
      if (alerts) alerting.push(publicKey);
      renew ||= receipt.keyId !== c.keyId || receipt.validUntil !== validUntil;
      return { inbox, publicKey, expiresAt, state, validUntil, events };
    });
    return { entries, alerting, stale: changes || renew };
  }
  let generation = head.generation;
  let publisher: { keyId: string; key: CryptoKeyPair } | undefined;
  async function seal(entries: ReturnType<typeof reseal>["entries"]) {
    publisher ??= { keyId: c.keyId, key: await publisherKey(c.privatePem) };
    const sealed = [];
    for (const { events, ...entry } of entries) {
      const payload = Buffer.from(JSON.stringify({ expiresAt: entry.validUntil, events }));
      const envelope = await sealFeedbackUpdate(
        { ...entry, appSlug },
        publisher,
        { previousRevision: generation - 1, revision: generation, payload, padded: true },
        now,
      );
      if (!envelope) throw new Error("Receipt retired");
      sealed.push({ ...entry, envelope });
    }
    return sealed;
  }
  // The pending wake carries over until a signal succeeds; undefined wakes every device.
  let wakes: string[] | undefined = head.pending ? head.wake : [];
  const alerted = (prefix: string) => wakes && !wakes.includes(prefix) && wakes.push(prefix);
  const bucketOf = new Map<string, string>();
  for (const [i, { receipts }] of buckets.entries())
    for (const { publicKey } of receipts) bucketOf.set(publicKey, prefixes[i]);

  // Reseal only buckets whose receipts changed, plus any not yet committed at this depth.
  for (const [i, bucket] of buckets.entries()) {
    const prefix = prefixes[i];
    const { entries, alerting, stale } = reseal(bucket.receipts);
    const alert = alerting.length > 0;
    if (!stale && bucket.committed) continue;
    generation++;
    const dummies = [];
    for (let n = 0; n < 64; n++) dummies.push(await dummyFeedbackUpdate(c.keyId));
    await intake("commit", {
      generation,
      observedAt,
      bucket: prefix,
      changes: alert,
      ...(alert && { wake: [prefix] }),
      dummies,
      entries: await seal(entries),
    });
    if (alert) alerted(prefix);
  }
  // The v1 whole feed stays for Xenon 1.8.0 while it fits.
  if (v1) {
    const { entries, alerting, stale } = reseal(v1.receipts);
    if (stale) {
      // Re-seal and shuffle even unchanged recipients so slots do not track a report.
      for (let i = entries.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [entries[i], entries[j]] = [entries[j], entries[i]];
      }
      generation++;
      // A v1 milestone wakes its receipt's bucket, which every v1 device follows.
      const wake = [...new Set(alerting.map((key) => bucketOf.get(key) ?? ""))];
      const alert = wake.length > 0;
      // `changes` marks the generation pending a wake; a failed earlier wake stays pending.
      await intake("commit", {
        generation,
        observedAt,
        changes: alert,
        ...(alert && { wake }),
        entries: await seal(entries),
      });
      for (const prefix of wake) alerted(prefix);
    }
  }
  // Save the cursor only once every commit landed; a failed list clears it for a full read.
  if (listing?.cursor !== head.cursor)
    await intake("cursor", { generation, cursor: listing?.cursor });
  // The relay takes at most 512 buckets; more, like an unnamed wake, wakes every device.
  if (head.pending || wakes?.length)
    await wake(generation, wakes?.length && wakes.length <= 512 ? wakes : undefined);
  const awaiting = buckets.reduce((sum, b) => sum + b.awaiting, 0);
  return { awaiting };
}

/** Runs `task` over `items`, at most eight at a time, keeping their order. */
async function pool<T, R>(items: T[], task: (item: T) => Promise<R>) {
  const results: R[] = [];
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await task(items[i]);
    }
  };
  await Promise.all(Array.from({ length: 8 }, worker));
  return results;
}
