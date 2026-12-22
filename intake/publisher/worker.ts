import { createHmac, createPrivateKey, createPublicKey } from "node:crypto";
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
  const scan = async (bucket: string) => {
    const res = await request(c.intake + "/v1/publisher/" + appSlug + "/scan", c.publisherToken, {
      bucket,
    });
    if (res.status !== 200) {
      await res.body?.cancel();
      throw new Error("Intake unavailable");
    }
    return boundedJSON<Scan>(res, 1024 * 1024);
  };
  const head = await scan("");
  // A signal names at most 512 buckets, so a larger wake goes out in sorted chunks. Chunk `i`
  // signals generation × 32768 + i: 2^24 buckets make at most 32768 chunks, chunks rise within
  // a run, and a retry at the same generation repeats them, which the relay answers with 409.
  async function wake(generation: number, buckets: string[]) {
    buckets.sort();
    for (let i = 0; i * 512 < buckets.length; i++) {
      const prefixes = buckets.slice(i * 512, (i + 1) * 512);
      const sequence = generation * 32768 + i;
      const mac = createHmac("sha256", Buffer.from(c.signalKey, "hex"))
        .update(["v2", app, sequence, ...prefixes].join("\n"))
        .digest("hex");
      const response = await request(c.relay + "/v1/signal", mac, {
        app,
        generation: sequence,
        prefixes,
      });
      await response.body?.cancel();
      if (response.status !== 202 && response.status !== 409) throw new Error("Relay unavailable");
    }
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
  const buckets = depth ? await pool(prefixes, scan) : [head];
  const reports = new Map<string, Scan["receipts"][number]["inbox"]>();
  // The outcome every receipt of a report last reconciled; null when one lacks it or they differ.
  const cached = new Map<string, Outcome | null>();
  for (const { receipts } of buckets)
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
      renew = false,
      alert = false;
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
      alert ||= !!alerts;
      renew ||= receipt.keyId !== c.keyId || receipt.validUntil !== validUntil;
      return { inbox, publicKey, expiresAt, state, validUntil, events };
    });
    return { entries, alert, stale: changes || renew };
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
  // A wake stays pending in intake until a signal for it succeeds.
  const wakes = new Set(prefixes.filter((_, i) => buckets[i].alert));

  // Reseal only buckets whose receipts changed, plus any not yet committed at this depth.
  for (const [i, bucket] of buckets.entries()) {
    const prefix = prefixes[i];
    const { entries, alert, stale } = reseal(bucket.receipts);
    if (!stale && bucket.committed) continue;
    generation++;
    const dummies = [];
    for (let n = 0; n < 64; n++) dummies.push(await dummyFeedbackUpdate(c.keyId));
    await intake("commit", {
      generation,
      observedAt,
      bucket: prefix,
      changes: alert,
      dummies,
      entries: await seal(entries),
    });
    if (alert) wakes.add(prefix);
  }
  // Save the cursor only once every commit landed; a failed list clears it for a full read.
  if (listing?.cursor !== head.cursor)
    await intake("cursor", { generation, cursor: listing?.cursor });
  if (wakes.size) await wake(generation, [...wakes]);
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
