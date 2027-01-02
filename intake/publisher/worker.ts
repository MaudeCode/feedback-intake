import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import {
  appIdPattern,
  depthFor,
  keyIdPattern,
  maxCursorLength,
  maximumDepth,
  maxSignalBuckets,
  slots,
  validObservedAt,
} from "./contract.ts";
import { dummyFeedbackUpdate, sealFeedbackUpdate } from "./updates.ts";
import {
  indexEvidence,
  parseHistory,
  reconcile,
  uuid,
  type Evidence,
  type Outcome,
} from "./milestones.ts";
import type { internal } from "../convex/_generated/api";
import type { FunctionReturnType } from "convex/server";

type Scan = FunctionReturnType<typeof internal.feed.scan>;
const signalsPerGeneration = Math.ceil(2 ** maximumDepth / maxSignalBuckets);

export type Config = {
  appSlug: string;
  inboxId: string;
  intake: string;
  publisherToken: string;
  kanvil: string;
  feedbackToken: string;
  keyId: string;
  privatePem: string;
  // Retired publisher points (base64, uncompressed) by key ID, whose signed depths stay valid.
  previousKeys?: Record<string, string>;
  contributor?: { keyId: string; privatePem: string };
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

// Signs with the key readers already pin. The message prefix keeps this use apart from HPKE.
function depthSigner({ appSlug, keyId, privatePem, previousKeys = {} }: Config) {
  const privateKey = createPrivateKey(privatePem);
  const keys = new Map<string, KeyObject>();
  for (const [id, pin] of Object.entries(previousKeys)) {
    const point = Buffer.from(pin, "base64");
    const [x, y] = [point.subarray(1, 33), point.subarray(33)].map((n) => n.toString("base64url"));
    keys.set(id, createPublicKey({ key: { kty: "EC", crv: "P-256", x, y }, format: "jwk" }));
  }
  keys.set(keyId, createPublicKey(privateKey));
  const dsaEncoding = "ieee-p1363";
  const message = (generation: number, depth: number) =>
    Buffer.from(`feedback-depth/v1:${appSlug}:${generation}:${depth}`);
  return {
    sign(generation: number, depth: number) {
      const key = { key: privateKey, dsaEncoding } as const;
      const signature = sign("sha256", message(generation, depth), key).toString("base64");
      return { keyId, signature };
    },
    /** Whether this publisher signed it: intake only stores the signature, so never trust it. */
    signed({ depth, generation, keyId: id, signature }: NonNullable<Scan["signedDepth"]>) {
      const key = keys.get(id);
      const bytes = Buffer.from(signature, "base64");
      return !!key && verify("sha256", message(generation, depth), { key, dsaEncoding }, bytes);
    },
  };
}

// A separate, deterministic Ed25519 signature survives deletion of the HPKE receipt.
// Keep only the pin identity and eligible channels in private reconciliation state.
function contributorSigner({ appSlug, contributor }: Config) {
  if (appSlug !== "xenon" || !contributor) return;
  const { keyId, privatePem } = contributor;
  if (typeof keyId !== "string" || !keyIdPattern.test(keyId) || typeof privatePem !== "string")
    return;
  try {
    const key = createPrivateKey(privatePem);
    if (key.asymmetricKeyType !== "ed25519") return;
    const pin = createPublicKey(key).export({ format: "jwk" }).x;
    return {
      id: keyId + ":" + pin,
      grant(publicKey: string, channels: string) {
        const subject = createHash("sha256")
          .update("feedback-contributor/v1\n")
          .update(Buffer.from(publicKey, "base64url"))
          .digest("base64");
        const message = `feedback-reward/v1:xenon:contributor:${keyId}:${subject}:${channels}`;
        return message + ":" + sign(null, Buffer.from(message), key).toString("base64");
      },
    };
  } catch {
    // A missing or malformed optional key must not interrupt normal status updates.
    return;
  }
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
    !appIdPattern.test(appSlug) ||
    !uuid.test(inboxId) ||
    !/^[A-Za-z0-9.-]{1,255}$/u.test(app) ||
    !/^[a-f0-9]{64}$/u.test(c.signalKey) ||
    !c.feedbackToken ||
    !c.publisherToken ||
    c.publisherToken === c.feedbackToken
  )
    throw new Error("Invalid configuration");
  const request = (url: string, token: string, body?: unknown) =>
    send(url, {
      redirect: "error",
      credentials: "omit",
      cache: "no-store",
      signal: AbortSignal.timeout(30_000),
      headers: { authorization: "Bearer " + token, "content-type": "application/json" },
      ...(body !== undefined && { method: "POST", body: JSON.stringify(body) }),
    });
  async function intakeRequest(operation: string, body: unknown) {
    const res = await request(
      c.intake + "/v1/publisher/" + appSlug + "/" + operation,
      c.publisherToken,
      body,
    );
    if (res.status !== 200) {
      await res.body?.cancel();
      throw new Error("Intake unavailable");
    }
    return res;
  }
  async function intake(operation: string, body: unknown) {
    const res = await intakeRequest(operation, body);
    await res.body?.cancel();
  }
  const scan = async (bucket: string) =>
    boundedJSON<Scan>(await intakeRequest("scan", { bucket }), 1024 * 1024);
  const head = await scan("");
  // Reserve enough sequences for every bucket at maximum depth. Sorted chunks repeat
  // the same sequences on retry, which the relay answers with 409.
  async function wake(generation: number, buckets: string[]) {
    buckets.sort();
    for (let i = 0; i * maxSignalBuckets < buckets.length; i++) {
      const prefixes = buckets.slice(i * maxSignalBuckets, (i + 1) * maxSignalBuckets);
      const sequence = generation * signalsPerGeneration + i;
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
  if (evidence.appSlug !== appSlug || !validObservedAt(observedAt, head.observedAt, now))
    throw new Error("Invalid evidence");

  const indexed = indexEvidence(evidence);
  const signer = contributorSigner(c);
  const depths = depthSigner(c);
  const vouched = head.signedDepth && depths.signed(head.signedDepth) ? head.signedDepth : null;
  async function scanFeed(depth: number) {
    // The next commit signs the depth unless the active key already has.
    const unsigned = vouched?.depth !== depth || vouched.keyId !== c.keyId;
    const wakes = new Set<string>();
    // Distinct receipts that belong to their bucket, whatever intake says the population is.
    const population = new Set<string>();
    let awaiting = 0;
    // Keep just the work needed after fetching outcomes. Committed empty buckets
    // contribute to wakes and awaiting, but need no further processing once the depth is signed.
    const outcomes = new Map<string, Outcome | null>();
    async function collect(prefix: string) {
      const bucket = depth ? await scan(prefix) : head;
      if (bucket.depth !== depth || bucket.generation !== head.generation)
        throw new Error("Feed changed during scan");
      awaiting += bucket.awaiting;
      if (bucket.alert) wakes.add(prefix);
      for (const key of [...bucket.awaitingKeys, ...bucket.receipts.map((r) => r.publicKey)]) {
        const digest = createHash("sha256").update(Buffer.from(key, "base64url")).digest();
        const bits = digest.readUInt32BE().toString(2).padStart(32, "0");
        if (bits.startsWith(prefix)) population.add(digest.toString("hex"));
      }
      if (bucket.committed && !bucket.receipts.length && !unsigned) return;
      const receipts = bucket.receipts.map((receipt) => {
        const { inbox, state } = receipt;
        if (inbox.kanvilProjectId !== inboxId || !uuid.test(inbox.ticketId))
          throw new Error("Unexpected inbox");
        // Reuse an outcome only when every receipt of this report kept the same one.
        const history = parseHistory(state);
        const kept = history?.outcome?.reportId === inbox.ticketId ? history.outcome : undefined;
        const prior = outcomes.get(inbox.ticketId);
        const same = prior === undefined || JSON.stringify(prior) === JSON.stringify(kept);
        outcomes.set(inbox.ticketId, kept && same ? kept : null);
        return { ...receipt, history };
      });
      return { prefix, committed: bucket.committed, receipts };
    }
    const pending: NonNullable<Awaited<ReturnType<typeof collect>>>[] = [];
    const count = 2 ** depth;
    const batchSize = 256;
    for (let start = 0; start < count; start += batchSize) {
      const prefixes = Array.from({ length: Math.min(count - start, batchSize) }, (_, i) =>
        depth ? (start + i).toString(2).padStart(depth, "0") : "",
      );
      for (const bucket of await pool(prefixes, collect)) if (bucket) pending.push(bucket);
    }
    // Depth never shrinks, so one this publisher already signed stays justified.
    const justified = depthFor(population.size, vouched?.depth ?? 0);
    return { depth, unsigned, wakes, awaiting, outcomes, pending, justified };
  }
  let feed = await scanFeed(head.depth);
  // Intake estimates the population. Grow only as deep as the receipts themselves justify.
  if (feed.depth > feed.justified && feed.depth > head.readerDepth)
    feed = await scanFeed(Math.max(feed.justified, head.readerDepth));
  const { depth, wakes, awaiting, outcomes, pending } = feed;
  let { unsigned } = feed;
  if (unsigned && depth > feed.justified) {
    // Readers that need no signature still get their updates.
    console.warn("Feedback depth not signed; too few receipts justify it");
    unsigned = false;
  }
  // A rejected credential invalidates the entire run, including the full-read fallback.
  const unauthorized = new Error("Lifecycle unavailable");
  async function lifecycle(url: string) {
    const res = await request(url, c.feedbackToken);
    if (res.status !== 401) return res;
    await res.body?.cancel().catch(() => {});
    throw unauthorized;
  }
  // Read only the outcomes Kanvil lists as changed since the saved cursor. Without a cursor
  // or a usable list, read every followed report's outcome, eight at a time.
  const listing = await changes(head.cursor).catch((error) => {
    if (error === unauthorized) throw error;
    return null;
  });
  const full = head.cursor === undefined || !listing;
  if (head.cursor !== undefined && !listing)
    console.warn("Feedback change list unavailable; reading every outcome");
  const read = [...outcomes.keys()].filter((id) => {
    const kept = outcomes.get(id);
    const listed = listing?.revisions.get(id);
    return full || !kept || (listed !== undefined && listed !== kept.revision);
  });
  for (const [id, fresh] of await pool(read, async (id) => [id, await outcome(id)] as const))
    outcomes.set(id, fresh);
  async function changes(cursor?: string) {
    const revisions = new Map<string, number>();
    // ponytail: at most 200 pages of 500 changes per run; past that the run reads every outcome.
    for (let page = 0; page < 200; page++) {
      const url = new URL(c.kanvil + "/api/v1/projects/" + inboxId + "/feedback-outcomes");
      url.searchParams.set("limit", "500");
      if (cursor !== undefined) url.searchParams.set("cursor", cursor);
      const res = await lifecycle(url.href);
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
        list.cursor.length > maxCursorLength ||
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
    const res = await lifecycle(
      c.kanvil + "/api/v1/projects/" + inboxId + "/tickets/" + id + "/feedback-outcome",
    );
    if (res.status === 200) {
      const outcome = await boundedJSON<Outcome>(res, 2048);
      if (outcome?.reportId !== id) throw new Error("Mismatched report");
      return outcome;
    }
    await res.body?.cancel();
    if (![403, 404].includes(res.status)) throw new Error("Lifecycle unavailable");
    return null;
  }
  function reseal(receipts: (typeof pending)[number]["receipts"]) {
    let changes = false,
      renew = false,
      alert = false;
    const entries = receipts.map((receipt) => {
      const { inbox, publicKey, expiresAt } = receipt;
      const {
        state,
        events,
        alert: alerts,
        eligible,
        validUntil,
      } = reconcile(
        receipt.history,
        outcomes.get(inbox.ticketId)!,
        indexed,
        signer && { submittedAt: receipt.submittedAt, signer: signer.id },
      );
      changes ||= state !== receipt.state;
      alert ||= !!alerts;
      renew ||= receipt.keyId !== c.keyId || receipt.validUntil !== validUntil;
      return { inbox, publicKey, expiresAt, state, validUntil, events, eligible };
    });
    return { entries, alert, stale: changes || renew };
  }
  let generation = head.generation;
  let publisher: { keyId: string; key: CryptoKeyPair } | undefined;
  pending.reverse();
  async function prepareNext() {
    while (pending.length) {
      const { prefix, receipts, committed } = pending.pop()!;
      const { entries, alert, stale } = reseal(receipts);
      if (!stale && committed && !unsigned) continue;
      const revision = ++generation;
      const depthSignature = unsigned ? depths.sign(revision, depth) : undefined;
      unsigned = false;
      publisher ??= { keyId: c.keyId, key: await publisherKey(c.privatePem) };
      const sender = publisher;
      const [dummies, sealed] = await Promise.all([
        Promise.all(Array.from({ length: slots }, () => dummyFeedbackUpdate(c.keyId))),
        Promise.all(
          entries.map(async ({ events, eligible, ...entry }) => {
            const contributor = eligible ? signer?.grant(entry.publicKey, eligible) : undefined;
            const payload = Buffer.from(
              JSON.stringify({ expiresAt: entry.validUntil, events, contributor }),
            );
            const envelope = await sealFeedbackUpdate(
              { ...entry, appSlug },
              sender,
              { revision, payload },
              now,
            );
            if (!envelope) throw new Error("Receipt retired");
            return { ...entry, envelope };
          }),
        ),
      ]);
      return {
        generation: revision,
        observedAt,
        bucket: prefix,
        depthSignature,
        changes: alert,
        dummies,
        entries: sealed,
      };
    }
  }

  // Intake requires consecutive generations. Overlap only the next bucket's
  // crypto, and drain the current write even when that preparation fails.
  let current = await prepareNext();
  while (current) {
    const [commit, next] = await Promise.allSettled([intake("commit", current), prepareNext()]);
    if (commit.status === "rejected") throw commit.reason;
    if (current.changes) wakes.add(current.bucket);
    if (next.status === "rejected") throw next.reason;
    current = next.value;
  }
  // Save the cursor only once every commit landed; a failed list clears it for a full read.
  if (listing?.cursor !== head.cursor)
    await intake("cursor", { generation, cursor: listing?.cursor });
  if (wakes.size) await wake(generation, [...wakes]);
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
