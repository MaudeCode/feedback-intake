import { createHmac, createPrivateKey, createPublicKey, randomInt } from "node:crypto";
import { sealFeedbackUpdate } from "../convex/lib/updates.ts";
import { reconcile, uuid, type Evidence, type Outcome } from "./milestones.ts";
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
    if (operation !== "scan") await res.body?.cancel();
    return res;
  }
  const scan = await boundedJSON<Scan>(await intake("scan"), 512 * 1024);
  async function wake(generation: number) {
    const mac = createHmac("sha256", Buffer.from(c.signalKey, "hex"))
      .update(["v1", app, generation].join("\n"))
      .digest("hex");
    const response = await request(c.relay + "/v1/signal", mac, { app, generation });
    await response.body?.cancel();
    if (response.status !== 202 && response.status !== 409) throw new Error("Relay unavailable");
    await intake("signalled", { generation });
  }
  if (scan.receipts.length > 128) throw new Error("Snapshot too large");
  const { observedAt } = evidence;
  if (
    evidence.appSlug !== appSlug ||
    !Number.isSafeInteger(observedAt) ||
    observedAt < scan.observedAt ||
    observedAt > now
  )
    throw new Error("Invalid evidence");
  const generation = scan.generation + 1;
  const entries = [];
  let changes = false,
    alert = false,
    renew = false;
  for (const receipt of scan.receipts) {
    const { inbox, publicKey, expiresAt } = receipt;
    if (inbox.kanvilProjectId !== inboxId || !uuid.test(inbox.ticketId))
      throw new Error("Unexpected inbox");
    const res = await request(
      c.kanvil + "/api/v1/projects/" + inboxId + "/tickets/" + inbox.ticketId + "/feedback-outcome",
      c.feedbackToken,
    );
    let outcome: Outcome | null = null;
    if (res.status === 200) {
      outcome = await boundedJSON<Outcome>(res, 2048);
      if (outcome?.reportId !== inbox.ticketId) throw new Error("Mismatched report");
    } else {
      await res.body?.cancel();
      if (![401, 403, 404].includes(res.status)) throw new Error("Lifecycle unavailable");
    }
    const { state, events, alert: alerts } = reconcile(receipt.state, outcome, evidence);
    // Entries stay valid until the receipt expires or a newer generation replaces them.
    const validUntil = expiresAt;
    changes ||= state !== receipt.state;
    alert ||= alerts;
    renew ||= receipt.keyId !== c.keyId || receipt.validUntil !== validUntil;
    entries.push({ inbox, publicKey, expiresAt, state, validUntil, events });
  }
  if (!changes && !renew) {
    if (scan.pending) await wake(scan.generation);
    return { awaiting: scan.awaiting };
  }
  const publisher = { keyId: c.keyId, key: await publisherKey(c.privatePem) };
  // Re-seal and shuffle even unchanged recipients so slots do not track a report.
  for (let i = entries.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [entries[i], entries[j]] = [entries[j], entries[i]];
  }
  const sealed = [];
  for (const { events, ...entry } of entries) {
    const payload = Buffer.from(JSON.stringify({ expiresAt: entry.validUntil, events }));
    const envelope = await sealFeedbackUpdate(
      { ...entry, appSlug },
      publisher,
      {
        previousRevision: scan.generation,
        revision: generation,
        payload,
        padded: true,
      },
      now,
    );
    if (!envelope) throw new Error("Receipt retired");
    sealed.push({ ...entry, envelope });
  }
  // `changes` marks the generation pending a wake; a failed earlier wake stays pending.
  await intake("commit", { generation, observedAt, changes: alert, entries: sealed });
  if (alert || scan.pending) await wake(generation);
  return { awaiting: scan.awaiting };
}
