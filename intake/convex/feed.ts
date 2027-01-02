import { v } from "convex/values";
import { validObservedAt } from "../publisher/contract";
import { internalMutation, internalQuery, type QueryCtx } from "./_generated/server";
import {
  bucket,
  bucketBody,
  bucketFollows,
  depthSignature,
  envelope,
  feedEtag,
  feedHead,
  maxCursorLength,
  neverExpires,
  signedDepth,
  slots,
  storedBucket,
  targetDepth,
  validBucket,
  validDepthSignature,
  validEnvelope,
} from "./lib/feed";
import { inboxValidator } from "./lib/feedback";

const identity = { publicKey: v.string(), inbox: inboxValidator, expiresAt: v.number() };
const snapshot = v.object({
  generation: v.number(),
  observedAt: v.number(),
  // Kanvil's feedback-outcomes cursor; absent means the next run reads every outcome.
  cursor: v.optional(v.string()),
  // Whether the bucket has been committed at the current depth.
  committed: v.boolean(),
  // Whether a commit alerted this bucket's devices after the last signal reached the relay.
  alert: v.boolean(),
  // The scanned bucket's depth, or else the target: the deepest one to commit at.
  depth: v.number(),
  // The depth readers fetch at now, and the publisher's own signature for it.
  readerDepth: v.number(),
  signedDepth: v.optional(signedDepth),
  // Follows the bridge has not yet mapped to an inbox; the publisher re-runs until they are.
  awaiting: v.number(),
  // Their receipt keys: they share the bucket, so they count toward the depth.
  awaitingKeys: v.array(v.string()),
  receipts: v.array(
    v.object({
      ...identity,
      submittedAt: v.number(),
      state: v.optional(v.string()),
      validUntil: v.optional(v.number()),
      keyId: v.optional(v.string()),
    }),
  ),
});

/** One bucket's receipts, if `bucket` is at a depth the next commit may use. */
export const scan = internalQuery({
  args: { appSlug: v.string(), bucket },
  returns: snapshot,
  handler: async (ctx, { appSlug, bucket: prefix }) => {
    const now = Date.now();
    const head = await feedHead(ctx, appSlug);
    const readerDepth = head?.depth ?? 0;
    const target =
      prefix && prefix.length === readerDepth
        ? readerDepth
        : await targetDepth(ctx, appSlug, now, readerDepth);
    // The publisher may grow less than the estimate asks, never past it.
    const between = prefix.length > readerDepth && prefix.length < target;
    const current = validBucket(prefix) && (prefix.length === target || between);
    const rows = current ? await bucketFollows(ctx, appSlug, prefix, now) : [];
    const stored = current ? await storedBucket(ctx, appSlug, prefix) : null;
    return {
      generation: head?.generation ?? 0,
      observedAt: head?.observedAt ?? 0,
      ...(head?.outcomeCursor !== undefined && { cursor: head.outcomeCursor }),
      committed: !!stored,
      alert: (stored?.alerted ?? 0) > (head?.signalled ?? 0),
      depth: current ? prefix.length : target,
      readerDepth,
      ...(head?.signedDepth && { signedDepth: head.signedDepth }),
      awaiting: rows.filter((r) => !r.inbox).length,
      awaitingKeys: rows.flatMap((r) => (r.inbox ? [] : [r.publicKey])),
      receipts: rows.flatMap(
        ({ _creationTime, publicKey, inbox, expiresAt, bucketPublication: p }) =>
          inbox
            ? [
                {
                  // The follow and report were admitted in one mutation. The report may be gone.
                  submittedAt: _creationTime,
                  publicKey,
                  inbox,
                  expiresAt,
                  ...(p && { state: p.state, validUntil: p.validUntil, keyId: p.envelope.keyId }),
                },
              ]
            : [],
      ),
    };
  },
});

/**
 * Replaces one bucket at the readers' depth, or a deeper one up to the target, and its `slots`
 * dummies; the first commit at a new depth moves readers to it. `depthSignature` vouches for
 * that depth at this commit's generation. `changes` marks the bucket for a wake until `signalled`.
 * An entry's `expiresAt` is the one scanned; its `validUntil` becomes the receipt's expiry.
 */
export const commit = internalMutation({
  args: {
    appSlug: v.string(),
    generation: v.number(),
    observedAt: v.number(),
    changes: v.boolean(),
    bucket,
    depthSignature: v.optional(depthSignature),
    dummies: v.array(envelope),
    entries: v.array(
      v.object({ ...identity, state: v.string(), validUntil: v.number(), envelope }),
    ),
  },
  returns: v.boolean(),
  handler: async (
    ctx,
    {
      appSlug,
      generation,
      observedAt,
      changes,
      bucket: prefix,
      depthSignature: proof,
      dummies,
      entries,
    },
  ) => {
    const now = Date.now();
    const head = await feedHead(ctx, appSlug);
    const keyId = dummies[0]?.keyId;
    const currentDepth = head?.depth ?? 0;
    const depth = prefix.length;
    if (
      generation !== (head?.generation ?? 0) + 1 ||
      generation > 0xffffffff ||
      !validObservedAt(observedAt, head?.observedAt ?? 0, now) ||
      !validBucket(prefix) ||
      depth < currentDepth ||
      (depth > currentDepth && depth > (await targetDepth(ctx, appSlug, now, currentDepth))) ||
      (proof && (proof.keyId !== keyId || !validDepthSignature(proof.signature))) ||
      dummies.length !== slots ||
      !dummies.every((d) => d.keyId === keyId && validEnvelope(d)) ||
      !entries.every((e) => e.envelope.keyId === keyId)
    )
      return false;
    // Validate the entire batch before writing anything, including races with revocation.
    const rows = await bucketFollows(ctx, appSlug, prefix, now);
    const active = rows.filter((r) => r.inbox);
    const byKey = new Map(active.map((r) => [r.publicKey, r]));
    const patches = [];
    if (active.length !== entries.length) return false;
    for (const { publicKey, inbox, expiresAt, state, validUntil, envelope: e } of entries) {
      const row = byKey.get(publicKey);
      if (
        !row ||
        row.expiresAt !== expiresAt ||
        row.inbox?.ticketId !== inbox.ticketId ||
        row.inbox.kanvilProjectId !== inbox.kanvilProjectId ||
        state.length > 2000 ||
        !Number.isSafeInteger(validUntil) ||
        validUntil <= now ||
        !validEnvelope(e)
      )
        return false;
      const patch = {
        expiresAt: validUntil,
        bucketPublication: { generation, state, validUntil, envelope: e },
      };
      Object.assign(row, patch);
      patches.push({ id: row._id, ...patch });
      byKey.delete(publicKey);
    }
    for (const { id, ...patch } of patches) await ctx.db.patch(id, patch);
    const existing = await storedBucket(ctx, appSlug, prefix);
    const alerted = changes ? generation : existing?.alerted;
    let paddingId = existing?.dummies;
    if (typeof paddingId === "string") await ctx.db.replace(paddingId, { dummies });
    else paddingId = await ctx.db.insert("feedbackBucketPadding", { dummies });
    const doc = {
      appSlug,
      depth,
      prefix,
      generation,
      dummies: paddingId,
      pageEtag: await feedEtag(JSON.stringify(bucketBody(prefix, rows, dummies, now))),
      nextExpiryAt: Math.min(
        neverExpires,
        ...rows.map((r) => Math.min(r.expiresAt, r.bucketPublication?.validUntil ?? neverExpires)),
      ),
      ...(alerted !== undefined && { alerted }),
    };
    if (existing) await ctx.db.replace(existing._id, doc);
    else await ctx.db.insert("feedbackBuckets", doc);
    // Depth never shrinks, so shallower buckets are garbage; a few go with each commit.
    // ponytail: an alert still unsignalled when the depth grows goes with its bucket; the
    // devices see the change on their next foreground refresh.
    for (const stale of await ctx.db
      .query("feedbackBuckets")
      .withIndex("by_bucket", (q) => q.eq("appSlug", appSlug).lt("depth", depth))
      .take(4)) {
      if (typeof stale.dummies === "string") await ctx.db.delete(stale.dummies);
      await ctx.db.delete(stale._id);
    }
    // A signature covers one depth: keep it while that depth is served.
    const signed = proof
      ? { depth, generation, ...proof }
      : head?.signedDepth?.depth === depth
        ? head.signedDepth
        : undefined;
    const next = {
      appSlug,
      generation,
      observedAt,
      depth,
      ...(signed && { signedDepth: signed }),
      ...(head?.signalled !== undefined && { signalled: head.signalled }),
      ...(head?.outcomeCursor !== undefined && { outcomeCursor: head.outcomeCursor }),
    };
    if (head) await ctx.db.replace(head._id, next);
    else await ctx.db.insert("feedbackFeeds", next);
    return true;
  },
});

async function readerBucket(ctx: QueryCtx, appSlug: string, prefix: string) {
  const head = await feedHead(ctx, appSlug);
  if (!validBucket(prefix) || prefix.length !== (head?.depth ?? 0)) return null;
  return storedBucket(ctx, appSlug, prefix);
}

/** Saves Kanvil's outcome cursor, or clears it, if no commit has happened since `generation`. */
export const cursor = internalMutation({
  args: { appSlug: v.string(), generation: v.number(), cursor: v.optional(v.string()) },
  returns: v.null(),
  handler: async (ctx, { appSlug, generation, cursor }) => {
    const head = await feedHead(ctx, appSlug);
    if (cursor !== undefined && (!cursor || cursor.length > maxCursorLength))
      throw new Error("Invalid cursor");
    if (head?.generation === generation) await ctx.db.patch(head._id, { outcomeCursor: cursor });
    return null;
  },
});

/** Marks every bucket alert at or below `generation` as delivered to the relay. */
export const signalled = internalMutation({
  args: { appSlug: v.string(), generation: v.number() },
  returns: v.null(),
  handler: async (ctx, { appSlug, generation }) => {
    const head = await feedHead(ctx, appSlug);
    if (head && generation <= head.generation && generation > (head.signalled ?? 0))
      await ctx.db.patch(head._id, { signalled: generation });
    return null;
  },
});

/** The depth readers fetch at, with the publisher's signature once it has vouched for it. */
export const depth = internalQuery({
  args: { appSlug: v.string() },
  returns: v.union(signedDepth, v.object({ depth: v.number() })),
  handler: async (ctx, { appSlug }) => {
    const head = await feedHead(ctx, appSlug);
    return head?.signedDepth ?? { depth: head?.depth ?? 0 };
  },
});

/** Return the validator and its deadline together so the HTTP action checks freshness at use. */
export const bucketMeta = internalQuery({
  args: { appSlug: v.string(), bucket },
  returns: v.union(v.null(), v.object({ pageEtag: v.string(), nextExpiryAt: v.number() })),
  handler: async (ctx, { appSlug, bucket: prefix }) => {
    const doc = await readerBucket(ctx, appSlug, prefix);
    if (!doc?.pageEtag || doc.nextExpiryAt === undefined) return null;
    return { pageEtag: doc.pageEtag, nextExpiryAt: doc.nextExpiryAt };
  },
});

/**
 * One bucket at the readers' depth: its live envelopes and enough dummies for `slots`.
 * `null` when the bucket is at another depth or has not been committed at it.
 */
export const bucketPage = internalQuery({
  args: { appSlug: v.string(), bucket },
  returns: v.union(v.null(), v.object({ bucket, envelopes: v.array(envelope) })),
  handler: async (ctx, { appSlug, bucket: prefix }) => {
    const doc = await readerBucket(ctx, appSlug, prefix);
    if (!doc) return null;
    const dummies = Array.isArray(doc.dummies)
      ? doc.dummies
      : (await ctx.db.get(doc.dummies))?.dummies;
    if (!dummies) return null;
    const now = Date.now();
    return bucketBody(prefix, await bucketFollows(ctx, appSlug, prefix, now), dummies, now);
  },
});
