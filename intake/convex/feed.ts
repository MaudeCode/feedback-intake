import { v } from "convex/values";
import type { Doc } from "./_generated/dataModel";
import { internalMutation, internalQuery, type QueryCtx } from "./_generated/server";
import {
  activeFollows,
  bucket,
  bucketFollows,
  capacity,
  envelope,
  feedHead,
  pageSize,
  published,
  slots,
  targetDepth,
  validBucket,
  validEnvelope,
} from "./lib/feed";
import { inboxValidator } from "./lib/feedback";

const identity = { publicKey: v.string(), inbox: inboxValidator, expiresAt: v.number() };
const snapshot = v.object({
  generation: v.number(),
  pending: v.boolean(),
  // Buckets the pending wake names; absent while pending means every device.
  wake: v.optional(v.array(v.string())),
  observedAt: v.number(),
  // Kanvil's feedback-outcomes cursor; absent means the next run reads every outcome.
  cursor: v.optional(v.string()),
  // For a bucket scan: whether the bucket has been committed at the current depth.
  committed: v.optional(v.boolean()),
  // The depth to commit buckets at; a bucket scan at any other depth returns no receipts.
  depth: v.number(),
  // Follows the bridge has not yet mapped to an inbox; the publisher re-runs until they are.
  awaiting: v.number(),
  receipts: v.array(
    v.object({
      ...identity,
      state: v.optional(v.string()),
      validUntil: v.optional(v.number()),
      keyId: v.optional(v.string()),
    }),
  ),
});

/** Without `bucket`, the v1 whole feed (at most 128); with it, that bucket's receipts. */
export const scan = internalQuery({
  args: { appSlug: v.string(), bucket: v.optional(bucket) },
  returns: snapshot,
  handler: async (ctx, { appSlug, bucket: prefix }) => {
    const now = Date.now();
    const head = await feedHead(ctx, appSlug);
    const depth = await targetDepth(ctx, appSlug, now);
    let rows: Awaited<ReturnType<typeof activeFollows>> = [];
    let committed: boolean | undefined;
    if (prefix === undefined) {
      rows = await activeFollows(ctx, appSlug, now);
      if (rows.length > capacity) throw new Error("Feed capacity exceeded");
    } else if (validBucket(prefix) && prefix.length === depth) {
      rows = await bucketFollows(ctx, appSlug, prefix, now);
      committed = !!(await storedBucket(ctx, appSlug, prefix));
    }
    return {
      generation: head?.generation ?? 0,
      pending: head?.pending ?? false,
      ...(head?.pending && head.wake && { wake: head.wake }),
      observedAt: head?.observedAt ?? 0,
      ...(head?.outcomeCursor !== undefined && { cursor: head.outcomeCursor }),
      ...(committed !== undefined && { committed }),
      depth,
      awaiting: rows.filter((r) => !r.inbox).length,
      receipts: rows.flatMap(({ publicKey, inbox, expiresAt, publication, bucketPublication }) => {
        const p = prefix === undefined ? publication : bucketPublication;
        return inbox
          ? [
              {
                publicKey,
                inbox,
                expiresAt,
                ...(p && { state: p.state, validUntil: p.validUntil, keyId: p.envelope.keyId }),
              },
            ]
          : [];
      }),
    };
  },
});

/**
 * Without `bucket`, replaces the v1 whole feed. With it, replaces one bucket at the current
 * target depth and its `slots` dummies; the first commit at a new depth moves readers to it.
 */
export const commit = internalMutation({
  args: {
    appSlug: v.string(),
    generation: v.number(),
    observedAt: v.number(),
    changes: v.boolean(),
    // The buckets `changes` wakes; absent wakes every device.
    wake: v.optional(v.array(bucket)),
    bucket: v.optional(bucket),
    dummies: v.optional(v.array(envelope)),
    entries: v.array(
      v.object({ ...identity, state: v.string(), validUntil: v.number(), envelope }),
    ),
  },
  returns: v.boolean(),
  handler: async (
    ctx,
    { appSlug, generation, observedAt, changes, wake, bucket: prefix, dummies, entries },
  ) => {
    const now = Date.now();
    const head = await feedHead(ctx, appSlug);
    const keyId = dummies?.[0]?.keyId;
    if (
      generation !== (head?.generation ?? 0) + 1 ||
      generation > 0xffffffff ||
      !Number.isSafeInteger(observedAt) ||
      observedAt < (head?.observedAt ?? 0) ||
      observedAt > now ||
      (wake && (!wake.length || !wake.every(validBucket))) ||
      (prefix === undefined
        ? !entries.length || entries.length > capacity || dummies
        : !validBucket(prefix) ||
          prefix.length !== (await targetDepth(ctx, appSlug, now)) ||
          dummies?.length !== slots ||
          !dummies.every((d) => d.keyId === keyId && validEnvelope(d)) ||
          !entries.every((e) => e.envelope.keyId === keyId))
    )
      return false;
    // Validate the entire batch before writing anything, including races with revocation.
    const active = (
      prefix === undefined
        ? await activeFollows(ctx, appSlug, now)
        : await bucketFollows(ctx, appSlug, prefix, now)
    ).filter((r) => r.inbox);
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
        validUntil > expiresAt ||
        !validEnvelope(e)
      )
        return false;
      patches.push({
        id: row._id,
        entry:
          prefix === undefined
            ? { publication: { slot: patches.length, state, validUntil, envelope: e } }
            : { bucketPublication: { generation, state, validUntil, envelope: e } },
      });
      byKey.delete(publicKey);
    }
    for (const { id, entry } of patches) await ctx.db.patch(id, entry);
    const depth = prefix?.length ?? head?.depth ?? 0;
    if (prefix !== undefined) {
      const existing = await storedBucket(ctx, appSlug, prefix);
      const doc = { appSlug, depth, prefix, generation, dummies: dummies! };
      if (existing) await ctx.db.replace(existing._id, doc);
      else await ctx.db.insert("feedbackBuckets", doc);
      // Depth never shrinks, so shallower buckets are garbage; a few go with each commit.
      for (const stale of await ctx.db
        .query("feedbackBuckets")
        .withIndex("by_bucket", (q) => q.eq("appSlug", appSlug).lt("depth", depth))
        .take(4))
        await ctx.db.delete(stale._id);
    }
    const next = {
      appSlug,
      generation,
      observedAt,
      ...(prefix === undefined
        ? { v1Generation: generation, pages: Math.ceil(entries.length / pageSize) }
        : { v1Generation: head?.v1Generation ?? head?.generation ?? 0, pages: head?.pages ?? 1 }),
      depth: Math.max(depth, head?.depth ?? 0),
      pending: changes || !!head?.pending,
      ...pendingWake(head, changes, wake),
      ...(head?.outcomeCursor !== undefined && { outcomeCursor: head.outcomeCursor }),
    };
    if (head) await ctx.db.replace(head._id, next);
    else await ctx.db.insert("feedbackFeeds", next);
    return true;
  },
});

/** Merges a commit's wake into the pending one; an unnamed or oversized wake reaches everyone. */
function pendingWake(head: Doc<"feedbackFeeds"> | null, changes: boolean, wake?: string[]) {
  const prior = head?.pending ? head.wake : [];
  if (!changes) return prior?.length ? { wake: prior } : {};
  if (!prior || !wake) return {};
  const merged = [...new Set([...prior, ...wake])];
  // The relay takes at most 512 buckets per signal.
  return merged.length <= 512 ? { wake: merged } : {};
}

function storedBucket(ctx: Pick<QueryCtx, "db">, appSlug: string, prefix: string) {
  return ctx.db
    .query("feedbackBuckets")
    .withIndex("by_bucket", (q) =>
      q.eq("appSlug", appSlug).eq("depth", prefix.length).eq("prefix", prefix),
    )
    .unique();
}

/** Saves Kanvil's outcome cursor, or clears it, if no commit has happened since `generation`. */
export const cursor = internalMutation({
  args: { appSlug: v.string(), generation: v.number(), cursor: v.optional(v.string()) },
  returns: v.null(),
  handler: async (ctx, { appSlug, generation, cursor }) => {
    const head = await feedHead(ctx, appSlug);
    if (cursor !== undefined && (!cursor || cursor.length > 1024))
      throw new Error("Invalid cursor");
    if (head?.generation === generation) await ctx.db.patch(head._id, { outcomeCursor: cursor });
    return null;
  },
});

export const signalled = internalMutation({
  args: { appSlug: v.string(), generation: v.number() },
  returns: v.null(),
  handler: async (ctx, { appSlug, generation }) => {
    const head = await feedHead(ctx, appSlug);
    if (head?.generation === generation)
      await ctx.db.patch(head._id, { pending: false, wake: undefined });
    return null;
  },
});

/** v1 whole-feed page: the last v1 commit's entries, in pages of 16. */
export const page = internalQuery({
  args: { appSlug: v.string(), generation: v.optional(v.number()), page: v.number() },
  returns: v.union(
    v.null(),
    v.object({
      generation: v.number(),
      next: v.union(v.string(), v.null()),
      envelopes: v.array(envelope),
    }),
  ),
  handler: async (ctx, args) => {
    const head = await feedHead(ctx, args.appSlug);
    // Bucket commits advance `generation`; 1.8.0 needs the revision its entries were sealed at.
    const generation = head?.v1Generation ?? head?.generation ?? 0;
    const pages = head?.pages ?? 1;
    if (args.page >= pages || (args.generation !== undefined && args.generation !== generation))
      return null;
    const now = Date.now();
    const rows = await activeFollows(ctx, args.appSlug, now);
    const envelopes = rows
      .flatMap(({ publication: p }) =>
        p && p.validUntil > now && Math.floor(p.slot / pageSize) === args.page ? [p] : [],
      )
      .sort((a, b) => a.slot - b.slot)
      .map((p) => p.envelope);
    return {
      generation,
      envelopes,
      next: args.page + 1 < pages ? generation + "-" + (args.page + 1) : null,
    };
  },
});

export const depth = internalQuery({
  args: { appSlug: v.string() },
  returns: v.number(),
  handler: async (ctx, { appSlug }) => (await feedHead(ctx, appSlug))?.depth ?? 0,
});

/**
 * One bucket at the readers' depth: its live envelopes and enough dummies for `slots`.
 * `null` when the bucket is at another depth or has not been committed at it.
 */
export const bucketPage = internalQuery({
  args: { appSlug: v.string(), bucket },
  returns: v.union(v.null(), v.array(envelope)),
  handler: async (ctx, { appSlug, bucket: prefix }) => {
    const head = await feedHead(ctx, appSlug);
    if (!validBucket(prefix) || prefix.length !== (head?.depth ?? 0)) return null;
    const doc = await storedBucket(ctx, appSlug, prefix);
    const now = Date.now();
    if (!doc) return null;
    const real = published(await bucketFollows(ctx, appSlug, prefix, now), now);
    // `enc` is ephemeral, so this order changes on every reseal and a slot tracks nothing.
    return [...real, ...doc.dummies.slice(real.length)].sort((a, b) => (a.enc < b.enc ? -1 : 1));
  },
});
