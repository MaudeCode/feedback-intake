import { v } from "convex/values";
import { internalMutation, internalQuery, type QueryCtx } from "./_generated/server";
import { activeFollows, capacity, envelope, pageSize } from "./lib/feed";
import { inboxValidator } from "./lib/feedback";

function feed(ctx: QueryCtx, appSlug: string) {
  return ctx.db
    .query("feedbackFeeds")
    .withIndex("by_app", (q) => q.eq("appSlug", appSlug))
    .unique();
}

const identity = { publicKey: v.string(), inbox: inboxValidator, expiresAt: v.number() };
const snapshot = v.object({
  generation: v.number(),
  pending: v.boolean(),
  observedAt: v.number(),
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
export const scan = internalQuery({
  args: { appSlug: v.string() },
  returns: snapshot,
  handler: async (ctx, { appSlug }) => {
    const head = await feed(ctx, appSlug);
    const rows = await activeFollows(ctx, appSlug, Date.now());
    if (rows.length > capacity) throw new Error("Feed capacity exceeded");
    return {
      generation: head?.generation ?? 0,
      pending: head?.pending ?? false,
      observedAt: head?.observedAt ?? 0,
      awaiting: rows.filter((r) => !r.inbox).length,
      receipts: rows.flatMap(({ publicKey, inbox, expiresAt, publication: p }) =>
        inbox
          ? [
              {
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

export const commit = internalMutation({
  args: {
    appSlug: v.string(),
    generation: v.number(),
    observedAt: v.number(),
    changes: v.boolean(),
    entries: v.array(
      v.object({ ...identity, state: v.string(), validUntil: v.number(), envelope }),
    ),
  },
  returns: v.boolean(),
  handler: async (ctx, { appSlug, generation, observedAt, changes, entries }) => {
    const now = Date.now();
    const head = await feed(ctx, appSlug);
    if (
      generation !== (head?.generation ?? 0) + 1 ||
      generation > 0xffffffff ||
      !Number.isSafeInteger(observedAt) ||
      observedAt < (head?.observedAt ?? 0) ||
      observedAt > now ||
      !entries.length ||
      entries.length > capacity
    )
      return false;
    // Validate the entire batch before writing anything, including races with revocation.
    const active = (await activeFollows(ctx, appSlug, now)).filter((r) => r.inbox);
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
        !/^[A-Za-z0-9_-]{1,32}$/u.test(e.keyId) ||
        !/^[A-Za-z0-9+/]{87}=$/u.test(e.enc) ||
        !/^[A-Za-z0-9+/]{4096}$/u.test(e.ciphertext)
      )
        return false;
      patches.push({
        id: row._id,
        publication: { slot: patches.length, state, validUntil, envelope: e },
      });
      byKey.delete(publicKey);
    }
    for (const { id, publication } of patches) await ctx.db.patch(id, { publication });
    const next = {
      appSlug,
      generation,
      observedAt,
      pages: Math.ceil(entries.length / pageSize),
      pending: changes || !!head?.pending,
    };
    if (head) await ctx.db.replace(head._id, next);
    else await ctx.db.insert("feedbackFeeds", next);
    return true;
  },
});

export const signalled = internalMutation({
  args: { appSlug: v.string(), generation: v.number() },
  returns: v.null(),
  handler: async (ctx, { appSlug, generation }) => {
    const head = await feed(ctx, appSlug);
    if (head?.generation === generation) await ctx.db.patch(head._id, { pending: false });
    return null;
  },
});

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
    const head = await feed(ctx, args.appSlug);
    const generation = head?.generation ?? 0;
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
