import { v } from "convex/values";

import { internalMutation, internalQuery } from "./_generated/server";
import { consumeBudget } from "./lib/budget";

const hour = 60 * 60 * 1_000;
const challengeLifetimeMs = 5 * 60 * 1_000;

export const issueChallenge = internalMutation({
  args: {
    appSlug: v.string(),
    challengeHash: v.string(),
    addressHash: v.optional(v.string()),
    now: v.number(),
  },
  returns: v.union(
    v.object({ status: v.literal("issued"), expiresAt: v.number() }),
    v.object({ status: v.literal("rate_limited"), retryAfterMs: v.number() }),
  ),
  handler: async (ctx, args) => {
    const budget = await consumeBudget(ctx, args.now, [
      ...(args.addressHash
        ? [{ key: `attest:${args.appSlug}:address:${args.addressHash}`, windowMs: hour, limit: 10 }]
        : []),
      { key: `attest:${args.appSlug}:global`, windowMs: 24 * hour, limit: 2_000 },
    ]);
    if (!budget.ok) return { status: "rate_limited" as const, retryAfterMs: budget.retryAfterMs };
    const expiresAt = args.now + challengeLifetimeMs;
    await ctx.db.insert("attestChallenges", {
      appSlug: args.appSlug,
      challengeHash: args.challengeHash,
      expiresAt,
    });
    return { status: "issued" as const, expiresAt };
  },
});

export const consumeChallenge = internalMutation({
  args: { appSlug: v.string(), challengeHash: v.string(), now: v.number() },
  returns: v.boolean(),
  handler: async (ctx, args) => {
    const challenge = await ctx.db
      .query("attestChallenges")
      .withIndex("by_app_and_challenge_hash", (query) =>
        query.eq("appSlug", args.appSlug).eq("challengeHash", args.challengeHash),
      )
      .unique();
    if (!challenge) return false;
    await ctx.db.delete(challenge._id);
    return challenge.expiresAt > args.now;
  },
});

export const registerKey = internalMutation({
  args: {
    appSlug: v.string(),
    keyId: v.string(),
    publicKey: v.string(),
    environment: v.union(v.literal("development"), v.literal("production")),
    appleAppId: v.string(),
    now: v.number(),
  },
  returns: v.null(),
  handler: async (ctx, { now, ...key }) => {
    const existing = await ctx.db
      .query("attestKeys")
      .withIndex("by_app_and_key_id", (query) =>
        query.eq("appSlug", key.appSlug).eq("keyId", key.keyId),
      )
      .unique();
    if (!existing) await ctx.db.insert("attestKeys", { ...key, counter: 0, createdAt: now });
    return null;
  },
});

export const key = internalQuery({
  args: { appSlug: v.string(), keyId: v.string() },
  returns: v.union(v.null(), v.object({ publicKey: v.string(), appleAppId: v.string() })),
  handler: async (ctx, args) => {
    const found = await ctx.db
      .query("attestKeys")
      .withIndex("by_app_and_key_id", (query) =>
        query.eq("appSlug", args.appSlug).eq("keyId", args.keyId),
      )
      .unique();
    return found && { publicKey: found.publicKey, appleAppId: found.appleAppId };
  },
});
