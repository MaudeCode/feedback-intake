import { attestedKeyValidator } from "./lib/appAttest";
import { v, type Infer } from "convex/values";

import { internalMutation, internalQuery, type QueryCtx } from "./_generated/server";
import { consumeBudget } from "./lib/budget";

const hour = 60 * 60 * 1_000;
const challengeLifetimeMs = 5 * 60 * 1_000;
const dailyTokens = 20;

export const assertionValidator = v.object({ keyId: v.string(), counter: v.number() });

function registeredKey(ctx: { db: QueryCtx["db"] }, appSlug: string, keyId: string) {
  return ctx.db
    .query("attestKeys")
    .withIndex("by_app_and_key_id", (query) => query.eq("appSlug", appSlug).eq("keyId", keyId))
    .unique();
}

/** The key behind a verified assertion, unless the assertion was replayed. The caller stores the counter. */
export async function unreplayedKey(
  ctx: { db: QueryCtx["db"] },
  appSlug: string,
  { keyId, counter }: Infer<typeof assertionValidator>,
) {
  const found = await registeredKey(ctx, appSlug, keyId);
  return found && counter > found.counter ? found : null;
}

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
    ...attestedKeyValidator.fields,
    now: v.number(),
  },
  returns: v.null(),
  handler: async (ctx, { now, ...key }) => {
    const existing = await registeredKey(ctx, key.appSlug, key.keyId);
    if (!existing) await ctx.db.insert("attestKeys", { ...key, counter: 0, createdAt: now });
    return null;
  },
});

export const key = internalQuery({
  args: { appSlug: v.string(), keyId: v.string() },
  returns: v.union(v.null(), attestedKeyValidator),
  handler: async (ctx, args) => {
    const found = await registeredKey(ctx, args.appSlug, args.keyId);
    return (
      found && {
        publicKey: found.publicKey,
        appleAppId: found.appleAppId,
        environment: found.environment,
      }
    );
  },
});

export const admitTokens = internalMutation({
  args: {
    appSlug: v.string(),
    ...assertionValidator.fields,
    count: v.number(),
    now: v.number(),
  },
  returns: v.union(
    v.object({ status: v.literal("admitted") }),
    v.object({ status: v.literal("unauthorized") }),
    v.object({ status: v.literal("rate_limited"), retryAfterMs: v.number() }),
  ),
  handler: async (ctx, { appSlug, count, now, ...assertion }) => {
    const found = await unreplayedKey(ctx, appSlug, assertion);
    if (!found) return { status: "unauthorized" as const };
    await ctx.db.patch(found._id, { counter: assertion.counter });
    const key = `tokens:${appSlug}:key:${assertion.keyId}`;
    const budget = await consumeBudget(
      ctx,
      now,
      [{ key, windowMs: 24 * hour, limit: dailyTokens }],
      count,
    );
    return budget.ok
      ? { status: "admitted" as const }
      : { status: "rate_limited" as const, retryAfterMs: budget.retryAfterMs };
  },
});

/** Operator command. Apple attests a key only once, so a deleted key cannot register again. */
export const revokeKey = internalMutation({
  args: { appSlug: v.string(), keyId: v.string() },
  returns: v.boolean(),
  handler: async (ctx, { appSlug, keyId }) => {
    const found = await registeredKey(ctx, appSlug, keyId);
    if (found) await ctx.db.delete(found._id);
    return found !== null;
  },
});
