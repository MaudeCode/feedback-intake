import type { MutationCtx } from "../_generated/server";

export type Budget = { key: string; windowMs: number; limit: number };

/** No budget window is longer, so cleanup may delete a row whose window started earlier. */
export const longestBudgetWindowMs = 24 * 60 * 60 * 1_000;

/**
 * Charges fixed-window budgets together: when any would exceed its limit none is charged, and
 * `retryAfterMs` is when the last exhausted window resets.
 */
export async function consumeBudget(
  ctx: MutationCtx,
  now: number,
  budgets: readonly Budget[],
): Promise<{ ok: true } | { ok: false; retryAfterMs: number }> {
  const batch = await openBudget(ctx, now, budgets);
  const result = batch.charge(1);
  if (result.ok) await batch.commit();
  return result;
}

/** Decide sequential admissions against one snapshot, then write only their accepted total. */
export async function openBudget(ctx: MutationCtx, now: number, budgets: readonly Budget[]) {
  const rows = await Promise.all(
    budgets.map((budget) =>
      ctx.db
        .query("rateLimits")
        .withIndex("by_key", (query) => query.eq("key", budget.key))
        .unique(),
    ),
  );
  const open = budgets.map((budget, index) => {
    const row = rows[index];
    return row && now - row.windowStartedAt < budget.windowMs ? row : null;
  });
  let total = 0;
  return {
    charge(cost: number) {
      const exhausted = budgets.flatMap((budget, index) => {
        const row = open[index];
        return (row?.attempts ?? 0) + total + cost > budget.limit
          ? [row ? row.windowStartedAt + budget.windowMs - now : budget.windowMs]
          : [];
      });
      if (exhausted.length) return { ok: false as const, retryAfterMs: Math.max(...exhausted) };
      total += cost;
      return { ok: true as const };
    },
    async commit() {
      if (!total) return;
      for (const [index, budget] of budgets.entries()) {
        const row = rows[index];
        const charge = {
          windowStartedAt: open[index]?.windowStartedAt ?? now,
          attempts: (open[index]?.attempts ?? 0) + total,
        };
        if (row) await ctx.db.patch(row._id, charge);
        else await ctx.db.insert("rateLimits", { key: budget.key, ...charge });
      }
    },
  };
}

export async function addStoredBytes(ctx: MutationCtx, delta: number) {
  if (delta === 0) return;
  const usage = await ctx.db.query("feedbackAttachmentUsage").first();
  if (usage) await ctx.db.patch(usage._id, { storedBytes: Math.max(0, usage.storedBytes + delta) });
  else await ctx.db.insert("feedbackAttachmentUsage", { storedBytes: Math.max(0, delta) });
}
