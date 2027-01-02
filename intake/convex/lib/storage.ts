import type { Doc, Id } from "../_generated/dataModel";
import type { MutationCtx, QueryCtx } from "../_generated/server";
import { openBudget, type Budget } from "./budget";

const megabyte = 1_000_000;
const storedBytesCeiling = 2_000 * megabyte;
const hour = 60 * 60 * 1_000;
const day = 24 * hour;

export function attachmentsDisabled(): boolean {
  return process.env.FEEDBACK_ATTACHMENTS_DISABLED?.trim() === "1";
}

function byteBudgets(appSlug: string, sender?: string): Budget[] {
  return [
    ...(sender
      ? [
          {
            key: `feedback-bytes:${appSlug}:${sender}`,
            windowMs: day,
            limit: 50 * megabyte,
          },
        ]
      : []),
    { key: `feedback-bytes:${appSlug}:global`, windowMs: day, limit: 200 * megabyte },
    { key: "feedback-bytes:all:global", windowMs: day, limit: 600 * megabyte },
  ];
}

// Charge in manifest order against the same transaction snapshot for both intake paths.
// `sender` names what one report is counted against: its spent token, or an older client's key.
export async function openMediaBudget(
  ctx: MutationCtx,
  now: number,
  appSlug: string,
  sender?: string,
) {
  const budget = await openBudget(ctx, now, byteBudgets(appSlug, sender));
  let committed = await storedBytes(ctx);
  return {
    charge(bytes: number) {
      if (committed + bytes > storedBytesCeiling) return { ok: false as const, retryAfterMs: hour };
      const result = budget.charge(bytes);
      if (result.ok) committed += bytes;
      return result;
    },
    commit: budget.commit,
  };
}

// Roll back only provisional charges. A later window may already hold unrelated traffic.
export async function refundMediaBudget(
  ctx: MutationCtx,
  appSlug: string,
  reservations: readonly { bytes: number; reservedAt: number }[],
) {
  for (const { key } of byteBudgets(appSlug)) {
    const row = await ctx.db
      .query("rateLimits")
      .withIndex("by_key", (q) => q.eq("key", key))
      .unique();
    if (!row) continue;
    const refund = reservations.reduce(
      (total, asset) => total + (asset.reservedAt >= row.windowStartedAt ? asset.bytes : 0),
      0,
    );
    if (refund) await ctx.db.patch(row._id, { attempts: row.attempts - refund });
  }
}

export async function attachmentsOf(ctx: { db: QueryCtx["db"] }, reportId: Id<"feedbackReports">) {
  return await ctx.db
    .query("feedbackAttachments")
    .withIndex("by_report_id_and_index", (query) => query.eq("reportId", reportId))
    .collect();
}

async function storedBytes(ctx: { db: QueryCtx["db"] }) {
  return (await ctx.db.query("feedbackAttachmentUsage").first())?.storedBytes ?? 0;
}

export async function deleteBlob(ctx: MutationCtx, attachment: Doc<"feedbackAttachments">) {
  if (!attachment.storageId) return 0;
  await ctx.storage.delete(attachment.storageId);
  return attachment.bytes;
}

// Return released bytes so each mutation adjusts the shared usage row only once.
export async function deleteAttachments(
  ctx: MutationCtx,
  report: Doc<"feedbackReports">,
  attachments?: Doc<"feedbackAttachments">[],
) {
  let released = 0;
  for (const attachment of attachments ?? (await attachmentsOf(ctx, report._id))) {
    released += await deleteBlob(ctx, attachment);
    await ctx.db.delete(attachment._id);
  }
  return released + (await deleteCrashLog(ctx, report));
}

async function deleteCrashLog(ctx: MutationCtx, report: Doc<"feedbackReports">) {
  if (!report.crashLogStorageId) return 0;
  await ctx.storage.delete(report.crashLogStorageId);
  return report.crashLogBytes ?? 0;
}

export function diagnosticChunks(ctx: { db: QueryCtx["db"] }, reportId: Id<"feedbackReports">) {
  return ctx.db
    .query("feedbackDiagnosticChunks")
    .withIndex("by_report_and_index", (q) => q.eq("reportId", reportId));
}

export async function deleteDiagnosticReports(
  ctx: MutationCtx,
  chunks: Doc<"feedbackDiagnosticChunks">[],
) {
  for (const chunk of chunks) await ctx.db.delete(chunk._id);
  return chunks.reduce((bytes, chunk) => bytes + chunk.bytes.byteLength, 0);
}

export async function addStoredBytes(ctx: MutationCtx, delta: number) {
  if (delta === 0) return;
  const usage = await ctx.db.query("feedbackAttachmentUsage").first();
  if (usage) await ctx.db.patch(usage._id, { storedBytes: Math.max(0, usage.storedBytes + delta) });
  else await ctx.db.insert("feedbackAttachmentUsage", { storedBytes: Math.max(0, delta) });
}
