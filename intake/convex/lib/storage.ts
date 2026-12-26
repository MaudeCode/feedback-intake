import type { Doc, Id } from "../_generated/dataModel";
import type { MutationCtx, QueryCtx } from "../_generated/server";

export async function attachmentsOf(ctx: { db: QueryCtx["db"] }, reportId: Id<"feedbackReports">) {
  return await ctx.db
    .query("feedbackAttachments")
    .withIndex("by_report_id_and_index", (query) => query.eq("reportId", reportId))
    .collect();
}

export async function storedBytes(ctx: { db: QueryCtx["db"] }) {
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
