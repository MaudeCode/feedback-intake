import { v } from "convex/values";

import { internal } from "./_generated/api";
import type { Id } from "./_generated/dataModel";
import { internalMutation, type MutationCtx } from "./_generated/server";
import { followFor } from "./feedback";
import { configuredApps } from "./lib/apps";
import { longestBudgetWindowMs } from "./lib/budget";
import { bucketKey } from "./lib/feed";
import {
  addStoredBytes,
  deleteAttachments,
  deleteBlob,
  deleteDiagnosticReports,
  diagnosticChunks,
} from "./lib/storage";
import { patchSubmission } from "./testflight";
import { retryDelayMs } from "./lib/testflight";

const batchSize = 100;
// Reads include the documents Convex loads on delete. Reserve room for both scans and writes.
const diagBatchSize = 8;
const reportBatchSize = 20;
const day = 24 * 60 * 60 * 1_000;

async function resetTestFlightSubmissionForRefetch(
  ctx: MutationCtx,
  submissionId: Id<"testflightSubmissions">,
  errorCode: string,
  now: number,
) {
  const submission = await ctx.db.get(submissionId);
  if (!submission || submission.status !== "ready") return;
  const nextAttemptAt = now + retryDelayMs(submission.attempts);
  await patchSubmission(ctx, submission, {
    status: "fetch_failed",
    reportId: undefined,
    lastError: errorCode,
    leaseUntil: undefined,
    nextAttemptAt,
  });
  await ctx.scheduler.runAt(nextAttemptAt, internal.testflightActions.fetchSubmission, {
    testflightId: submission._id,
  });
}

export const prune = internalMutation({
  args: {},
  returns: v.object({ deleted: v.number() }),
  handler: async (ctx) => {
    const now = Date.now();
    const [
      expiredFollows,
      challenges,
      deliveredReports,
      pendingReports,
      staleAttachments,
      staleDiagChunks,
      rateLimits,
      cleanedTestFlight,
      rejectedTestFlight,
    ] = await Promise.all([
      ctx.db
        .query("feedbackFollows")
        .withIndex("by_expires_at", (q) => q.lte("expiresAt", now))
        .take(batchSize),
      ctx.db
        .query("attestChallenges")
        .withIndex("by_expires_at", (query) => query.lt("expiresAt", now))
        .take(batchSize),
      ctx.db
        .query("feedbackReports")
        .withIndex("by_status_and_delivered_at", (query) =>
          query.eq("status", "delivered").lt("deliveredAt", now - 7 * day),
        )
        .take(reportBatchSize),
      ctx.db
        .query("feedbackReports")
        .withIndex("by_status_and_created_at", (query) =>
          query.eq("status", "pending").lt("createdAt", now - 30 * day),
        )
        .take(reportBatchSize),
      ctx.db
        .query("feedbackAttachments")
        .withIndex("by_status_and_created_at", (query) =>
          query.eq("status", "stored").lt("createdAt", now - 7 * day),
        )
        .take(reportBatchSize),
      ctx.db
        .query("feedbackDiagnosticChunks")
        .withIndex("by_created_at", (query) => query.lt("createdAt", now - 7 * day))
        .take(diagBatchSize),
      ctx.db
        .query("rateLimits")
        .withIndex("by_window_started_at", (query) =>
          query.lt("windowStartedAt", now - longestBudgetWindowMs),
        )
        .take(batchSize),
      ctx.db
        .query("testflightSubmissions")
        .withIndex("by_status_and_received_at", (query) =>
          query.eq("status", "cleaned").lt("receivedAt", now - 30 * day),
        )
        .take(batchSize),
      ctx.db
        .query("testflightSubmissions")
        .withIndex("by_status_and_received_at", (query) =>
          query.eq("status", "rejected").lt("receivedAt", now - 30 * day),
        )
        .take(batchSize),
    ]);

    // ponytail: backfills follows stored before bucket keys; delete once none remain.
    const unbucketed = [];
    for (const appSlug of configuredApps().keys())
      unbucketed.push(
        ...(await ctx.db
          .query("feedbackFollows")
          .withIndex("by_app_bucket", (q) => q.eq("appSlug", appSlug).eq("bucket", undefined))
          .take(batchSize)),
      );
    for (const follow of unbucketed)
      await ctx.db.patch(follow._id, { bucket: await bucketKey(follow.publicKey) });

    const requeuedReportIds = new Set<Id<"feedbackReports">>();
    let deletedCount = 0;
    let released = 0;

    for (const attachment of staleAttachments) {
      if (requeuedReportIds.has(attachment.reportId)) continue;
      const report = await ctx.db.get(attachment.reportId);
      if (report?.status === "pending" && report.testflightSubmissionId) {
        requeuedReportIds.add(report._id);
        released += await deleteAttachments(ctx, report);
        await ctx.db.delete(report._id);
        deletedCount += 1;
        await resetTestFlightSubmissionForRefetch(
          ctx,
          report.testflightSubmissionId,
          "queued_evidence_expired",
          now,
        );
        continue;
      }
      released += await deleteBlob(ctx, attachment);
      await ctx.db.patch(attachment._id, { status: "missing", storageId: undefined });
    }
    released += await deleteDiagnosticReports(ctx, staleDiagChunks);
    for (const reportId of new Set(staleDiagChunks.map((chunk) => chunk.reportId))) {
      if (await diagnosticChunks(ctx, reportId).first()) continue;
      const report = await ctx.db.get(reportId);
      if (report?.hasDiagnosticReports)
        await ctx.db.patch(reportId, { hasDiagnosticReports: undefined });
    }

    // Chunks share the report creation time and expire before either report retention limit.
    // Defer flagged parents while the expiry scan still has pages, never fan out per report.
    const moreDiagnostics = staleDiagChunks.length === diagBatchSize;
    const expiredReports = [...deliveredReports, ...pendingReports].filter(
      (report) =>
        !requeuedReportIds.has(report._id) && !(moreDiagnostics && report.hasDiagnosticReports),
    );
    const documents = [
      ...expiredFollows,
      ...challenges,
      ...expiredReports,
      ...rateLimits,
      ...cleanedTestFlight,
      ...rejectedTestFlight,
    ];
    for (const report of expiredReports) {
      released += await deleteAttachments(ctx, report);
      if (report.status === "pending" && !report.testflightSubmissionId) {
        const follow = await followFor(ctx, report.appSlug, report.requestId);
        if (follow && follow.expiresAt > now) await ctx.db.delete(follow._id);
      }
      if (report.status === "pending" && report.testflightSubmissionId) {
        await resetTestFlightSubmissionForRefetch(
          ctx,
          report.testflightSubmissionId,
          "queued_report_expired",
          now,
        );
      }
    }
    for (const document of documents) await ctx.db.delete(document._id);
    deletedCount += documents.length;
    await addStoredBytes(ctx, -released);

    if (
      [expiredFollows, challenges, rateLimits, cleanedTestFlight, rejectedTestFlight].some(
        (rows) => rows.length === batchSize,
      ) ||
      [deliveredReports, pendingReports, staleAttachments].some(
        (rows) => rows.length === reportBatchSize,
      ) ||
      moreDiagnostics ||
      unbucketed.length >= batchSize
    ) {
      await ctx.scheduler.runAfter(0, internal.cleanup.prune, {});
    }
    return { deleted: deletedCount };
  },
});
