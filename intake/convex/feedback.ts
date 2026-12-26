import { bucketKey } from "./lib/feed";
import { ConvexError, v, type Infer } from "convex/values";

import { internal } from "./_generated/api";
import type { Doc, Id } from "./_generated/dataModel";
import {
  internalMutation,
  internalQuery,
  query,
  type MutationCtx,
  type QueryCtx,
} from "./_generated/server";
import releaseInfo from "./releaseInfo.json";
import { addStoredBytes, consumeBudget, openBudget, type Budget } from "./lib/budget";
import { sha256HexPattern, timingSafeEqual } from "./lib/crypto";
import {
  ackVerificationValidator,
  attachmentRefusalValidator,
  attachmentTypeValidator,
  deliveryFailureStageValidator,
  followValidator,
  inboxValidator,
  operatorAccess,
  payloadValidator,
  reportValidator,
  tierValidator,
  withoutInstallId,
} from "./lib/feedback";
import { configuredApps, isAnonymousReport, resolveApp } from "./lib/apps";
import { patchSubmission, testFlightQueueSummary } from "./testflight";

const hour = 60 * 60 * 1_000;
const day = 24 * hour;
const megabyte = 1_000_000;
const uploadWindowMs = 30 * 60 * 1_000;
const deliveryRetryMs = 120_000;
const storedBytesCeiling = 2_000 * megabyte;

const admissionValidator = v.union(
  v.object({ index: v.number(), status: v.literal("accepted"), expiresAt: v.number() }),
  v.object({ index: v.number(), status: v.literal("refused"), reason: attachmentRefusalValidator }),
  v.object({ index: v.number(), status: v.union(v.literal("stored"), v.literal("missing")) }),
);
type Admission = Infer<typeof admissionValidator>;

const uploadRefusalValidator = v.union(
  v.object({ status: v.literal("unauthorized") }),
  v.object({ status: v.literal("expired") }),
);

async function attachmentsOf(ctx: { db: QueryCtx["db"] }, reportId: Id<"feedbackReports">) {
  return await ctx.db
    .query("feedbackAttachments")
    .withIndex("by_report_id_and_index", (query) => query.eq("reportId", reportId))
    .collect();
}

async function attachmentAt(ctx: { db: QueryCtx["db"] }, reportId: string, index: number) {
  const id = ctx.db.normalizeId("feedbackReports", reportId);
  return (
    id &&
    (await ctx.db
      .query("feedbackAttachments")
      .withIndex("by_report_id_and_index", (query) => query.eq("reportId", id).eq("index", index))
      .unique())
  );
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
  if (report.crashLogStorageId) {
    await ctx.storage.delete(report.crashLogStorageId);
    released += report.crashLogBytes ?? 0;
  }
  return released;
}

export function diagnosticChunks(ctx: { db: QueryCtx["db"] }, reportId: Id<"feedbackReports">) {
  return ctx.db
    .query("feedbackDiagnosticChunks")
    .withIndex("by_report_and_index", (q) => q.eq("reportId", reportId));
}

export async function deleteDiagnosticChunks(
  ctx: MutationCtx,
  chunks: Doc<"feedbackDiagnosticChunks">[],
) {
  for (const chunk of chunks) await ctx.db.delete(chunk._id);
  return chunks.reduce((bytes, chunk) => bytes + chunk.bytes.byteLength, 0);
}

async function replayAdmissions(
  ctx: MutationCtx,
  report: Doc<"feedbackReports">,
  tokenHashes: readonly string[],
  now: number,
): Promise<Admission[]> {
  const admissions: Admission[] = [];
  for (const attachment of await attachmentsOf(ctx, report._id)) {
    const { index, status, uploadExpiresAt } = attachment;
    if (status === "refused") {
      admissions.push({ index, status, reason: attachment.reason ?? "quota" });
    } else if (status === "awaiting" && uploadExpiresAt !== undefined && uploadExpiresAt > now) {
      await ctx.db.patch(attachment._id, { tokenHash: tokenHashes[index] });
      admissions.push({ index, status: "accepted", expiresAt: uploadExpiresAt });
    } else {
      admissions.push({ index, status: status === "stored" ? "stored" : "missing" });
    }
  }
  return admissions;
}

export const getDiagnosticReports = internalQuery({
  args: { reportId: v.string() },
  returns: v.array(v.bytes()),
  handler: async (ctx, { reportId }) => {
    const id = ctx.db.normalizeId("feedbackReports", reportId);
    const report = id ? await ctx.db.get(id) : null;
    if (report?.status !== "pending" || !report.hasDiagnosticReports) return [];
    const chunks = await diagnosticChunks(ctx, report._id).collect();
    // An expiry batch may have already removed the start of this JSON payload.
    return chunks[0]?.index === 0 ? chunks.map((chunk) => chunk.bytes) : [];
  },
});

export function followFor(ctx: { db: QueryCtx["db"] }, appSlug: string, requestId: string) {
  return ctx.db
    .query("feedbackFollows")
    .withIndex("by_request", (q) => q.eq("appSlug", appSlug).eq("requestId", requestId))
    .unique();
}

function byVerifier(ctx: MutationCtx, appSlug: string, verifier: string) {
  return ctx.db
    .query("feedbackFollows")
    .withIndex("by_verifier", (q) => q.eq("appSlug", appSlug).eq("verifier", verifier))
    .unique();
}

export const revokeFollow = internalMutation({
  args: { appSlug: v.string(), verifier: v.string() },
  returns: v.null(),
  handler: async (ctx, { appSlug, verifier }) => {
    const follow = await byVerifier(ctx, appSlug, verifier);
    if (follow) {
      const report = await ctx.db.get(follow.reportId);
      if (report?.requiresInboxIdentity)
        await ctx.db.patch(report._id, { requiresInboxIdentity: false });
      await ctx.db.delete(follow._id);
    }
    return null;
  },
});

export const submit = internalMutation({
  args: {
    appSlug: v.string(),
    report: reportValidator,
    follow: v.optional(followValidator),
    anonymous: v.boolean(),
    diagnosticReports: v.optional(v.bytes()),
    payloadHash: v.string(),
    legacyPayloadHash: v.optional(v.string()),
    installHash: v.optional(v.string()),
    addressHash: v.optional(v.string()),
    uploadTokenHashes: v.array(v.string()),
    attachmentsDisabled: v.boolean(),
    now: v.number(),
    attested: v.optional(v.object({ keyId: v.string(), counter: v.number() })),
  },
  returns: v.union(
    v.object({
      status: v.literal("accepted"),
      reportId: v.id("feedbackReports"),
      attachments: v.optional(v.array(admissionValidator)),
      follow: v.optional(v.union(v.literal("accepted"), v.literal("withoutFollow"))),
    }),
    v.object({ status: v.literal("idempotency_conflict") }),
    v.object({ status: v.literal("rate_limited"), retryAfterMs: v.number() }),
    v.object({ status: v.literal("unauthorized") }),
    v.object({ status: v.literal("diagnostics_disabled") }),
  ),
  handler: async (ctx, args) => {
    const { appSlug } = args;
    if (args.attested) {
      const key = await ctx.db
        .query("attestKeys")
        .withIndex("by_app_and_key_id", (query) =>
          query.eq("appSlug", appSlug).eq("keyId", args.attested!.keyId),
        )
        .unique();
      if (!key || args.attested.counter <= key.counter || args.follow?.publicKey === key.publicKey)
        return { status: "unauthorized" as const };
      await ctx.db.patch(key._id, { counter: args.attested.counter });
    }
    if (args.diagnosticReports && !args.attested) return { status: "unauthorized" as const };
    const { installHash } = args;
    if (!args.attested && !installHash) return { status: "unauthorized" as const };

    const { follow } = args;
    if (follow && (!args.attested || args.report.client.platform !== "ios"))
      return { status: "unauthorized" as const };
    const prior = await followFor(ctx, appSlug, args.report.requestId);
    const manifest = args.report.attachments;
    const existing = await ctx.db
      .query("feedbackReports")
      .withIndex("by_app_and_request_id", (query) =>
        query.eq("appSlug", appSlug).eq("requestId", args.report.requestId),
      )
      .unique();
    if (existing) {
      if (
        existing.payloadHash !== args.payloadHash &&
        existing.payloadHash !== args.legacyPayloadHash
      )
        return { status: "idempotency_conflict" as const };
      return {
        status: "accepted" as const,
        reportId: existing._id,
        follow: follow
          ? prior && prior.expiresAt > args.now
            ? ("accepted" as const)
            : ("withoutFollow" as const)
          : undefined,
        ...(manifest
          ? { attachments: await replayAdmissions(ctx, existing, args.uploadTokenHashes, args.now) }
          : {}),
      };
    }

    // Delivered payloads age out before receipts. A late retry must never requeue the report.
    if (prior) {
      if (!follow || prior.payloadHash !== args.payloadHash || prior.expiresAt <= args.now)
        return { status: "idempotency_conflict" as const };
      return { status: "accepted" as const, reportId: prior.reportId, follow: "accepted" as const };
    }
    const enabled = follow && resolveApp(appSlug)?.allowFollowing;
    // Bound first admission, not authenticated recovery of an existing report.
    if (follow && (follow.issuedAt < args.now - day || follow.issuedAt > args.now + 5 * 60_000))
      return { status: "idempotency_conflict" as const };
    if (enabled && follow) {
      const reusedKey = await ctx.db
        .query("feedbackFollows")
        .withIndex("by_key", (q) => q.eq("publicKey", follow.publicKey))
        .first();
      if (reusedKey || (await byVerifier(ctx, appSlug, follow.verifier)))
        return { status: "idempotency_conflict" as const };
    }

    const tier = args.attested ? ("verified" as const) : ("unverified" as const);
    const perAppGlobal: Budget = { key: `feedback:${appSlug}:global`, windowMs: day, limit: 500 };
    const globalAll: Budget = { key: "feedback:all:global", windowMs: day, limit: 2_000 };
    const budget = await consumeBudget(
      ctx,
      args.now,
      args.attested
        ? [
            { key: `feedback:${appSlug}:key:${args.attested.keyId}`, windowMs: hour, limit: 10 },
            perAppGlobal,
            globalAll,
          ]
        : [
            { key: `feedback:${appSlug}:install:${installHash}`, windowMs: hour, limit: 3 },
            ...(args.addressHash
              ? [
                  {
                    key: `feedback:${appSlug}:address:${args.addressHash}`,
                    windowMs: hour,
                    limit: 5,
                  },
                ]
              : []),
            { key: `feedback:${appSlug}:unverified`, windowMs: day, limit: 100 },
            perAppGlobal,
            globalAll,
          ],
    );
    if (!budget.ok) return { status: "rate_limited" as const, retryAfterMs: budget.retryAfterMs };

    const byteBudgets: Budget[] = [
      ...(args.attested
        ? [
            {
              key: `feedback-bytes:${appSlug}:key:${args.attested.keyId}`,
              windowMs: day,
              limit: 50 * megabyte,
            },
          ]
        : []),
      { key: `feedback-bytes:${appSlug}:global`, windowMs: day, limit: 200 * megabyte },
      { key: "feedback-bytes:all:global", windowMs: day, limit: 600 * megabyte },
    ];

    const diagnosticBytes = args.diagnosticReports?.byteLength ?? 0;
    if (diagnosticBytes && args.attachmentsDisabled)
      return { status: "diagnostics_disabled" as const };
    const media =
      diagnosticBytes || (args.attested && manifest?.length && !args.attachmentsDisabled)
        ? await openBudget(ctx, args.now, byteBudgets)
        : null;
    let committed = media ? await storedBytes(ctx) : 0;
    if (diagnosticBytes && media) {
      if (committed + diagnosticBytes > storedBytesCeiling)
        return { status: "rate_limited" as const, retryAfterMs: hour };
      const diagBudget = media.charge(diagnosticBytes);
      if (!diagBudget.ok)
        return { status: "rate_limited" as const, retryAfterMs: diagBudget.retryAfterMs };
      committed += diagnosticBytes;
      await addStoredBytes(ctx, diagnosticBytes);
    }

    const admissions: Admission[] = [];
    for (const [index, entry] of (manifest ?? []).entries()) {
      const reason = args.attachmentsDisabled
        ? ("disabled" as const)
        : tier !== "verified"
          ? ("tier" as const)
          : committed + entry.bytes > storedBytesCeiling || !media?.charge(entry.bytes).ok
            ? ("quota" as const)
            : null;
      if (reason) {
        admissions.push({ index, status: "refused", reason });
      } else {
        committed += entry.bytes;
        admissions.push({ index, status: "accepted", expiresAt: args.now + uploadWindowMs });
      }
    }
    await media?.commit();

    const uploading = admissions.some((admission) => admission.status === "accepted");
    const reportId = await ctx.db.insert("feedbackReports", {
      appSlug,
      requestId: args.report.requestId,
      payloadHash: args.payloadHash,
      tier,
      ...(args.attested && !args.anonymous ? { keyId: args.attested.keyId } : {}),
      ...(installHash ? { installHash } : {}),
      requiresInboxIdentity: Boolean(enabled),
      payload: { ...args.report, server: { webVersion: releaseInfo.version } },
      ...(args.diagnosticReports ? { hasDiagnosticReports: true } : {}),
      status: uploading ? "uploading" : "pending",
      createdAt: args.now,
      queuedAt: args.now,
    });

    if (follow && enabled) {
      await ctx.db.insert("feedbackFollows", {
        appSlug,
        requestId: args.report.requestId,
        reportId,
        payloadHash: args.payloadHash,
        publicKey: follow.publicKey,
        verifier: follow.verifier,
        // Never, until the publisher commits a final status.
        expiresAt: Number.MAX_SAFE_INTEGER,
        bucket: await bucketKey(follow.publicKey),
      });
    }

    if (args.diagnosticReports) {
      const chunkSize = 512 * 1024;
      for (let offset = 0; offset < args.diagnosticReports.byteLength; offset += chunkSize) {
        await ctx.db.insert("feedbackDiagnosticChunks", {
          reportId,
          index: offset / chunkSize,
          bytes: args.diagnosticReports.slice(offset, offset + chunkSize),
          createdAt: args.now,
        });
      }
    }

    for (const [index, entry] of (manifest ?? []).entries()) {
      const admission = admissions[index]!;
      await ctx.db.insert("feedbackAttachments", {
        appSlug,
        reportId,
        index,
        ...entry,
        createdAt: args.now,
        ...(admission.status === "accepted"
          ? {
              status: "awaiting" as const,
              tokenHash: args.uploadTokenHashes[index],
              uploadExpiresAt: admission.expiresAt,
            }
          : {
              status: "refused" as const,
              reason: admission.status === "refused" ? admission.reason : undefined,
            }),
      });
    }

    if (uploading) {
      await ctx.scheduler.runAt(args.now + uploadWindowMs, internal.feedback.closeUploads, {
        reportId,
      });
    }
    return {
      status: "accepted" as const,
      reportId,
      follow: follow ? (enabled ? ("accepted" as const) : ("withoutFollow" as const)) : undefined,
      ...(manifest ? { attachments: admissions } : {}),
    };
  },
});

const uploadTargetArgs = {
  appSlug: v.string(),
  reportId: v.string(),
  index: v.number(),
  tokenHash: v.string(),
  now: v.number(),
};

async function uploadTarget(
  ctx: { db: QueryCtx["db"] },
  args: { appSlug: string; reportId: string; index: number; tokenHash: string; now: number },
): Promise<Doc<"feedbackAttachments"> | "unauthorized" | "expired"> {
  const attachment = await attachmentAt(ctx, args.reportId, args.index);
  if (
    !attachment ||
    attachment.appSlug !== args.appSlug ||
    attachment.status !== "awaiting" ||
    !attachment.tokenHash ||
    !timingSafeEqual(attachment.tokenHash, args.tokenHash)
  ) {
    return "unauthorized";
  }
  return (attachment.uploadExpiresAt ?? 0) > args.now ? attachment : "expired";
}

export const uploadSlot = internalQuery({
  args: uploadTargetArgs,
  returns: v.union(
    v.object({
      status: v.literal("ok"),
      contentType: attachmentTypeValidator,
      bytes: v.number(),
      sha256: v.string(),
    }),
    uploadRefusalValidator,
  ),
  handler: async (ctx, args) => {
    const target = await uploadTarget(ctx, args);
    if (typeof target === "string") return { status: target };
    return {
      status: "ok" as const,
      contentType: target.contentType,
      bytes: target.bytes,
      sha256: target.sha256,
    };
  },
});

export const recordUpload = internalMutation({
  args: { ...uploadTargetArgs, storageId: v.id("_storage") },
  returns: v.union(v.object({ status: v.literal("stored") }), uploadRefusalValidator),
  handler: async (ctx, args) => {
    const target = await uploadTarget(ctx, args);
    if (typeof target === "string") return { status: target };
    await ctx.db.patch(target._id, {
      status: "stored",
      storageId: args.storageId,
      tokenHash: undefined,
    });
    await addStoredBytes(ctx, target.bytes);
    const awaiting = (await attachmentsOf(ctx, target.reportId)).some(
      (item) => item.status === "awaiting",
    );
    const report = await ctx.db.get(target.reportId);
    if (!awaiting && report?.status === "uploading")
      await ctx.db.patch(report._id, { status: "pending" });
    return { status: "stored" as const };
  },
});

export const closeUploads = internalMutation({
  args: { reportId: v.id("feedbackReports") },
  returns: v.null(),
  handler: async (ctx, args) => {
    const report = await ctx.db.get(args.reportId);
    if (report?.status !== "uploading") return null;
    for (const attachment of await attachmentsOf(ctx, report._id)) {
      if (attachment.status === "awaiting") {
        await ctx.db.patch(attachment._id, { status: "missing", tokenHash: undefined });
      }
    }
    await ctx.db.patch(report._id, { status: "pending" });
    return null;
  },
});

function readyReports(ctx: QueryCtx, limit: number, appSlug?: string) {
  if (appSlug !== undefined) {
    return ctx.db
      .query("feedbackReports")
      .withIndex("by_app_and_status_and_retry_at_and_queued_at_and_created_at", (query) =>
        query.eq("appSlug", appSlug).eq("status", "pending").eq("retryAt", undefined),
      )
      .take(limit);
  }
  return ctx.db
    .query("feedbackReports")
    .withIndex("by_status_and_retry_at_and_queued_at_and_created_at", (query) =>
      query.eq("status", "pending").eq("retryAt", undefined),
    )
    .take(limit);
}

export const listPending = internalQuery({
  args: { limit: v.number(), appSlug: v.optional(v.string()) },
  returns: v.array(
    v.object({
      reportId: v.id("feedbackReports"),
      appId: v.string(),
      tier: tierValidator,
      createdAt: v.number(),
      payload: payloadValidator,
      requiresInboxIdentity: v.optional(v.boolean()),
      hasDiagnosticReports: v.optional(v.boolean()),
      hasCrashLog: v.optional(v.boolean()),
      crashLogBytes: v.optional(v.number()),
      crashLogSha256: v.optional(v.string()),
      attachments: v.array(
        v.object({
          index: v.number(),
          contentType: attachmentTypeValidator,
          bytes: v.number(),
          sha256: v.string(),
          status: v.union(v.literal("stored"), v.literal("missing"), v.literal("refused")),
          reason: v.optional(attachmentRefusalValidator),
        }),
      ),
    }),
  ),
  handler: async (ctx, args) => {
    const reports = await readyReports(ctx, args.limit, args.appSlug);
    const apps = configuredApps();
    return await Promise.all(
      reports.map(async (report) => {
        const app = apps.get(report.appSlug) ?? null;
        // Only older reports lack the admission decision. Honor accepted receipts
        // even if the app stops accepting new follows before delivery.
        const needsInbox =
          report.requiresInboxIdentity ??
          (app?.allowFollowing && (await followFor(ctx, report.appSlug, report.requestId)));
        const attachments =
          report.payload.attachments?.length ||
          report.payload.testflight?.submissionType === "screenshot"
            ? await attachmentsOf(ctx, report._id)
            : [];
        return {
          reportId: report._id,
          appId: report.appSlug,
          tier: report.tier,
          createdAt: report.createdAt,
          payload: isAnonymousReport(app, report.tier, report.payload.client.platform)
            ? withoutInstallId(report.payload)
            : report.payload,
          requiresInboxIdentity: needsInbox ? true : undefined,
          hasDiagnosticReports: report.hasDiagnosticReports,
          ...(report.crashLogStorageId
            ? {
                hasCrashLog: true,
                crashLogBytes: report.crashLogBytes,
                crashLogSha256: report.crashLogSha256,
              }
            : {}),
          attachments: attachments.map(({ index, contentType, bytes, sha256, status, reason }) => ({
            index,
            contentType,
            bytes,
            sha256,
            status: status === "awaiting" ? ("missing" as const) : status,
            reason,
          })),
        };
      }),
    );
  },
});

export const queueStatus = internalQuery({
  args: { appSlug: v.optional(v.string()) },
  returns: v.object({
    oldestPendingCreatedAt: v.union(v.number(), v.null()),
    lastSuccessfulDeliveryAt: v.union(v.number(), v.null()),
    failureStage: v.union(deliveryFailureStageValidator, v.null()),
    testflight: v.optional(
      v.object({
        pendingFetch: v.number(),
        failedFetch: v.number(),
        pendingCleanup: v.number(),
        failedCleanup: v.number(),
      }),
    ),
  }),
  handler: async (ctx, { appSlug }) => {
    const [oldest, deliveryStates, latestDelivery, failed, tfSummary] = await Promise.all([
      appSlug !== undefined
        ? ctx.db
            .query("feedbackReports")
            .withIndex("by_app_and_status_and_created_at", (q) =>
              q.eq("appSlug", appSlug).eq("status", "pending"),
            )
            .first()
        : ctx.db
            .query("feedbackReports")
            .withIndex("by_status_and_created_at", (q) => q.eq("status", "pending"))
            .first(),
      appSlug !== undefined
        ? ctx.db
            .query("feedbackDeliveryState")
            .withIndex("by_app_slug", (q) => q.eq("appSlug", appSlug))
            .collect()
        : ctx.db.query("feedbackDeliveryState").collect(),
      appSlug !== undefined
        ? ctx.db
            .query("feedbackReports")
            .withIndex("by_app_and_status_and_delivered_at", (q) =>
              q.eq("appSlug", appSlug).eq("status", "delivered").gt("deliveredAt", undefined),
            )
            .order("desc")
            .first()
        : ctx.db
            .query("feedbackReports")
            .withIndex("by_status_and_delivered_at", (q) =>
              q.eq("status", "delivered").gt("deliveredAt", undefined),
            )
            .order("desc")
            .first(),
      appSlug !== undefined
        ? ctx.db
            .query("feedbackReports")
            .withIndex("by_app_and_status_and_delivery_failure_stage", (q) =>
              q
                .eq("appSlug", appSlug)
                .eq("status", "pending")
                .gt("deliveryFailureStage", undefined),
            )
            .first()
        : ctx.db
            .query("feedbackReports")
            .withIndex("by_status_and_delivery_failure_stage", (q) =>
              q.eq("status", "pending").gt("deliveryFailureStage", undefined),
            )
            .first(),
      testFlightQueueSummary(ctx, appSlug),
    ]);
    const { pendingFetch, failedFetch, pendingCleanup, failedCleanup, oldestPendingAt } = tfSummary;
    const stateMax = deliveryStates.reduce(
      (max, row) => Math.max(max, row.lastSuccessfulDeliveryAt),
      0,
    );
    const latest = latestDelivery?.deliveredAt ?? 0;
    const combined = Math.max(stateMax, latest);
    const pendingCandidates = [oldest?.createdAt, oldestPendingAt].filter(
      (value): value is number => value !== null && value !== undefined,
    );
    const oldestPendingCreatedAt = pendingCandidates.length ? Math.min(...pendingCandidates) : null;
    const failureStage =
      failed?.deliveryFailureStage ??
      (failedFetch > 0 ? "apple_fetch" : failedCleanup > 0 ? "apple_cleanup" : null);
    return {
      oldestPendingCreatedAt,
      lastSuccessfulDeliveryAt: combined > 0 ? combined : null,
      failureStage,
      ...(pendingFetch > 0 || pendingCleanup > 0
        ? { testflight: { pendingFetch, failedFetch, pendingCleanup, failedCleanup } }
        : {}),
    };
  },
});

export const pendingSignal = query({
  args: { token: v.string(), appId: v.optional(v.string()) },
  returns: v.array(v.id("feedbackReports")),
  handler: async (ctx, args) => {
    if ((await operatorAccess(args.token)) !== "granted") throw new ConvexError("unauthorized");
    const reports = await readyReports(ctx, 50, args.appId);
    return reports.map((report) => report._id);
  },
});

export const deferDelivery = internalMutation({
  args: {
    reportId: v.string(),
    failureStage: v.optional(deliveryFailureStageValidator),
    now: v.number(),
  },
  returns: v.boolean(),
  handler: async (ctx, { reportId, failureStage, now }) => {
    const id = ctx.db.normalizeId("feedbackReports", reportId);
    const report = id ? await ctx.db.get(id) : null;
    if (!report) return false;
    if (report.status !== "pending") return true;
    if (report.retryAt === undefined) {
      const retryAt = now + deliveryRetryMs;
      await ctx.db.patch(report._id, {
        retryAt,
        queuedAt: retryAt,
        deliveryFailureStage: failureStage ?? report.deliveryFailureStage,
      });
      await ctx.scheduler.runAt(retryAt, internal.feedback.resumeDelivery, {
        reportId: report._id,
        retryAt,
      });
    } else if (failureStage !== undefined && failureStage !== report.deliveryFailureStage) {
      await ctx.db.patch(report._id, { deliveryFailureStage: failureStage });
    }
    return true;
  },
});

export const resumeDelivery = internalMutation({
  args: { reportId: v.id("feedbackReports"), retryAt: v.number() },
  returns: v.null(),
  handler: async (ctx, { reportId, retryAt }) => {
    const report = await ctx.db.get(reportId);
    if (report?.status === "pending" && report.retryAt === retryAt) {
      await ctx.db.patch(reportId, { retryAt: undefined });
    }
    return null;
  },
});

export const storedAttachment = internalQuery({
  args: { reportId: v.string(), index: v.number() },
  returns: v.union(v.null(), v.id("_storage")),
  handler: async (ctx, args) => {
    return (await attachmentAt(ctx, args.reportId, args.index))?.storageId ?? null;
  },
});

export const storedCrashLog = internalQuery({
  args: { reportId: v.string() },
  returns: v.union(v.null(), v.id("_storage")),
  handler: async (ctx, { reportId }) => {
    const id = ctx.db.normalizeId("feedbackReports", reportId);
    const report = id ? await ctx.db.get(id) : null;
    if (report?.status !== "pending" || !report.crashLogStorageId) return null;
    return report.crashLogStorageId;
  },
});

async function recordFeedbackDelivery(ctx: MutationCtx, appSlug: string, deliveredAt: number) {
  const existing = await ctx.db
    .query("feedbackDeliveryState")
    .withIndex("by_app_slug", (q) => q.eq("appSlug", appSlug))
    .unique();
  if (!existing)
    await ctx.db.insert("feedbackDeliveryState", {
      appSlug,
      lastSuccessfulDeliveryAt: deliveredAt,
    });
  else if (deliveredAt > existing.lastSuccessfulDeliveryAt) {
    await ctx.db.patch(existing._id, { lastSuccessfulDeliveryAt: deliveredAt });
  }
}

function isValidTestFlightVerification(
  report: Doc<"feedbackReports">,
  attachments: Doc<"feedbackAttachments">[],
  verification: Infer<typeof ackVerificationValidator> | undefined,
): boolean {
  const tf = report.payload.testflight;
  if (!tf) return true;
  if (!verification) return false;
  if (
    !verification.ticketId.trim() ||
    !verification.kanvilProjectId.trim() ||
    !Number.isSafeInteger(verification.verifiedAt) ||
    verification.verifiedAt <= 0
  ) {
    return false;
  }
  const byName = new Map(verification.attachments.map((item) => [item.name, item]));
  if (byName.size !== verification.attachments.length) return false;

  let expectedCount = 0;
  for (const attachment of attachments) {
    if (attachment.status !== "stored") return false;
    const isPng = attachment.contentType === "image/png";
    const expectedName = isPng
      ? `attachment-${attachment.index}.png`
      : `attachment-${attachment.index}.jpg`;
    const expectedType = isPng ? "image/png" : "image/jpeg";
    const verified = byName.get(expectedName);
    if (
      !verified ||
      verified.contentType !== expectedType ||
      !Number.isSafeInteger(verified.bytes) ||
      verified.bytes < 1 ||
      verified.bytes > 10_000_000 ||
      !sha256HexPattern.test(verified.sha256)
    ) {
      return false;
    }
    expectedCount += 1;
  }

  if (tf.submissionType === "screenshot") {
    if (verification.crashLogStatus !== "not_applicable") return false;
  } else if (tf.crashLogStatus === "attached") {
    if (verification.crashLogStatus !== "attached" || !report.crashLogStorageId) return false;
    const verifiedLog = byName.get("testflight-crash-log.txt");
    if (
      !verifiedLog ||
      verifiedLog.contentType !== "text/plain" ||
      verifiedLog.bytes !== report.crashLogBytes ||
      verifiedLog.sha256 !== report.crashLogSha256
    ) {
      return false;
    }
    expectedCount += 1;
  } else {
    if (verification.crashLogStatus !== "absent") return false;
  }

  return verification.attachments.length === expectedCount;
}

export const acknowledge = internalMutation({
  args: {
    reportId: v.string(),
    ticketKey: v.string(),
    inbox: v.optional(inboxValidator),
    verification: v.optional(ackVerificationValidator),
    now: v.number(),
  },
  returns: v.union(
    v.object({ status: v.literal("delivered") }),
    v.object({ status: v.literal("not_found") }),
    v.object({ status: v.literal("ticket_key_conflict") }),
    v.object({ status: v.literal("verification_required") }),
  ),
  handler: async (ctx, args) => {
    const id = ctx.db.normalizeId("feedbackReports", args.reportId);
    const report = id ? await ctx.db.get(id) : null;
    if (!report) return { status: "not_found" as const };
    const follow = await followFor(ctx, report.appSlug, report.requestId);
    if (follow && follow.expiresAt > args.now) {
      if (!args.inbox) {
        // Repair a pre-marker report on retry even if following has since been disabled.
        if (report.status === "pending" && report.requiresInboxIdentity === undefined)
          await ctx.db.patch(report._id, { requiresInboxIdentity: true });
        return { status: "verification_required" as const };
      }
      if (
        follow.inbox &&
        (follow.inbox.ticketId !== args.inbox.ticketId ||
          follow.inbox.kanvilProjectId !== args.inbox.kanvilProjectId)
      )
        return { status: "ticket_key_conflict" as const };
    }
    if (report.status === "delivered") {
      return report.ticketKey === args.ticketKey
        ? { status: "delivered" as const }
        : { status: "ticket_key_conflict" as const };
    }
    const attachments = await attachmentsOf(ctx, report._id);
    if (!isValidTestFlightVerification(report, attachments, args.verification)) {
      return { status: "verification_required" as const };
    }

    if (follow && follow.expiresAt > args.now)
      await ctx.db.patch(follow._id, { inbox: args.inbox });
    await ctx.db.patch(report._id, {
      status: "delivered",
      ticketKey: args.ticketKey,
      deliveredAt: args.now,
      deliveryFailureStage: undefined,
      retryAt: undefined,
      hasDiagnosticReports: undefined,
      requiresInboxIdentity: undefined,
      crashLogStorageId: undefined,
      crashLogBytes: undefined,
      crashLogSha256: undefined,
    });
    await recordFeedbackDelivery(ctx, report.appSlug, args.now);
    let released = await deleteAttachments(ctx, report, attachments);
    if (report.hasDiagnosticReports)
      released += await deleteDiagnosticChunks(
        ctx,
        await diagnosticChunks(ctx, report._id).collect(),
      );
    await addStoredBytes(ctx, -released);

    if (report.payload.testflight && report.testflightSubmissionId && args.verification) {
      const submission = await ctx.db.get(report.testflightSubmissionId);
      if (submission && submission.status === "ready") {
        await patchSubmission(ctx, submission, {
          status: "cleanup_pending",
          ticketKey: args.ticketKey,
          ticketId: args.verification.ticketId.trim(),
          kanvilProjectId: args.verification.kanvilProjectId.trim(),
          verifiedAt: args.now,
          cleanupAttempts: 0,
          nextAttemptAt: args.now,
          lastError: undefined,
        });
        await ctx.scheduler.runAfter(0, internal.testflightActions.cleanupSubmission, {
          testflightId: submission._id,
        });
      }
    }
    return { status: "delivered" as const };
  },
});
