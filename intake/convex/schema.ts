import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

import {
  attachmentRefusalValidator,
  attachmentTypeValidator,
  deliveryFailureStageValidator,
  payloadValidator,
  tierValidator,
} from "./lib/feedback";

export default defineSchema({
  rateLimits: defineTable({
    key: v.string(),
    windowStartedAt: v.number(),
    attempts: v.number(),
  })
    .index("by_key", ["key"])
    .index("by_window_started_at", ["windowStartedAt"]),

  attestChallenges: defineTable({
    appSlug: v.string(),
    challengeHash: v.string(),
    expiresAt: v.number(),
  })
    .index("by_app_and_challenge_hash", ["appSlug", "challengeHash"])
    .index("by_expires_at", ["expiresAt"]),

  attestKeys: defineTable({
    appSlug: v.string(),
    keyId: v.string(),
    publicKey: v.string(),
    environment: v.union(v.literal("development"), v.literal("production")),
    appleAppId: v.string(),
    counter: v.number(),
    createdAt: v.number(),
  }).index("by_app_and_key_id", ["appSlug", "keyId"]),

  feedbackReports: defineTable({
    appSlug: v.string(),
    requestId: v.string(),
    payloadHash: v.string(),
    tier: tierValidator,
    keyId: v.optional(v.string()),
    installHash: v.optional(v.string()),
    payload: payloadValidator,
    hasDiagnosticReports: v.optional(v.boolean()),
    status: v.union(v.literal("uploading"), v.literal("pending"), v.literal("delivered")),
    ticketKey: v.optional(v.string()),
    createdAt: v.number(),
    queuedAt: v.number(),
    retryAt: v.optional(v.number()),
    deliveryFailureStage: v.optional(deliveryFailureStageValidator),
    deliveredAt: v.optional(v.number()),
  })
    .index("by_app_and_request_id", ["appSlug", "requestId"])
    .index("by_status_and_retry_at_and_queued_at_and_created_at", [
      "status",
      "retryAt",
      "queuedAt",
      "createdAt",
    ])
    .index("by_app_and_status_and_retry_at_and_queued_at_and_created_at", [
      "appSlug",
      "status",
      "retryAt",
      "queuedAt",
      "createdAt",
    ])
    .index("by_status_and_created_at", ["status", "createdAt"])
    .index("by_app_and_status_and_created_at", ["appSlug", "status", "createdAt"])
    .index("by_status_and_delivered_at", ["status", "deliveredAt"])
    .index("by_app_and_status_and_delivered_at", ["appSlug", "status", "deliveredAt"])
    .index("by_status_and_delivery_failure_stage", ["status", "deliveryFailureStage"])
    .index("by_app_and_status_and_delivery_failure_stage", [
      "appSlug",
      "status",
      "deliveryFailureStage",
    ]),

  feedbackAttachments: defineTable({
    appSlug: v.string(),
    reportId: v.id("feedbackReports"),
    index: v.number(),
    contentType: attachmentTypeValidator,
    bytes: v.number(),
    sha256: v.string(),
    status: v.union(
      v.literal("awaiting"),
      v.literal("stored"),
      v.literal("missing"),
      v.literal("refused"),
    ),
    reason: v.optional(attachmentRefusalValidator),
    tokenHash: v.optional(v.string()),
    uploadExpiresAt: v.optional(v.number()),
    storageId: v.optional(v.id("_storage")),
    createdAt: v.number(),
  })
    .index("by_report_id_and_index", ["reportId", "index"])
    .index("by_status_and_created_at", ["status", "createdAt"]),

  feedbackDiagnosticChunks: defineTable({
    reportId: v.id("feedbackReports"),
    index: v.number(),
    bytes: v.bytes(),
    createdAt: v.number(),
  })
    .index("by_report_and_index", ["reportId", "index"])
    .index("by_created_at", ["createdAt"]),

  feedbackAttachmentUsage: defineTable({
    storedBytes: v.number(),
  }),

  feedbackDeliveryState: defineTable({
    appSlug: v.string(),
    lastSuccessfulDeliveryAt: v.number(),
  }).index("by_app_slug", ["appSlug"]),
});
