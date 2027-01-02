import { attestedKeyValidator } from "./lib/appAttest";
import { bucketPublication, envelope, signedDepth } from "./lib/feed";
import { defineSchema, defineTable } from "convex/server";
import { v } from "convex/values";

import {
  attachmentRefusalValidator,
  attachmentTypeValidator,
  deliveryFailureStageValidator,
  inboxValidator,
  payloadValidator,
  testflightSubmissionTypeValidator,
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
    ...attestedKeyValidator.fields,
    counter: v.number(),
    createdAt: v.number(),
  }).index("by_app_and_key_id", ["appSlug", "keyId"]),

  // ponytail: kept while the issuer key is accepted. Deleting a row makes its token spendable again,
  // so clear a key's rows only after retiring it. Add a sweep if the table ever grows large.
  spentTokens: defineTable({
    issuerKeyId: v.string(),
    nonce: v.string(),
    requestId: v.string(),
    payloadHash: v.string(),
    reportId: v.id("feedbackReports"),
  }).index("by_issuer_and_nonce", ["issuerKeyId", "nonce"]),

  testflightQueueCounts: defineTable({
    appSlug: v.string(),
    counts: v.record(v.string(), v.number()),
  }).index("by_app", ["appSlug"]),

  testflightSubmissions: defineTable({
    appSlug: v.string(),
    submissionType: testflightSubmissionTypeValidator,
    submissionId: v.string(),
    requestId: v.string(),
    status: v.union(
      v.literal("queued"),
      v.literal("fetching"),
      v.literal("fetch_failed"),
      v.literal("ready"),
      v.literal("cleanup_pending"),
      v.literal("cleanup_running"),
      v.literal("cleanup_verifying"),
      v.literal("cleanup_failed"),
      v.literal("cleaned"),
      v.literal("rejected"),
    ),
    lastEventId: v.string(),
    reportId: v.optional(v.id("feedbackReports")),
    verifiedAppStoreConnectAppId: v.optional(v.string()),
    ticketKey: v.optional(v.string()),
    ticketId: v.optional(v.string()),
    kanvilProjectId: v.optional(v.string()),
    receivedAt: v.number(),
    // Active rows included in testflightQueueCounts carry their phase start time.
    pendingSince: v.optional(v.number()),
    verifiedAt: v.optional(v.number()),
    cleanedAt: v.optional(v.number()),
    attempts: v.number(),
    cleanupAttempts: v.number(),
    // Owned by this fetch attempt until enqueue transfers the blobs to the report.
    assetReservations: v.optional(
      v.array(
        v.object({
          bytes: v.number(),
          reservedAt: v.number(),
          storageId: v.optional(v.id("_storage")),
        }),
      ),
    ),
    leaseUntil: v.optional(v.number()),
    nextAttemptAt: v.optional(v.number()),
    lastError: v.optional(v.string()),
    rejectionReason: v.optional(v.string()),
  })
    .index("by_app_type_submission", ["appSlug", "submissionType", "submissionId"])
    .index("by_status_and_next_attempt", ["status", "nextAttemptAt"])
    .index("by_status_and_lease_until", ["status", "leaseUntil"])
    .index("by_status_and_pending_since", ["status", "pendingSince"])
    .index("by_app_status_and_pending_since", ["appSlug", "status", "pendingSince"])
    .index("by_app_and_status", ["appSlug", "status"])
    .index("by_status_and_received_at", ["status", "receivedAt"]),

  feedbackFeeds: defineTable({
    appSlug: v.string(),
    generation: v.number(),
    // Bucket depth readers fetch at; set by the first commit at a new depth.
    depth: v.optional(v.number()),
    // The publisher's signature for `depth`; absent while it has not vouched for it.
    signedDepth: v.optional(signedDepth),
    // Every bucket alert at or below this generation has reached the relay.
    signalled: v.optional(v.number()),
    observedAt: v.number(),
    // Kanvil's opaque feedback-outcomes cursor, saved after a run's commits.
    outcomeCursor: v.optional(v.string()),
  }).index("by_app", ["appSlug"]),

  // Keep padding out of the header read by scans and conditional requests.
  feedbackBucketPadding: defineTable({ dummies: v.array(envelope) }),

  feedbackBuckets: defineTable({
    appSlug: v.string(),
    depth: v.number(),
    prefix: v.string(),
    generation: v.number(),
    // The generation of the last commit whose changes alert this bucket's devices.
    alerted: v.optional(v.number()),
    // Older buckets retain inline padding until their next commit.
    dummies: v.union(v.array(envelope), v.id("feedbackBucketPadding")),
    pageEtag: v.optional(v.string()),
    nextExpiryAt: v.optional(v.number()),
  }).index("by_bucket", ["appSlug", "depth", "prefix"]),

  feedbackFollows: defineTable({
    bucketPublication: v.optional(bucketPublication),
    appSlug: v.string(),
    requestId: v.string(),
    reportId: v.id("feedbackReports"),
    payloadHash: v.string(),
    publicKey: v.string(),
    verifier: v.string(),
    expiresAt: v.number(),
    inbox: v.optional(inboxValidator),
    bucket: v.number(),
  })
    .index("by_app_bucket", ["appSlug", "bucket"])
    .index("by_request", ["appSlug", "requestId"])
    .index("by_verifier", ["appSlug", "verifier"])
    .index("by_key", ["publicKey"])
    .index("by_expires_at", ["expiresAt"]),

  feedbackReports: defineTable({
    appSlug: v.string(),
    requestId: v.string(),
    payloadHash: v.string(),
    tier: tierValidator,
    keyId: v.optional(v.string()),
    installHash: v.optional(v.string()),
    payload: payloadValidator,
    hasDiagnosticReports: v.optional(v.boolean()),
    requiresInboxIdentity: v.optional(v.boolean()),
    crashLogStorageId: v.optional(v.id("_storage")),
    crashLogBytes: v.optional(v.number()),
    crashLogSha256: v.optional(v.string()),
    testflightSubmissionId: v.optional(v.id("testflightSubmissions")),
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
