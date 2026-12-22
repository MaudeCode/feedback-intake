import { httpRouter } from "convex/server";

import { internal } from "./_generated/api";
import { httpAction } from "./_generated/server";
import {
  isAnonymousReport,
  isTestFlightGloballyDisabled,
  resolveApp,
  resolveTestFlightConfig,
} from "./lib/apps";
import { verifyAssertion, verifyAttestation } from "./lib/appAttest";
import { appAttestRoot } from "./lib/appAttestRoot";
import {
  base64ToBytes,
  bytesToBase64Url,
  randomToken,
  sha256,
  sha256Bytes,
  sha256Hex,
  timingSafeEqual,
} from "./lib/crypto";
import {
  matchesAttachmentType,
  maximumDiagnosticReportBytes,
  maximumFeedbackBytes,
  operatorAccess,
  parseFeedbackReport,
  parseFollow,
  record,
  splitFeedbackDiagnostics,
  withoutInstallId,
} from "./lib/feedback";

import {
  deterministicRequestId,
  maximumTestFlightWebhookBytes,
  parseAppleWebhookEvent,
  verifyAppleWebhookSignature,
} from "./lib/testflight";

const http = httpRouter();
type HttpActionCtx = Parameters<Parameters<typeof httpAction>[0]>[0];

const corsHeaders = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type, x-feedback-key-id, x-feedback-assertion",
  "access-control-expose-headers": "retry-after",
};

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function bearer(request: Request): string | null {
  const value = request.headers.get("authorization") ?? "";
  return value.startsWith("Bearer ") ? value.slice(7).trim() || null : null;
}

function pathParts(request: Request): string[] {
  try {
    return new URL(request.url).pathname
      .split("/")
      .filter(Boolean)
      .map((part) => decodeURIComponent(part));
  } catch {
    return [];
  }
}

async function readBounded(
  request: Request,
  maxBytes: number,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array(0);
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return combined;
}

async function readExactly(
  request: Request,
  bytes: number,
): Promise<Uint8Array<ArrayBuffer> | null> {
  const reader = request.body?.getReader();
  if (!reader) return null;
  const body = new Uint8Array(bytes);
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (length + value.byteLength > bytes) {
      await reader.cancel();
      return null;
    }
    body.set(value, length);
    length += value.byteLength;
  }
  return length === bytes ? body : null;
}

function clientAddress(request: Request): string | null {
  const value =
    request.headers.get("cf-connecting-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0] ??
    request.headers.get("x-real-ip");
  return value?.trim() || null;
}

function attachmentsDisabled(): boolean {
  return process.env.FEEDBACK_ATTACHMENTS_DISABLED?.trim() === "1";
}

function rootCertificate(): Uint8Array<ArrayBuffer> {
  const override = process.env.APP_ATTEST_ROOT_CA_DER_BASE64?.trim();
  if (override) {
    const parsed = base64ToBytes(override);
    if (parsed) return parsed;
  }
  return base64ToBytes(appAttestRoot)!;
}

async function feedbackGate(
  request: Request,
  requireOperator: boolean,
  headers: Record<string, string> = {},
) {
  const access = await operatorAccess(requireOperator ? bearer(request) : null);
  if (access === "disabled") return json(404, { error: "not_found" }, headers);
  if (requireOperator && access !== "granted") return json(401, { error: "unauthorized" }, headers);
  return null;
}

function uploadRefusal(status: "unauthorized" | "expired"): Response {
  return status === "expired"
    ? json(410, { error: "upload_expired" })
    : json(401, { error: "unauthorized" });
}

async function authenticateAssertion(
  ctx: HttpActionCtx,
  appSlug: string,
  request: Request,
  rawBody: Uint8Array,
): Promise<{ keyId: string; counter: number } | null | undefined> {
  const keyId = request.headers.get("x-feedback-key-id")?.trim();
  const assertionHeader = request.headers.get("x-feedback-assertion")?.trim();
  if (!keyId && !assertionHeader) return undefined;
  if (!keyId || !assertionHeader) return null;
  const assertionBytes = base64ToBytes(assertionHeader);
  if (!assertionBytes) return null;
  const storedKey = await ctx.runQuery(internal.attest.key, { appSlug, keyId });
  if (!storedKey) return null;
  const pathname = new URL(request.url).pathname;
  const bodyHash = bytesToBase64Url(
    new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(rawBody))),
  );
  const clientData = `POST\n${pathname}\n${bodyHash}`;
  const counter = await verifyAssertion({
    assertion: assertionBytes,
    clientData,
    publicKey: storedKey.publicKey,
    appId: storedKey.appleAppId,
  });
  return counter === null ? null : { keyId, counter };
}

// Public per-app CORS preflight: OPTIONS /v1/apps/{appId}/feedback
http.route({
  pathPrefix: "/v1/apps/",
  method: "OPTIONS",
  handler: httpAction(async (_ctx, request) => {
    const parts = pathParts(request);
    if (parts.length === 4 && parts[3] === "feedback") {
      return new Response(null, {
        status: 204,
        headers: { ...corsHeaders, "x-feedback-follow": "1" },
      });
    }
    return json(404, { error: "not_found" });
  }),
});

// Public per-app POST routes:
// - POST /v1/apps/{appId}/attest/challenge
// - POST /v1/apps/{appId}/attest/register
// - POST /v1/apps/{appId}/feedback
// - POST /v1/apps/{appId}/testflight
http.route({
  pathPrefix: "/v1/apps/",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    const parts = pathParts(request);
    const appSlug = parts[2];
    const app = appSlug ? resolveApp(appSlug) : null;
    const isFeedback = parts.length === 4 && parts[3] === "feedback";
    const headers = isFeedback ? corsHeaders : {};

    const closed = await feedbackGate(request, false, headers);
    if (closed) return closed;
    if (!app) return json(404, { error: "not_found" }, headers);

    if (parts.length === 5 && parts[3] === "follow" && parts[4] === "revoke") {
      const raw = await readBounded(request, 128);
      let secret: unknown;
      try {
        secret = record(JSON.parse(new TextDecoder().decode(raw ?? undefined)), ["secret"])?.secret;
      } catch {
        return json(400, { error: "invalid_request" });
      }
      if (typeof secret !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(secret))
        return json(400, { error: "invalid_request" });
      await ctx.runMutation(internal.feedback.revokeFollow, {
        appSlug: app.appId,
        verifier: await sha256(secret),
      });
      return json(200, { status: "revoked" }, { "cache-control": "no-store" });
    }

    if (parts.length === 5 && parts[3] === "attest" && parts[4] === "challenge") {
      if (!app.appleAppIds.length) return json(404, { error: "not_found" });
      const challenge = randomToken(32);
      const address = clientAddress(request);
      const issued = await ctx.runMutation(internal.attest.issueChallenge, {
        appSlug: app.appId,
        challengeHash: await sha256Hex(challenge),
        ...(address ? { addressHash: await sha256Hex(address) } : {}),
        now: Date.now(),
      });
      if (issued.status === "rate_limited") {
        return json(
          429,
          { error: "rate_limited" },
          { "retry-after": String(Math.ceil(issued.retryAfterMs / 1_000)) },
        );
      }
      return json(200, { challenge, expiresAt: issued.expiresAt });
    }

    if (parts.length === 5 && parts[3] === "attest" && parts[4] === "register") {
      if (!app.appleAppIds.length) return json(404, { error: "not_found" });
      const raw = await readBounded(request, 64 * 1024);
      if (!raw) return json(400, { error: "body_too_large" });
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(raw));
      } catch {
        return json(400, { error: "invalid_attestation" });
      }
      const fields = record(parsed, ["keyId", "challenge", "attestation"]);
      if (
        !fields ||
        typeof fields.keyId !== "string" ||
        typeof fields.challenge !== "string" ||
        typeof fields.attestation !== "string"
      ) {
        return json(400, { error: "invalid_attestation" });
      }
      const keyIdBytes = base64ToBytes(fields.keyId);
      const attestationBytes = base64ToBytes(fields.attestation);
      if (!keyIdBytes || !attestationBytes) return json(400, { error: "invalid_attestation" });

      const now = Date.now();
      const validChallenge = await ctx.runMutation(internal.attest.consumeChallenge, {
        appSlug: app.appId,
        challengeHash: await sha256Hex(fields.challenge),
        now,
      });
      if (!validChallenge) return json(401, { error: "unauthorized" });

      const verified = await verifyAttestation({
        attestation: attestationBytes,
        challenge: fields.challenge,
        keyId: keyIdBytes,
        appIds: app.appleAppIds,
        root: rootCertificate(),
        now,
      });
      if (!verified) return json(401, { error: "unauthorized" });

      await ctx.runMutation(internal.attest.registerKey, {
        appSlug: app.appId,
        keyId: fields.keyId,
        publicKey: verified.publicKey,
        environment: verified.environment,
        appleAppId: verified.appId,
        now,
      });
      return json(200, { status: "registered" });
    }

    if (isFeedback) {
      const raw = await readBounded(
        request,
        maximumFeedbackBytes + maximumDiagnosticReportBytes + 64,
      );
      if (!raw) return json(400, { error: "body_too_large" }, headers);
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(raw));
      } catch {
        return json(400, { error: "invalid_feedback" }, headers);
      }
      const split = splitFeedbackDiagnostics(parsed);
      if (
        !split ||
        (split.diagnostics
          ? new TextEncoder().encode(JSON.stringify(split.report)).byteLength
          : raw.byteLength) > maximumFeedbackBytes
      ) {
        return json(400, { error: split ? "body_too_large" : "invalid_feedback" }, headers);
      }
      // Authenticate the original bytes but never forward the receipt fields as report data.
      const { follow: requested, ...plain } = split.report as Record<string, unknown>;
      const follow = requested === undefined ? undefined : await parseFollow(requested);
      if (follow === null) return json(400, { error: "invalid_feedback" }, headers);
      const report = parseFeedbackReport(plain);
      if (!report) return json(400, { error: "invalid_feedback" }, headers);

      const attested = await authenticateAssertion(ctx, app.appId, request, raw);
      if (
        attested === null ||
        (split.diagnostics && !attested) ||
        (follow && (!attested || report.client.platform !== "ios"))
      ) {
        return json(401, { error: "unauthorized" }, headers);
      }

      const anonymous = isAnonymousReport(
        app,
        attested ? "verified" : "unverified",
        report.client.platform,
      );
      if (!anonymous && !report.installId) {
        return json(400, { error: "invalid_feedback" }, headers);
      }
      // Anonymous reports drop installId before storage and fingerprinting; the legacy fingerprint
      // still matches retries of reports stored with it.
      const stored = anonymous ? withoutInstallId(report) : report;
      const diagnosticsText = split.diagnostics ? new TextDecoder().decode(split.diagnostics) : "";
      const uploadTokens = (report.attachments ?? []).map(() => randomToken());
      const address = clientAddress(request);
      const result = await ctx.runMutation(internal.feedback.submit, {
        appSlug: app.appId,
        report: stored,
        anonymous,
        diagnosticReports: split.diagnostics,
        follow,
        payloadHash: await sha256(
          JSON.stringify(stored) + diagnosticsText + (follow ? JSON.stringify(follow) : ""),
        ),
        ...(!follow && anonymous && report.installId
          ? { legacyPayloadHash: await sha256(JSON.stringify(report) + diagnosticsText) }
          : {}),
        ...(anonymous ? {} : { installHash: await sha256(report.installId!) }),
        ...(address ? { addressHash: await sha256Hex(address) } : {}),
        uploadTokenHashes: await Promise.all(uploadTokens.map((token) => sha256Hex(token))),
        attachmentsDisabled: attachmentsDisabled(),
        now: Date.now(),
        ...(attested ? { attested } : {}),
      });
      switch (result.status) {
        case "accepted":
          return json(
            202,
            {
              reportId: result.reportId,
              follow: result.follow,
              ...(result.attachments
                ? {
                    attachments: result.attachments.map((admission) =>
                      admission.status === "accepted"
                        ? {
                            index: admission.index,
                            status: admission.status,
                            uploadToken: uploadTokens[admission.index],
                            expiresAt: admission.expiresAt,
                          }
                        : admission,
                    ),
                  }
                : {}),
            },
            headers,
          );
        case "diagnostics_disabled":
          return json(503, { error: "attachments_disabled" }, headers);
        case "idempotency_conflict":
          return json(409, { error: "idempotency_conflict" }, headers);
        case "rate_limited":
          return json(
            429,
            { error: "rate_limited" },
            { ...headers, "retry-after": String(Math.ceil(result.retryAfterMs / 1_000)) },
          );
        case "unauthorized":
          return json(401, { error: "unauthorized" }, headers);
      }
    }

    if (parts.length === 4 && parts[3] === "testflight") {
      if (isTestFlightGloballyDisabled()) {
        return json(503, { error: "testflight_disabled" });
      }
      const tfConfig = resolveTestFlightConfig(app);
      if (!tfConfig) return json(404, { error: "not_found" });
      const raw = await readBounded(request, maximumTestFlightWebhookBytes);
      if (!raw) return json(400, { error: "body_too_large" });
      const signatureValid = await verifyAppleWebhookSignature(
        raw,
        request.headers.get("x-apple-signature"),
        tfConfig.webhookSecret,
      );
      if (!signatureValid) return json(401, { error: "unauthorized" });
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(raw));
      } catch {
        return json(400, { error: "invalid_webhook" });
      }
      const event = parseAppleWebhookEvent(parsed);
      if (event.kind === "invalid") return json(400, { error: "invalid_webhook" });
      if (event.kind === "unsupported") return json(400, { error: "unsupported_event" });
      if (event.kind === "ping") {
        return json(200, { status: "ok", eventType: "webhookPingCreated" });
      }
      const requestId = await deterministicRequestId(
        app.appId,
        event.submissionType,
        event.submissionId,
      );
      const received = await ctx.runMutation(internal.testflight.receiveWebhook, {
        appSlug: app.appId,
        submissionType: event.submissionType,
        submissionId: event.submissionId,
        requestId,
        eventId: event.eventId,
        now: Date.now(),
      });
      return json(202, {
        status: received.status,
        submissionType: event.submissionType,
        submissionId: event.submissionId,
      });
    }

    return json(404, { error: "not_found" });
  }),
});

// Public per-app attachment upload: PUT /v1/apps/{appId}/feedback/{reportId}/attachments/{index}
http.route({
  pathPrefix: "/v1/apps/",
  method: "PUT",
  handler: httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, false);
    if (closed) return closed;
    const parts = pathParts(request);
    if (parts.length !== 7 || parts[3] !== "feedback" || parts[5] !== "attachments") {
      return json(404, { error: "not_found" });
    }
    const app = resolveApp(parts[2]!);
    const reportId = parts[4];
    const index = /^\d+$/u.test(parts[6] ?? "") ? Number(parts[6]) : NaN;
    if (!app || !reportId || !Number.isSafeInteger(index)) return json(404, { error: "not_found" });
    if (attachmentsDisabled()) return json(503, { error: "attachments_disabled" });
    const token = bearer(request);
    if (!token) return json(401, { error: "unauthorized" });
    const tokenHash = await sha256Hex(token);
    const target = { appSlug: app.appId, reportId, index };
    const slot = await ctx.runQuery(internal.feedback.uploadSlot, {
      ...target,
      tokenHash,
      now: Date.now(),
    });
    if (slot.status !== "ok") return uploadRefusal(slot.status);
    if (request.headers.get("content-length")?.trim() !== String(slot.bytes)) {
      return json(400, { error: "invalid_attachment" });
    }
    const body = await readExactly(request, slot.bytes);
    if (
      !body ||
      (await sha256Hex(body)) !== slot.sha256 ||
      !matchesAttachmentType(body, slot.contentType)
    ) {
      return json(400, { error: "invalid_attachment" });
    }
    const storageId = await ctx.storage.store(
      new Blob([body], { type: "application/octet-stream" }),
    );
    const recorded = await ctx
      .runMutation(internal.feedback.recordUpload, {
        ...target,
        tokenHash,
        storageId,
        now: Date.now(),
      })
      .catch(async (error: unknown) => {
        const committed = await ctx
          .runQuery(internal.feedback.storedAttachment, { reportId, index })
          .catch(() => storageId);
        if (committed !== storageId) await ctx.storage.delete(storageId);
        throw error;
      });
    if (recorded.status !== "stored") {
      await ctx.storage.delete(storageId);
      return uploadRefusal(recorded.status);
    }
    return json(200, { reportId, index, status: "stored" });
  }),
});

// Operator routes (matching Talaria Relay v1 contract, with optional `?appId=` filter):
http.route({
  path: "/v1/feedback/pending",
  method: "GET",
  handler: httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, true);
    if (closed) return closed;
    const params = new URL(request.url).searchParams;
    const rawLimit = params.get("limit");
    const limit = rawLimit === null ? 50 : Number(rawLimit);
    if (!/^\d+$/u.test(rawLimit ?? "50") || limit < 1 || limit > 50) {
      return json(400, { error: "invalid_limit" });
    }
    const appSlug = params.get("appId") ?? undefined;
    return json(200, {
      reports: await ctx.runQuery(internal.feedback.listPending, { limit, appSlug }),
    });
  }),
});

http.route({
  path: "/v1/feedback/queue-status",
  method: "GET",
  handler: httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, true);
    if (closed) return closed;
    const appSlug = new URL(request.url).searchParams.get("appId") ?? undefined;
    return json(200, await ctx.runQuery(internal.feedback.queueStatus, { appSlug }));
  }),
});

http.route({
  path: "/v1/testflight/status",
  method: "GET",
  handler: httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, true);
    if (closed) return closed;
    const appSlug = new URL(request.url).searchParams.get("appId") ?? undefined;
    return json(200, await ctx.runQuery(internal.testflight.status, { appSlug }));
  }),
});

http.route({
  pathPrefix: "/v1/feedback/",
  method: "GET",
  handler: httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, true);
    if (closed) return closed;
    const parts = pathParts(request);
    const reportId = parts[2];
    if (parts.length === 4 && parts[3] === "diagnostic-reports" && reportId) {
      const chunks = await ctx.runQuery(internal.feedback.getDiagnosticReports, { reportId });
      return chunks.length
        ? new Response(new Blob(chunks), {
            status: 200,
            headers: { "content-type": "application/json", "x-content-type-options": "nosniff" },
          })
        : json(404, { error: "not_found" });
    }
    if (parts.length === 4 && parts[3] === "crash-log" && reportId) {
      const storageId = await ctx.runQuery(internal.feedback.storedCrashLog, { reportId });
      const blob = storageId && (await ctx.storage.get(storageId));
      if (!blob) return json(404, { error: "not_found" });
      return new Response(blob, {
        status: 200,
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "x-content-type-options": "nosniff",
        },
      });
    }
    if (
      parts.length === 5 &&
      parts[3] === "attachments" &&
      reportId &&
      /^\d+$/u.test(parts[4] ?? "")
    ) {
      const storageId = await ctx.runQuery(internal.feedback.storedAttachment, {
        reportId,
        index: Number(parts[4]),
      });
      const blob = storageId && (await ctx.storage.get(storageId));
      if (!blob) return json(404, { error: "not_found" });
      return new Response(blob, {
        status: 200,
        headers: {
          "content-type": "application/octet-stream",
          "x-content-type-options": "nosniff",
        },
      });
    }
    return json(404, { error: "not_found" });
  }),
});

const ticketKeyPattern = /^[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,9}$/u;
const failureStages = new Set([
  "sanitization",
  "ticket_creation",
  "attachment_transfer",
  "verification",
  "acknowledgement",
  "apple_fetch",
  "apple_cleanup",
]);

type AckVerification = {
  ticketId: string;
  kanvilProjectId: string;
  verifiedAt: number;
  attachments: Array<{
    name: string;
    contentType: string;
    bytes: number;
    sha256: string;
  }>;
  crashLogStatus: "attached" | "absent" | "not_applicable";
};

function parseAckVerification(value: unknown): AckVerification | null | undefined {
  if (value === undefined) return undefined;
  const fields = record(value, [
    "ticketId",
    "kanvilProjectId",
    "verifiedAt",
    "attachments",
    "crashLogStatus",
  ]);
  if (!fields) return null;
  const crashLogStatus = fields.crashLogStatus;
  if (
    typeof fields.ticketId !== "string" ||
    typeof fields.kanvilProjectId !== "string" ||
    typeof fields.verifiedAt !== "number" ||
    !Number.isSafeInteger(fields.verifiedAt) ||
    !Array.isArray(fields.attachments) ||
    (crashLogStatus !== "attached" &&
      crashLogStatus !== "absent" &&
      crashLogStatus !== "not_applicable")
  ) {
    return null;
  }
  const attachments: Array<{
    name: string;
    contentType: string;
    bytes: number;
    sha256: string;
  }> = [];
  for (const item of fields.attachments) {
    const entry = record(item, ["name", "contentType", "bytes", "sha256"]);
    if (
      !entry ||
      typeof entry.name !== "string" ||
      typeof entry.contentType !== "string" ||
      typeof entry.bytes !== "number" ||
      !Number.isSafeInteger(entry.bytes) ||
      typeof entry.sha256 !== "string"
    ) {
      return null;
    }
    attachments.push({
      name: entry.name,
      contentType: entry.contentType,
      bytes: entry.bytes,
      sha256: entry.sha256,
    });
  }
  return {
    ticketId: fields.ticketId,
    kanvilProjectId: fields.kanvilProjectId,
    verifiedAt: fields.verifiedAt,
    attachments,
    crashLogStatus,
  };
}

http.route({
  pathPrefix: "/v1/feedback/",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, true);
    if (closed) return closed;
    const parts = pathParts(request);
    const reportId = parts[2];
    if (parts.length !== 4 || !reportId) return json(404, { error: "not_found" });

    if (parts[3] === "defer") {
      const raw = await readBounded(request, 4_096);
      let failureStage:
        | "sanitization"
        | "ticket_creation"
        | "attachment_transfer"
        | "verification"
        | "acknowledgement"
        | "apple_fetch"
        | "apple_cleanup"
        | undefined;
      if (raw && raw.byteLength > 0) {
        try {
          const parsed = JSON.parse(new TextDecoder().decode(raw)) as { failureStage?: unknown };
          if (typeof parsed.failureStage === "string" && failureStages.has(parsed.failureStage)) {
            failureStage = parsed.failureStage as typeof failureStage;
          }
        } catch {
          return json(400, { error: "invalid_request" });
        }
      }
      const found = await ctx.runMutation(internal.feedback.deferDelivery, {
        reportId,
        failureStage,
        now: Date.now(),
      });
      return found ? new Response(null, { status: 204 }) : json(404, { error: "not_found" });
    }

    if (parts[3] === "ack") {
      const raw = await readBounded(request, 16_384);
      let body: unknown;
      try {
        body = JSON.parse(raw ? new TextDecoder().decode(raw) : "");
      } catch {
        // Answered below as invalid_ticket_key.
      }
      const fields = record(body, ["ticketKey", "verification", "inbox"]);
      const ticketKey = fields?.ticketKey;
      if (typeof ticketKey !== "string" || !ticketKeyPattern.test(ticketKey)) {
        return json(400, { error: "invalid_ticket_key" });
      }
      const inbox = record(fields?.inbox, ["ticketId", "kanvilProjectId"]);
      const identity =
        inbox && typeof inbox.ticketId === "string" && typeof inbox.kanvilProjectId === "string"
          ? { ticketId: inbox.ticketId.trim(), kanvilProjectId: inbox.kanvilProjectId.trim() }
          : undefined;
      if (
        fields?.inbox !== undefined &&
        (!identity?.ticketId ||
          !identity.kanvilProjectId ||
          identity.ticketId.length > 128 ||
          identity.kanvilProjectId.length > 128)
      )
        return json(400, { error: "invalid_inbox" });
      const verification = parseAckVerification(fields?.verification);
      if (verification === null) {
        return json(400, { error: "verification_required" });
      }
      const result = await ctx.runMutation(internal.feedback.acknowledge, {
        reportId,
        ticketKey,
        inbox: identity,
        ...(verification ? { verification } : {}),
        now: Date.now(),
      });
      switch (result.status) {
        case "delivered":
          return json(200, { reportId, ticketKey, status: "delivered" });
        case "not_found":
          return json(404, { error: "not_found" });
        case "ticket_key_conflict":
          return json(409, { error: "ticket_key_conflict" });
        case "verification_required":
          return json(400, { error: "verification_required" });
      }
    }

    return json(404, { error: "not_found" });
  }),
});

/** Public, anonymous and shared by every reader: cacheable for at most 60 seconds. */
async function feedResponse(request: Request, body: unknown) {
  if (body === null) return json(409, {});
  const text = JSON.stringify(body);
  const etag = '"' + bytesToBase64Url(await sha256Bytes(text)) + '"';
  const headers = { "cache-control": "public, max-age=60, must-revalidate", etag };
  if (request.headers.get("if-none-match") === etag)
    return new Response(null, { status: 304, headers });
  return new Response(text, { headers: { "content-type": "application/json", ...headers } });
}

http.route({
  pathPrefix: "/v1/apps/",
  method: "GET",
  handler: httpAction(async (ctx, request) => {
    const url = new URL(request.url);
    const match =
      /^\/v1\/apps\/([a-z0-9_-]+)\/(?:updates(?:\/([1-9]\d{0,9})-([1-7]))?|buckets(?:\/p([01]{0,24}))?)$/u.exec(
        url.pathname,
      );
    if (!match || !resolveApp(match[1])?.allowFollowing) return json(404, {});
    if (url.search || request.headers.has("cookie") || request.headers.has("authorization"))
      return json(400, {});
    const appSlug = match[1];
    if (match[4] !== undefined)
      return feedResponse(
        request,
        await ctx
          .runQuery(internal.feed.bucketPage, { appSlug, bucket: match[4] })
          .then((envelopes) => envelopes && { bucket: match[4], envelopes }),
      );
    if (url.pathname.endsWith("/buckets"))
      return feedResponse(request, { depth: await ctx.runQuery(internal.feed.depth, { appSlug }) });
    return feedResponse(
      request,
      await ctx.runQuery(internal.feed.page, {
        appSlug,
        page: Number(match[3] ?? 0),
        ...(match[2] && { generation: Number(match[2]) }),
      }),
    );
  }),
});

http.route({
  pathPrefix: "/v1/publisher/",
  method: "POST",
  handler: httpAction(async (ctx, request) => {
    const [, , appSlug, operation] = pathParts(request);
    if (!resolveApp(appSlug)?.allowFollowing) return json(404, {});
    const expected = process.env["FEEDBACK_PUBLISHER_" + appSlug.toUpperCase()];
    const token = bearer(request);
    if (!expected || !token || !timingSafeEqual(await sha256Hex(token), expected))
      return json(401, {});
    const headers = { "cache-control": "no-store" };
    if (!["scan", "commit", "signalled", "cursor"].includes(operation)) return json(404, {});
    const bytes = await readBounded(request, 960 * 1024);
    if (!bytes) return json(413, {});
    try {
      const body = bytes.length ? JSON.parse(new TextDecoder().decode(bytes)) : {};
      // An empty body scans the v1 whole feed; `{ "bucket": "01" }` scans one bucket.
      if (operation === "scan")
        return json(
          200,
          await ctx.runQuery(internal.feed.scan, { appSlug, bucket: body.bucket }),
          headers,
        );
      if (operation === "signalled") {
        await ctx.runMutation(internal.feed.signalled, { appSlug, generation: body.generation });
      } else if (operation === "cursor") {
        await ctx.runMutation(internal.feed.cursor, {
          appSlug,
          generation: body.generation,
          cursor: body.cursor,
        });
      } else if (!(await ctx.runMutation(internal.feed.commit, { ...body, appSlug })))
        return json(409, {});
      return json(200, {}, headers);
    } catch {
      return json(400, {});
    }
  }),
});

export default http;
