import { internal } from "../_generated/api";
import type { ActionCtx } from "../_generated/server";
import {
  type AppDefinition,
  isAnonymousReport,
  isTestFlightGloballyDisabled,
  resolveApp,
  resolveTestFlightConfig,
} from "../lib/apps";
import {
  isEnvironmentAllowed,
  parseKeyId,
  verifyAssertion,
  verifyAttestation,
} from "../lib/appAttest";
import { appAttestRoot } from "../lib/appAttestRoot";
import { base64ToBytes, hmacSha256Hex, randomToken, sha256, sha256Hex } from "../lib/crypto";
import {
  matchesAttachmentType,
  maximumDiagnosticReportBytes,
  maximumFeedbackBytes,
  parseFeedbackReport,
  parseFollow,
  record,
  splitFeedbackDiagnostics,
  withoutInstallId,
} from "../lib/feedback";
import { attachmentsDisabled } from "../lib/storage";
import { parseJsonBody, readBoundedBody } from "../lib/streams";
import {
  deterministicRequestId,
  maximumTestFlightWebhookBytes,
  parseAppleWebhookEvent,
  verifyAppleWebhookSignature,
} from "../lib/testflight";
import { bearer, feedbackGate, json, noStoreAction, pathParts, readJsonRequest } from "./shared";

const corsHeaders = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "POST, OPTIONS",
  "access-control-allow-headers": "content-type, x-feedback-key-id, x-feedback-assertion",
  "access-control-expose-headers": "retry-after",
};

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

async function clientAddress({ headers }: Request): Promise<{ addressHash?: string }> {
  const source = process.env.INTAKE_CLIENT_ADDRESS_SOURCE?.trim();
  let address: string | undefined;
  if (source === "cf-connecting-ip") {
    address = headers.get(source)?.trim();
  } else if (source === "x-forwarded-for-first" || source === "x-forwarded-for-last") {
    const entries = headers
      .get("x-forwarded-for")
      ?.split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);
    address = entries?.at(source === "x-forwarded-for-first" ? 0 : -1);
  } else {
    // Preserve the deployed order and missing-header behavior until the proxy chain is verified.
    address = (
      headers.get("cf-connecting-ip") ??
      headers.get("x-forwarded-for")?.split(",")[0] ??
      headers.get("x-real-ip")
    )?.trim();
    if (!address) return {};
  }
  if (!address) return { addressHash: "unknown" };
  const key =
    process.env.RATE_LIMIT_IP_PEPPER?.trim() || process.env.FEEDBACK_OPERATOR_TOKEN_SHA256?.trim();
  if (!key) return {};
  return { addressHash: await hmacSha256Hex(key, new TextEncoder().encode(address)) };
}

function rootCertificate(): Uint8Array<ArrayBuffer> {
  const override = process.env.APP_ATTEST_ROOT_CA_DER_BASE64?.trim();
  if (override) {
    const parsed = base64ToBytes(override);
    if (parsed) return parsed;
  }
  return base64ToBytes(appAttestRoot)!;
}

function uploadRefusal(status: "unauthorized" | "expired"): Response {
  return status === "expired"
    ? json(410, { error: "upload_expired" })
    : json(401, { error: "unauthorized" });
}

async function authenticateAssertion(
  ctx: ActionCtx,
  app: AppDefinition,
  request: Request,
  rawBody: Uint8Array,
): Promise<{ keyId: string; counter: number } | null | undefined> {
  const keyId = request.headers.get("x-feedback-key-id");
  const assertionHeader = request.headers.get("x-feedback-assertion")?.trim();
  if (keyId === null && assertionHeader === undefined) return undefined;
  if (!keyId || !assertionHeader || !parseKeyId(keyId)) return null;
  const assertionBytes = base64ToBytes(assertionHeader);
  if (!assertionBytes) return null;
  const storedKey = await ctx.runQuery(internal.attest.key, { appSlug: app.appId, keyId });
  if (!storedKey || !isEnvironmentAllowed(storedKey.environment, app.allowDevelopmentAttest))
    return null;
  const pathname = new URL(request.url).pathname;
  const bodyHash = await sha256(rawBody);
  const clientData = `POST\n${pathname}\n${bodyHash}`;
  const counter = await verifyAssertion({
    assertion: assertionBytes,
    clientData,
    publicKey: storedKey.publicKey,
    appId: storedKey.appleAppId,
  });
  return counter === null ? null : { keyId, counter };
}

export const preflight = noStoreAction(async (_ctx, request) => {
  const parts = pathParts(request);
  if (parts.length === 4 && parts[3] === "feedback") {
    return new Response(null, {
      status: 204,
      headers: { ...corsHeaders, "x-feedback-follow": "1" },
    });
  }
  return json(404, { error: "not_found" });
});

export const postToApp = noStoreAction(async (ctx, request) => {
  const parts = pathParts(request);
  const appSlug = parts[2];
  const app = appSlug ? resolveApp(appSlug) : null;
  const isFeedback = parts.length === 4 && parts[3] === "feedback";
  if (!app) return json(404, { error: "not_found" }, isFeedback ? corsHeaders : {});

  // Challenge and feedback admission work even without an operator credential.
  if (isFeedback) return submitFeedback(ctx, request, app);
  if (parts.length === 5 && parts[3] === "attest" && parts[4] === "challenge")
    return issueChallenge(ctx, request, app);

  const closed = await feedbackGate(request, false);
  if (closed) return closed;

  if (parts.length === 5 && parts[3] === "follow" && parts[4] === "revoke")
    return revokeFollow(ctx, request, app);
  if (parts.length === 5 && parts[3] === "attest" && parts[4] === "register")
    return registerKey(ctx, request, app);
  if (parts.length === 4 && parts[3] === "testflight") return receiveWebhook(ctx, request, app);

  return json(404, { error: "not_found" });
});

async function revokeFollow(ctx: ActionCtx, request: Request, app: AppDefinition) {
  const body = await readJsonRequest(request, 128, "invalid_request");
  if (body instanceof Response) return body;
  const secret = record(body.value, ["secret"])?.secret;
  if (typeof secret !== "string" || !/^[A-Za-z0-9_-]{43}$/u.test(secret))
    return json(400, { error: "invalid_request" });
  await ctx.runMutation(internal.feedback.revokeFollow, {
    appSlug: app.appId,
    verifier: await sha256(secret),
  });
  return json(200, { status: "revoked" });
}

function rateLimited(retryAfterMs: number, headers?: Record<string, string>) {
  return json(
    429,
    { error: "rate_limited" },
    {
      ...headers,
      "retry-after": String(Math.ceil(retryAfterMs / 1_000)),
    },
  );
}

async function issueChallenge(ctx: ActionCtx, request: Request, app: AppDefinition) {
  if (!app.appleAppIds.length) return json(404, { error: "not_found" });
  const challenge = randomToken(32);
  const issued = await ctx.runMutation(internal.attest.issueChallenge, {
    appSlug: app.appId,
    challengeHash: await sha256Hex(challenge),
    ...(await clientAddress(request)),
    now: Date.now(),
  });
  if (issued.status === "rate_limited") return rateLimited(issued.retryAfterMs);
  return json(200, { challenge, expiresAt: issued.expiresAt });
}

async function registerKey(ctx: ActionCtx, request: Request, app: AppDefinition) {
  if (!app.appleAppIds.length) return json(404, { error: "not_found" });
  const body = await readJsonRequest(request, 64 * 1024, "invalid_attestation");
  if (body instanceof Response) return body;
  const fields = record(body.value, ["keyId", "challenge", "attestation"]);
  if (
    !fields ||
    typeof fields.keyId !== "string" ||
    typeof fields.challenge !== "string" ||
    typeof fields.attestation !== "string"
  ) {
    return json(400, { error: "invalid_attestation" });
  }
  const keyIdBytes = parseKeyId(fields.keyId);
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
    allowDevelopmentAttest: app.allowDevelopmentAttest,
    root: rootCertificate(),
    now,
  });
  if (!verified) return json(401, { error: "unauthorized" });

  await ctx.runMutation(internal.attest.registerKey, {
    appSlug: app.appId,
    keyId: fields.keyId,
    ...verified,
    now,
  });
  return json(200, { status: "registered" });
}

async function submitFeedback(ctx: ActionCtx, request: Request, app: AppDefinition) {
  const headers = corsHeaders;
  const body = await readJsonRequest(
    request,
    maximumFeedbackBytes + maximumDiagnosticReportBytes + 64,
    "invalid_feedback",
    { headers },
  );
  if (body instanceof Response) return body;
  const { raw } = body;
  const split = splitFeedbackDiagnostics(body.value);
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

  const attested = await authenticateAssertion(ctx, app, request, raw);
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
    ...(attested ? { attested } : await clientAddress(request)),
    uploadTokenHashes: await Promise.all(uploadTokens.map((token) => sha256Hex(token))),
    attachmentsDisabled: attachmentsDisabled(),
    now: Date.now(),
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
      return rateLimited(result.retryAfterMs, headers);
    case "unauthorized":
      return json(401, { error: "unauthorized" }, headers);
  }
}

async function receiveWebhook(ctx: ActionCtx, request: Request, app: AppDefinition) {
  if (isTestFlightGloballyDisabled()) {
    return json(503, { error: "testflight_disabled" });
  }
  const tfConfig = resolveTestFlightConfig(app);
  if (!tfConfig) return json(404, { error: "not_found" });
  const raw = await readBoundedBody(request, maximumTestFlightWebhookBytes);
  if (!raw) return json(400, { error: "body_too_large" });
  const signatureValid = await verifyAppleWebhookSignature(
    raw,
    request.headers.get("x-apple-signature"),
    tfConfig.webhookSecret,
  );
  if (!signatureValid) return json(401, { error: "unauthorized" });
  const body = parseJsonBody(raw);
  if (!body.ok) return json(400, { error: "invalid_webhook" });
  const event = parseAppleWebhookEvent(body.value);
  if (event.kind === "invalid") return json(400, { error: "invalid_webhook" });
  if (event.kind === "unsupported") return json(400, { error: "unsupported_event" });
  if (event.kind === "ping") {
    return json(200, { status: "ok", eventType: "webhookPingCreated" });
  }
  const now = Date.now();
  if (event.eventTimestamp) {
    const ageMs = now - Date.parse(event.eventTimestamp);
    if (ageMs > 7 * 24 * 60 * 60 * 1_000 || ageMs < -5 * 60 * 1_000) {
      return json(401, { error: "unauthorized" });
    }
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
    now,
  });
  if (received.status === "rate_limited") return rateLimited(received.retryAfterMs);
  return json(202, {
    status: received.status,
    submissionType: event.submissionType,
    submissionId: event.submissionId,
  });
}

export const uploadAttachment = noStoreAction(async (ctx, request) => {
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
  const slot = await ctx.runQuery(internal.attachments.uploadSlot, {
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
  const storageId = await ctx.storage.store(new Blob([body], { type: "application/octet-stream" }));
  const recorded = await ctx
    .runMutation(internal.attachments.recordUpload, {
      ...target,
      tokenHash,
      storageId,
      now: Date.now(),
    })
    .catch(async (error: unknown) => {
      const committed = await ctx
        .runQuery(internal.attachments.storedAttachment, { reportId, index })
        .catch(() => storageId);
      if (committed !== storageId) await ctx.storage.delete(storageId);
      throw error;
    });
  if (recorded.status !== "stored") {
    await ctx.storage.delete(storageId);
    return uploadRefusal(recorded.status);
  }
  return json(200, { reportId, index, status: "stored" });
});
