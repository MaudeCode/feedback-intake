import type { Infer } from "convex/values";

import type { Doc } from "../_generated/dataModel";
import { type ackVerificationValidator, asObject } from "./feedback";
import {
  bytesToHex,
  hmacSha256Hex,
  sha256Bytes,
  sha256HexPattern,
  timingSafeEqual,
} from "./crypto";

export const maximumTestFlightWebhookBytes = 64 * 1_024;
export const maximumTestFlightCrashLogBytes = 2 * 1024 * 1024;
export const maximumTestFlightScreenshots = 10;

export type TestFlightSubmissionType = "screenshot" | "crash";

export type ParsedAppleWebhookEvent =
  | { kind: "ping"; eventId: string }
  | {
      kind: "submission";
      submissionType: TestFlightSubmissionType;
      submissionId: string;
      eventId: string;
      eventTimestamp?: string;
    }
  | { kind: "unsupported"; eventType: string }
  | { kind: "invalid" };

const signaturePattern = /^hmacsha256=([0-9a-fA-F]{64})$/u;
const submissionIdPattern = /^[A-Za-z0-9_-]{1,128}$/u;
const eventIdPattern = /^[A-Za-z0-9_-]{1,128}$/u;

export async function verifyAppleWebhookSignature(
  rawBody: Uint8Array,
  signatureHeader: string | null,
  secret: string,
): Promise<boolean> {
  if (!signatureHeader || !secret) return false;
  const match = signaturePattern.exec(signatureHeader.trim());
  if (!match) return false;
  const provided = match[1]!.toLowerCase();
  const expected = await hmacSha256Hex(secret, rawBody);
  return timingSafeEqual(provided, expected);
}

export function parseAppleWebhookEvent(parsed: unknown): ParsedAppleWebhookEvent {
  const root = asObject(parsed);
  const data = root && asObject(root.data);
  if (!data) return { kind: "invalid" };
  const eventType = typeof data.type === "string" ? data.type.trim() : "";
  const eventId = typeof data.id === "string" ? data.id.trim() : "";
  if (!eventType || !eventId || !eventIdPattern.test(eventId)) return { kind: "invalid" };

  if (eventType === "webhookPingCreated") {
    return { kind: "ping", eventId };
  }

  let submissionType: TestFlightSubmissionType;
  let expectedInstanceType: string;
  if (eventType === "betaFeedbackScreenshotSubmissionCreated") {
    submissionType = "screenshot";
    expectedInstanceType = "betaFeedbackScreenshotSubmissions";
  } else if (eventType === "betaFeedbackCrashSubmissionCreated") {
    submissionType = "crash";
    expectedInstanceType = "betaFeedbackCrashSubmissions";
  } else {
    return { kind: "unsupported", eventType };
  }

  const relationships = asObject(data.relationships);
  const instance = relationships && asObject(relationships.instance);
  const instanceData = instance && asObject(instance.data);
  if (!instanceData) return { kind: "invalid" };
  const instanceType = typeof instanceData.type === "string" ? instanceData.type.trim() : "";
  const submissionId = typeof instanceData.id === "string" ? instanceData.id.trim() : "";
  if (instanceType !== expectedInstanceType || !submissionIdPattern.test(submissionId)) {
    return { kind: "invalid" };
  }

  const attributes = asObject(data.attributes);
  const rawTimestamp =
    attributes && typeof attributes.timestamp === "string"
      ? attributes.timestamp.trim()
      : undefined;
  const eventTimestamp =
    rawTimestamp && rawTimestamp.length <= 64 && Number.isFinite(Date.parse(rawTimestamp))
      ? rawTimestamp
      : undefined;

  return {
    kind: "submission",
    submissionType,
    submissionId,
    eventId,
    ...(eventTimestamp ? { eventTimestamp } : {}),
  };
}

/** Deterministic RFC 4122 UUID derived from `(appSlug, submissionType, submissionId)`. */
export async function deterministicRequestId(
  appSlug: string,
  submissionType: TestFlightSubmissionType,
  submissionId: string,
): Promise<string> {
  const digest = await sha256Bytes(`testflight:v1:${appSlug}:${submissionType}:${submissionId}`);
  const bytes = Uint8Array.from(digest.subarray(0, 16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x50;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytesToHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const emailPattern = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gu;
const bearerPattern = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b/giu;
const jwtPattern = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/gu;
const signedUrlPattern =
  /https?:\/\/[^\s"'<>]+\?[^\s"'<>]*(?:token|sig|signature|x-amz|credential|auth|expires|key|access_token)[^\s"'<>]*/giu;
const jsonSensitiveIdPattern =
  /("(?:incident_id|incident|betaIdentifier|beta_identifier|deviceIdentifierForVendor|device_identifier_for_vendor|crashReporterKey|crash_reporter_key|anonymousUUID|anonymous_uuid|udid|device_id|deviceId|install_id|installId|vendor_id|vendorId|identifierForVendor|serialNumber|ecid|appleId|userId|accountId|testerId|tester_id|owner)"\s*:\s*")[^"]*(")/giu;
const jsonSensitiveEmailPattern = /("(?:email|testerEmail|tester_email)"\s*:\s*")[^"]*(")/giu;
const headerSensitiveIdPattern =
  /^(\s*(?:Incident Identifier|Beta Identifier|CrashReporter Key|Anonymous UUID|Device Identifier for Vendor|Device ID|UDID|Install ID|Vendor ID|Serial Number|ECID|Apple ID|User ID|Account ID)\s*:\s*).+$/gimu;
const userHomePathPattern = /(\/Users\/)[^/\s"'<>]+/gu;
const containerUuidPattern =
  /(\/Containers\/(?:Data\/Application|Shared\/AppGroup|Bundle\/Application)\/)[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}/gu;

function truncateUtf8(text: string, maxBytes: number, suffix: string): string {
  const encoder = new TextEncoder();
  const encoded = encoder.encode(text);
  if (encoded.byteLength <= maxBytes) return text;
  const suffixBytes = encoder.encode(suffix);
  const budget = Math.max(0, maxBytes - suffixBytes.byteLength);
  let end = budget;
  // Walk back past UTF-8 continuation bytes so we never split a code point.
  while (end > 0 && (encoded[end]! & 0xc0) === 0x80) end -= 1;
  return new TextDecoder().decode(encoded.subarray(0, end)) + suffix;
}

export function redactCrashLog(logText: string, extraEmails: readonly string[] = []): string {
  let text = logText;
  for (const secret of extraEmails) {
    const trimmed = secret.trim();
    if (trimmed.length >= 3) {
      text = text.replace(new RegExp(escapeRegExp(trimmed), "giu"), "[REDACTED_EMAIL]");
    }
  }
  text = text
    .replace(signedUrlPattern, "[REDACTED_URL]")
    .replace(bearerPattern, "Bearer [REDACTED_CREDENTIAL]")
    .replace(jwtPattern, "[REDACTED_CREDENTIAL]")
    .replace(jsonSensitiveEmailPattern, "$1[REDACTED_EMAIL]$2")
    .replace(jsonSensitiveIdPattern, "$1[REDACTED_ID]$2")
    .replace(headerSensitiveIdPattern, "$1[REDACTED_ID]")
    .replace(emailPattern, "[REDACTED_EMAIL]")
    .replace(userHomePathPattern, "$1[REDACTED]")
    .replace(containerUuidPattern, "$1[REDACTED_UUID]");
  return truncateUtf8(text, maximumTestFlightCrashLogBytes, "\n[TRUNCATED]\n");
}

export function sanitizeComment(
  comment: string | undefined,
  testerEmail: string | undefined,
): string {
  let text = (comment ?? "").trim();
  if (!text) return "(No tester comment provided)";
  if (testerEmail && testerEmail.trim().length >= 3) {
    text = text.replace(new RegExp(escapeRegExp(testerEmail.trim()), "giu"), "[REDACTED_EMAIL]");
  }
  text = text
    .replace(signedUrlPattern, "[REDACTED_URL]")
    .replace(bearerPattern, "Bearer [REDACTED_CREDENTIAL]")
    .replace(jwtPattern, "[REDACTED_CREDENTIAL]");
  return Array.from(text).slice(0, 8_000).join("").trim() || "(No tester comment provided)";
}

export function buildTestFlightTitle(
  submissionType: TestFlightSubmissionType,
  comment: string,
  appVersion?: string,
  buildVersion?: string,
): string {
  const prefix = submissionType === "crash" ? "TestFlight crash" : "TestFlight screenshot";
  const firstLine = comment
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .find((line) => line.length > 0 && line !== "(No tester comment provided)");
  if (firstLine) {
    const candidate = `${prefix}: ${firstLine}`;
    return Array.from(candidate).slice(0, 120).join("").trimEnd();
  }
  const versionSuffix =
    appVersion && buildVersion
      ? ` (${appVersion} (${buildVersion}))`
      : appVersion
        ? ` (${appVersion})`
        : buildVersion
          ? ` (build ${buildVersion})`
          : "";
  return Array.from(`${prefix} feedback${versionSuffix}`).slice(0, 120).join("").trimEnd();
}

const backoffScheduleMs = [60_000, 120_000, 300_000, 900_000, 1_800_000, 3_600_000] as const;

export function retryDelayMs(attempts: number): number {
  const index = Math.min(Math.max(0, attempts - 1), backoffScheduleMs.length - 1);
  return backoffScheduleMs[index]!;
}

export function isValidTestFlightVerification(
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
