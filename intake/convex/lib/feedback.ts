import { v, type Infer } from "convex/values";

import { base64ToBytes, bytesToBase64Url, sha256HexPattern, verifySha256Token } from "./crypto";

export const attachmentTypeValidator = v.union(
  v.literal("image/png"),
  v.literal("image/jpeg"),
  v.literal("image/heic"),
);
export const attachmentRefusalValidator = v.union(
  v.literal("tier"),
  v.literal("quota"),
  v.literal("disabled"),
);
export const tierValidator = v.union(v.literal("verified"), v.literal("unverified"));
export const deliveryFailureStages = [
  "sanitization",
  "ticket_creation",
  "attachment_transfer",
  "verification",
  "acknowledgement",
  "apple_fetch",
  "apple_cleanup",
] as const;
export const deliveryFailureStageValidator = v.union(
  ...deliveryFailureStages.map((stage) => v.literal(stage)),
);

export function isDeliveryFailureStage(
  value: unknown,
): value is Infer<typeof deliveryFailureStageValidator> {
  return oneOf(value, deliveryFailureStages) !== null;
}

export const testflightSubmissionTypeValidator = v.union(
  v.literal("screenshot"),
  v.literal("crash"),
);
const testflightCrashLogStatusValidator = v.union(v.literal("attached"), v.literal("absent"));
const testflightPayloadValidator = v.object({
  submissionType: testflightSubmissionTypeValidator,
  submissionId: v.string(),
  buildVersion: v.optional(v.string()),
  submittedAt: v.optional(v.string()),
  crashLogStatus: v.optional(testflightCrashLogStatusValidator),
});

export const inboxValidator = v.object({ ticketId: v.string(), kanvilProjectId: v.string() });
export const followValidator = v.object({
  version: v.literal(1),
  issuedAt: v.number(),
  publicKey: v.string(),
  verifier: v.string(),
});

export async function parseFollow(value: unknown): Promise<Infer<typeof followValidator> | null> {
  const fields = record(value, ["version", "issuedAt", "publicKey", "verifier"]);
  if (
    !fields ||
    fields.version !== 1 ||
    typeof fields.issuedAt !== "number" ||
    !Number.isSafeInteger(fields.issuedAt) ||
    typeof fields.publicKey !== "string" ||
    typeof fields.verifier !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/u.test(fields.verifier)
  )
    return null;
  const key = base64ToBytes(fields.publicKey);
  if (!key || key.length !== 65 || key[0] !== 4 || bytesToBase64Url(key) !== fields.publicKey)
    return null;
  try {
    await crypto.subtle.importKey("raw", key, { name: "ECDSA", namedCurve: "P-256" }, false, [
      "verify",
    ]);
  } catch {
    return null;
  }
  return {
    version: 1,
    issuedAt: fields.issuedAt,
    publicKey: fields.publicKey,
    verifier: fields.verifier,
  };
}

export const ackVerificationValidator = v.object({
  ticketId: v.string(),
  kanvilProjectId: v.string(),
  verifiedAt: v.number(),
  attachments: v.array(
    v.object({
      name: v.string(),
      contentType: v.string(),
      bytes: v.number(),
      sha256: v.string(),
    }),
  ),
  crashLogStatus: v.union(
    ...testflightCrashLogStatusValidator.members,
    v.literal("not_applicable"),
  ),
});

export function parseAckVerification(
  value: unknown,
): Infer<typeof ackVerificationValidator> | null | undefined {
  if (value === undefined) return undefined;
  const fields = record(value, Object.keys(ackVerificationValidator.fields));
  if (!fields) return null;
  const crashLogStatus = oneOf(
    fields.crashLogStatus,
    ackVerificationValidator.fields.crashLogStatus.members.map((status) => status.value),
  );
  if (
    typeof fields.ticketId !== "string" ||
    typeof fields.kanvilProjectId !== "string" ||
    typeof fields.verifiedAt !== "number" ||
    !Number.isSafeInteger(fields.verifiedAt) ||
    !Array.isArray(fields.attachments) ||
    !crashLogStatus
  ) {
    return null;
  }
  const attachments: Infer<typeof ackVerificationValidator>["attachments"] = [];
  const attachmentKeys = Object.keys(ackVerificationValidator.fields.attachments.element.fields);
  for (const item of fields.attachments) {
    const entry = record(item, attachmentKeys);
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

const reportFields = {
  requestId: v.string(),
  installId: v.optional(v.string()),
  kind: v.union(v.literal("bug"), v.literal("feature"), v.literal("other")),
  title: v.string(),
  body: v.string(),
  client: v.object({
    platform: v.union(v.literal("web"), v.literal("ios")),
    appVersion: v.optional(v.string()),
    osVersion: v.optional(v.string()),
    deviceModel: v.optional(v.string()),
  }),
  diagnostics: v.optional(v.string()),
  attachments: v.optional(
    v.array(
      v.object({ contentType: attachmentTypeValidator, bytes: v.number(), sha256: v.string() }),
    ),
  ),
};
export const reportValidator = v.object(reportFields);
export const payloadValidator = v.object({
  ...reportFields,
  server: v.object({ webVersion: v.string() }),
  testflight: v.optional(testflightPayloadValidator),
});

type Report = Infer<typeof reportValidator>;
type AttachmentType = Infer<typeof attachmentTypeValidator>;
type Attachment = NonNullable<Report["attachments"]>[number];

/** The report without its installation identifier, for anonymous storage, fingerprints and exports. */
export function withoutInstallId<T extends { installId?: string }>(
  report: T,
): Omit<T, "installId"> {
  const { installId: _installId, ...rest } = report;
  return rest;
}

export const attachmentLimits = {
  maxAttachments: 3,
  types: { "image/png": 10_000_000, "image/jpeg": 10_000_000, "image/heic": 10_000_000 },
} as const satisfies { maxAttachments: number; types: Record<AttachmentType, number> };

export async function operatorAccess(
  token: string | null | undefined,
): Promise<"disabled" | "denied" | "granted"> {
  const expected = process.env.FEEDBACK_OPERATOR_TOKEN_SHA256;
  if (!expected?.trim()) return "disabled";
  return (await verifySha256Token(token, expected)) ? "granted" : "denied";
}

export const maximumFeedbackBytes = 32 * 1_024;
export const maximumDiagnosticReportBytes = 2 * 1024 * 1024;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;

type Fields = Record<string, unknown>;

export function asObject(value: unknown): Fields | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Fields)
    : null;
}

export function record(value: unknown, keys: readonly string[]): Fields | null {
  const fields = asObject(value);
  return fields && Object.keys(fields).every((key) => keys.includes(key)) ? fields : null;
}

function text(
  object: Fields,
  key: string,
  maximumLength: number,
  optional = false,
): string | undefined | null {
  if (!(key in object)) return optional ? undefined : null;
  const value = object[key];
  return typeof value === "string" && value.trim().length > 0 && value.length <= maximumLength
    ? value
    : null;
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T | null {
  return allowed.includes(value as T) ? (value as T) : null;
}

/** Extracts and validates optional MetricKit `client.diagnosticReports` so the main report stays within 32 KiB. */
export function splitFeedbackDiagnostics(
  value: unknown,
): { report: unknown; diagnostics?: ArrayBuffer; diagnosticsText: string } | null {
  const report = asObject(value);
  if (!report) return null;
  const client = asObject(report.client);
  if (!client || !("diagnosticReports" in client)) return { report, diagnosticsText: "" };
  const fields = record(client, [
    "platform",
    "appVersion",
    "osVersion",
    "deviceModel",
    "diagnosticReports",
  ]);
  if (!fields) return null;
  const { diagnosticReports: reports, ...metadata } = fields;
  if (!Array.isArray(reports) || reports.length > 10) return null;
  for (const item of reports as unknown[]) {
    const entry = record(item, ["kind", "start", "end", "build", "frames"]);
    if (
      !entry ||
      !oneOf(entry.kind, ["crash", "hang", "cpuException", "diskWrite"] as const) ||
      !text(entry, "build", 64) ||
      ![entry.start, entry.end].every(
        (date) =>
          typeof date === "string" &&
          /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?Z$/.test(date) &&
          Number.isFinite(Date.parse(date)),
      ) ||
      !Array.isArray(entry.frames) ||
      entry.frames.length > 8_192 ||
      !entry.frames.every((frame: unknown) => typeof frame === "string" && frame.length <= 128)
    ) {
      return null;
    }
  }
  const diagnosticsText = JSON.stringify(reports);
  const bytes = new TextEncoder().encode(diagnosticsText);
  if (bytes.byteLength > maximumDiagnosticReportBytes) return null;
  return { report: { ...report, client: metadata }, diagnostics: bytes.buffer, diagnosticsText };
}

/** Validates a report; `installId` is optional here and required by the caller outside `isAnonymousReport`. */
export function parseFeedbackReport(value: unknown): Report | null {
  const report = record(value, [
    "requestId",
    "installId",
    "kind",
    "title",
    "body",
    "client",
    "diagnostics",
    "attachments",
  ]);
  const client =
    report && record(report.client, ["platform", "appVersion", "osVersion", "deviceModel"]);
  if (!report || !client) return null;
  const requestId = text(report, "requestId", 36);
  const installId = text(report, "installId", 36, true);
  const kind = oneOf(report.kind, ["bug", "feature", "other"] as const);
  const title = text(report, "title", 120);
  const body = text(report, "body", 8_000);
  const diagnostics = text(report, "diagnostics", 16_384, true);
  const platform = oneOf(client.platform, ["web", "ios"] as const);
  const appVersion = text(client, "appVersion", 64, true);
  const osVersion = text(client, "osVersion", 64, true);
  const deviceModel = text(client, "deviceModel", 64, true);
  const attachments = "attachments" in report ? parseAttachments(report.attachments) : undefined;
  if (
    !requestId ||
    !uuidPattern.test(requestId) ||
    installId === null ||
    (installId !== undefined && !uuidPattern.test(installId)) ||
    !kind ||
    !title ||
    !body ||
    diagnostics === null ||
    !platform ||
    appVersion === null ||
    osVersion === null ||
    deviceModel === null ||
    attachments === null
  ) {
    return null;
  }
  return {
    requestId,
    ...(installId === undefined ? {} : { installId }),
    kind,
    title,
    body,
    client: {
      platform,
      ...(appVersion === undefined ? {} : { appVersion }),
      ...(osVersion === undefined ? {} : { osVersion }),
      ...(deviceModel === undefined ? {} : { deviceModel }),
    },
    ...(diagnostics === undefined ? {} : { diagnostics }),
    ...(attachments === undefined ? {} : { attachments }),
  };
}

function parseAttachments(value: unknown): Attachment[] | null {
  if (!Array.isArray(value) || value.length < 1 || value.length > attachmentLimits.maxAttachments)
    return null;
  const parsed: Attachment[] = [];
  for (const item of value) {
    const entry = record(item, ["contentType", "bytes", "sha256"]);
    const contentType =
      entry && oneOf(entry.contentType, Object.keys(attachmentLimits.types) as AttachmentType[]);
    if (!entry || !contentType) return null;
    const { bytes, sha256 } = entry;
    if (
      typeof bytes !== "number" ||
      !Number.isSafeInteger(bytes) ||
      bytes < 1 ||
      bytes > attachmentLimits.types[contentType] ||
      typeof sha256 !== "string" ||
      !sha256HexPattern.test(sha256)
    ) {
      return null;
    }
    parsed.push({ contentType, bytes, sha256 });
  }
  return parsed;
}

const heicBrands = ["heic", "heix", "heim", "heis", "hevc", "hevx", "mif1", "msf1"];

function startsWith(bytes: Uint8Array, prefix: readonly number[], offset = 0): boolean {
  return (
    bytes.length >= offset + prefix.length &&
    prefix.every((byte, index) => bytes[offset + index] === byte)
  );
}

export function matchesAttachmentType(bytes: Uint8Array, contentType: AttachmentType): boolean {
  switch (contentType) {
    case "image/png":
      return startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    case "image/jpeg":
      return startsWith(bytes, [0xff, 0xd8, 0xff]);
    case "image/heic":
      return (
        startsWith(bytes, [0x66, 0x74, 0x79, 0x70], 4) &&
        bytes.length >= 12 &&
        heicBrands.includes(String.fromCharCode(...bytes.subarray(8, 12)))
      );
  }
}

export function detectAttachmentType(bytes: Uint8Array): AttachmentType | null {
  for (const type of ["image/png", "image/jpeg", "image/heic"] as const) {
    if (matchesAttachmentType(bytes, type)) return type;
  }
  return null;
}
