import {
  digestHeader,
  type DropReason,
  dropReasons,
  maxOutputBytes,
  outputExtensions,
  type OutputType,
} from "./attachments.ts";
import type { Config, SourceConfig } from "./config.ts";
import type { ReportFailureStage } from "./delivery-status.ts";
import {
  description,
  type FeedbackReport,
  type Outcome,
  sha256Hex,
  type TestFlightMetadata,
  type UploadFile,
  ticketTitle,
  tierLabel,
} from "./format.ts";

export type SourceMonitor = {
  source: Pick<SourceConfig, "name" | "relayUrl" | "operatorToken" | "appId">;
  failureStage: ReportFailureStage | "queue_read" | null;
};

export async function request(
  url: string,
  token: string,
  input?: unknown,
  timeout = 30_000,
  busyRetries = 0,
): Promise<Response> {
  const raw = Buffer.isBuffer(input);
  const options: RequestInit = {
    method: input === undefined ? "GET" : "POST",
    headers: {
      authorization: `Bearer ${token}`,
      ...(input === undefined
        ? {}
        : { "content-type": raw ? "application/octet-stream" : "application/json" }),
    },
    body:
      input === undefined
        ? undefined
        : raw
          ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
          : JSON.stringify(input),
    redirect: "error",
  };
  for (let attempt = 0; ; attempt++) {
    const response = await fetch(url, { ...options, signal: AbortSignal.timeout(timeout) });
    if (response.ok) return response;
    await response.body?.cancel();
    if (response.status !== 503 || attempt >= busyRetries) throw new Error("Request failed");
    const delay = 100 * 2 ** attempt * (1 + Math.random());
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
}

export async function download(response: Response, limit: number): Promise<Buffer | undefined> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of response.body ?? []) {
    total += chunk.length;
    // Returning early closes the async iterator, cancelling the response stream.
    if (total > limit) return undefined;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

// Allow room for 50 reports (32 KiB each) plus queue metadata. Kanvil returns only ticket or attachment metadata.
const maxPendingBytes = 4 * 1024 * 1024;
const maxKanvilBytes = 1024 * 1024;

export async function downloadJson(response: Response, limit: number): Promise<unknown> {
  const data = await download(response, limit);
  if (!data) throw new Error("JSON response too large");
  return JSON.parse(data.toString());
}

async function downloadVerified(
  url: string,
  token: string,
  expectedBytes: number,
  expectedSha256: string,
  timeout?: number,
): Promise<Buffer | undefined> {
  const response = await request(url, token, undefined, timeout);
  const data = await download(response, expectedBytes);
  if (!data || data.length !== expectedBytes || sha256Hex(data) !== expectedSha256)
    return undefined;
  return data;
}

function reportUrl(source: SourceConfig, reportId: string, suffix: string): string {
  return `${source.relayUrl}/v1/feedback/${encodeURIComponent(reportId)}/${suffix}`;
}

async function sanitized(
  config: Pick<Config, "sanitizerUrl" | "sanitizerToken">,
  input: Buffer,
  contentType: string,
  index: number,
): Promise<Outcome> {
  const response = await request(
    `${config.sanitizerUrl}/v1/sanitize?type=${encodeURIComponent(contentType)}`,
    config.sanitizerToken,
    input,
    300_000,
    3,
  );
  const type = response.headers.get("content-type") ?? "";
  if (type === "application/json") {
    const { dropped } = (await downloadJson(response, 1_000)) as {
      dropped?: unknown;
    };
    if (!(dropReasons as readonly unknown[]).includes(dropped)) throw new Error();
    return { index, dropped: dropped as DropReason, source: "sanitizer" };
  }
  const length = Number(response.headers.get("content-length"));
  if (
    !Object.hasOwn(outputExtensions, type) ||
    !Number.isSafeInteger(length) ||
    length < 1 ||
    length > maxOutputBytes
  ) {
    await response.body?.cancel();
    throw new Error();
  }
  const data = await download(response, length);
  const sha256 = response.headers.get(digestHeader);
  if (data?.length !== length || !sha256 || sha256Hex(data) !== sha256) {
    throw new Error();
  }
  const kept = type as OutputType;
  return {
    index,
    kept: {
      name: `attachment-${index}.${outputExtensions[kept]}`,
      contentType: kept,
      bytes: length,
      sha256,
      data,
    },
  };
}

// All sources share the single-slot sanitizer. Resolve the next turn even on failure.
let sanitizerReady = Promise.resolve();

async function collect(
  config: Pick<Config, "sanitizerUrl" | "sanitizerToken">,
  source: SourceConfig,
  report: FeedbackReport,
  setStage: (stage: ReportFailureStage) => void,
): Promise<Outcome[]> {
  const outcomes: Outcome[] = [];
  for (const attachment of [...(report.attachments ?? [])].sort((a, b) => a.index - b.index)) {
    setStage("attachment_transfer");
    const { index, contentType } = attachment;
    if (!Number.isSafeInteger(index) || index < 0) throw new Error();
    if (attachment.status !== "stored") {
      outcomes.push({
        index,
        dropped:
          attachment.status === "refused"
            ? `refused (${attachment.reason ?? "unknown"})`
            : "missing",
        source: "transfer",
      });
      continue;
    }
    const input = await downloadVerified(
      reportUrl(source, report.reportId, `attachments/${index}`),
      source.operatorToken,
      attachment.bytes,
      attachment.sha256,
      120_000,
    );
    if (!input) {
      outcomes.push({ index, dropped: "failed validation", source: "transfer" });
      continue;
    }
    setStage("sanitization");
    const previous = sanitizerReady;
    const turn = Promise.withResolvers<void>();
    sanitizerReady = turn.promise;
    await previous;
    try {
      outcomes.push(await sanitized(config, input, contentType, index));
    } finally {
      turn.resolve();
    }
  }
  return outcomes;
}

const pageSize = 50;

function pendingUrl(source: Pick<SourceConfig, "relayUrl" | "appId">): string {
  const params = new URLSearchParams({ limit: String(pageSize) });
  if (source.appId) params.set("appId", source.appId);
  return `${source.relayUrl}/v1/feedback/pending?${params.toString()}`;
}

async function verifyKanvilTestFlightDelivery(
  project: string,
  source: SourceConfig,
  ticket: { id: string; key: string; description: string; legacyDescription: () => string },
  tf: TestFlightMetadata,
  expectedFiles: Omit<UploadFile, "data">[],
) {
  const ticketUrl = `${project}/tickets/${encodeURIComponent(ticket.id)}`;
  const response = await request(`${ticketUrl}/intake-receipt`, source.kanvilIntakeKey);
  const receipt = (await downloadJson(response, maxKanvilBytes)) as Record<string, unknown>;
  if (
    receipt.id !== ticket.id ||
    receipt.key !== ticket.key ||
    receipt.projectId !== source.kanvilProjectId ||
    // Keep pre-rollout tickets verifiable until their pending queue rows expire.
    (receipt.descriptionSha256 !== sha256Hex(ticket.description) &&
      receipt.descriptionSha256 !== sha256Hex(ticket.legacyDescription()))
  ) {
    throw new Error("Kanvil intake receipt mismatch");
  }

  const attachmentsResponse = await request(`${ticketUrl}/attachments`, source.kanvilIntakeKey);
  const stored = (await downloadJson(attachmentsResponse, maxKanvilBytes)) as Array<
    Record<string, unknown>
  >;
  if (!Array.isArray(stored)) throw new Error("Kanvil attachments read-back invalid");

  for (const file of expectedFiles) {
    const match = stored.find((entry) => entry?.name === file.name);
    if (!match) throw new Error("Kanvil attachment missing on read-back");
    if (typeof match.contentType === "string" && match.contentType !== file.contentType) {
      throw new Error("Kanvil attachment contentType mismatch");
    }
    const reportedSize =
      typeof match.size === "number"
        ? match.size
        : typeof match.bytes === "number"
          ? match.bytes
          : typeof match.byteSize === "number"
            ? match.byteSize
            : undefined;
    if (reportedSize !== undefined && reportedSize !== file.bytes) {
      throw new Error("Kanvil attachment size mismatch");
    }
    if (typeof match.sha256 === "string" && match.sha256.toLowerCase() !== file.sha256) {
      throw new Error("Kanvil attachment digest mismatch");
    }
  }

  return {
    ticketId: ticket.id,
    kanvilProjectId: source.kanvilProjectId,
    verifiedAt: Date.now(),
    attachments: expectedFiles,
    crashLogStatus:
      tf.submissionType === "crash"
        ? (tf.crashLogStatus ?? ("absent" as const))
        : ("not_applicable" as const),
  };
}

type DeliveryConfig = Pick<Config, "kanvilUrl" | "sanitizerUrl" | "sanitizerToken">;

export async function deliverSource(
  config: DeliveryConfig,
  source: SourceConfig,
  monitor?: SourceMonitor,
  stop?: AbortSignal,
): Promise<number> {
  let failed = false;
  let unrecordedFailure: ReportFailureStage | null = null;
  while (!stop?.aborted) {
    let reports: FeedbackReport[];
    try {
      const response = await request(pendingUrl(source), source.operatorToken);
      const pending = (await downloadJson(response, maxPendingBytes)) as {
        reports?: FeedbackReport[];
      };
      if (!Array.isArray(pending.reports) || pending.reports.length > pageSize) throw new Error();
      reports = pending.reports;
    } catch {
      if (monitor) monitor.failureStage = "queue_read";
      console.error(`Feedback bridge: delivery failed at queue_read`);
      return 1;
    }
    if (monitor?.failureStage === "queue_read") monitor.failureStage = null;
    const batch = await deliverBatch(config, source, reports, monitor, stop);
    failed ||= batch.failed;
    unrecordedFailure ??= batch.unrecordedFailure;
    // Subscribed sources already receive a signal when the pending IDs change.
    if (source.relaySyncUrl || reports.length < pageSize || !batch.acknowledged) break;
  }
  if (monitor) monitor.failureStage = unrecordedFailure;
  return failed ? 1 : 0;
}

async function deliverBatch(
  config: DeliveryConfig,
  source: SourceConfig,
  reports: FeedbackReport[],
  monitor?: SourceMonitor,
  stop?: AbortSignal,
) {
  let acknowledged = false;
  let failed = false;
  let unrecordedFailure: ReportFailureStage | null = null;
  for (const report of reports) {
    if (stop?.aborted) break;
    let stage: ReportFailureStage = "attachment_transfer";
    try {
      const { payload } = report;
      const tf = payload.testflight;
      const outcomes = await collect(config, source, report, (next) => {
        stage = next;
      });
      if (tf) {
        const droppedOutcome = outcomes.find(
          (outcome): outcome is Extract<Outcome, { dropped: string }> => "dropped" in outcome,
        );
        if (droppedOutcome) {
          stage = droppedOutcome.source === "sanitizer" ? "sanitization" : "attachment_transfer";
          throw new Error("TestFlight evidence dropped");
        }
      }
      const kept: UploadFile[] = outcomes.flatMap((outcome) =>
        "kept" in outcome ? [outcome.kept] : [],
      );
      if (tf?.submissionType === "screenshot" && kept.length === 0) {
        stage = "attachment_transfer";
        throw new Error("TestFlight screenshot missing");
      }
      if (tf?.submissionType === "crash" && tf.crashLogStatus === "attached") {
        stage = "attachment_transfer";
        if (!report.hasCrashLog || !report.crashLogBytes || !report.crashLogSha256) {
          throw new Error("TestFlight crash log metadata missing");
        }
        const data = await downloadVerified(
          reportUrl(source, report.reportId, "crash-log"),
          source.operatorToken,
          report.crashLogBytes,
          report.crashLogSha256,
        );
        if (!data) throw new Error("TestFlight crash log verification failed");
        kept.push({
          name: "testflight-crash-log.txt",
          contentType: "text/plain",
          bytes: data.length,
          sha256: report.crashLogSha256,
          data,
        });
      }
      stage = "ticket_creation";
      const project = `${config.kanvilUrl}/api/v1/projects/${encodeURIComponent(source.kanvilProjectId)}`;
      const labels = tf
        ? ["user-report", "unverified", `from-${payload.client.platform}`, "from-testflight"]
        : ["user-report", tierLabel(report.tier), `from-${payload.client.platform}`];
      const ticketDescription = description(report, outcomes, source.appId);
      // The upload queue now owns the buffers. Keep only metadata for read-back.
      outcomes.length = 0;
      const expectedFiles: Omit<UploadFile, "data">[] = [];
      const response = await request(`${project}/tickets`, source.kanvilIntakeKey, {
        requestId: payload.requestId,
        title: ticketTitle(payload.title),
        kind: payload.kind === "other" ? "research" : payload.kind,
        description: ticketDescription,
        priority: "none",
        labels,
      });
      const ticket = (await downloadJson(response, maxKanvilBytes)) as {
        id?: string;
        key?: string;
      };
      if (
        typeof ticket.key !== "string" ||
        !/^[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,9}$/.test(ticket.key)
      ) {
        throw new Error();
      }
      if (kept.length || report.hasDiagnosticReports) {
        if (typeof ticket.id !== "string" || !ticket.id) throw new Error();
        stage = "attachment_transfer";
        if (report.hasDiagnosticReports) {
          const diagResponse = await request(
            reportUrl(source, report.reportId, "diagnostic-reports"),
            source.operatorToken,
          );
          const data = await download(diagResponse, 2 * 1024 * 1024);
          if (!data?.length) throw new Error("Diagnostic reports unavailable");
          kept.push({
            name: "app-diagnostic-reports.json",
            contentType: "application/json",
            bytes: data.length,
            sha256: sha256Hex(data),
            data,
          });
        }
        const files = `${project}/tickets/${encodeURIComponent(ticket.id)}/attachments`;
        const existing = (await downloadJson(
          await request(files, source.kanvilIntakeKey),
          maxKanvilBytes,
        )) as Array<{
          name?: unknown;
        }>;
        if (!Array.isArray(existing)) throw new Error();
        const present = new Set(existing.map((file) => file.name));
        while (kept.length) {
          const { data, ...file } = kept.shift()!;
          if (tf) expectedFiles.push(file);
          if (present.has(file.name)) continue;
          const uploaded = await request(
            files,
            source.kanvilIntakeKey,
            { name: file.name, contentType: file.contentType, data: data.toString("base64") },
            120_000,
          );
          await uploaded.body?.cancel();
        }
      }
      let verification: Awaited<ReturnType<typeof verifyKanvilTestFlightDelivery>> | undefined;
      if (tf) {
        stage = "verification";
        if (typeof ticket.id !== "string" || !ticket.id) throw new Error();
        verification = await verifyKanvilTestFlightDelivery(
          project,
          source,
          {
            id: ticket.id,
            key: ticket.key,
            description: ticketDescription,
            legacyDescription: () => description(report, outcomes, source.appId, "legacy"),
          },
          tf,
          expectedFiles,
        );
      }
      if (report.requiresInboxIdentity && (typeof ticket.id !== "string" || !ticket.id.trim())) {
        throw new Error();
      }
      stage = "acknowledgement";
      const ack = await request(reportUrl(source, report.reportId, "ack"), source.operatorToken, {
        ticketKey: ticket.key,
        ...(verification ? { verification } : {}),
        ...(report.requiresInboxIdentity
          ? { inbox: { ticketId: ticket.id, kanvilProjectId: source.kanvilProjectId } }
          : {}),
      });
      await ack.body?.cancel();
      acknowledged = true;
    } catch {
      console.error(`Feedback bridge: delivery failed at ${stage}`);
      failed = true;
      try {
        const deferred = await request(
          reportUrl(source, report.reportId, "defer"),
          source.operatorToken,
          { failureStage: stage },
        );
        await deferred.body?.cancel();
      } catch {
        unrecordedFailure ??= stage;
        if (monitor) monitor.failureStage = unrecordedFailure;
        console.error("Feedback bridge: could not defer failed report");
      }
    }
  }
  return { acknowledged, failed, unrecordedFailure };
}
