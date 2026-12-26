import { createHash } from "node:crypto";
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
  type TestFlightMetadata,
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
): Promise<Response> {
  const raw = Buffer.isBuffer(input);
  const response = await fetch(url, {
    method: input === undefined ? "GET" : "POST",
    headers: {
      authorization: `Bearer ${token}`,
      ...(input === undefined
        ? {}
        : { "content-type": raw ? "application/octet-stream" : "application/json" }),
    },
    body: input === undefined ? undefined : raw ? Uint8Array.from(input) : JSON.stringify(input),
    redirect: "error",
    signal: AbortSignal.timeout(timeout),
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error("Request failed");
  }
  return response;
}

export async function download(response: Response, limit: number): Promise<Buffer | undefined> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of response.body ?? []) {
    total += chunk.length;
    if (total > limit) return undefined;
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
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
  );
  const type = response.headers.get("content-type") ?? "";
  if (type === "application/json") {
    const { dropped } = JSON.parse((await download(response, 1_000))?.toString() ?? "") as {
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
  if (
    data?.length !== length ||
    createHash("sha256").update(data).digest("hex") !== response.headers.get(digestHeader)
  ) {
    throw new Error();
  }
  const kept = type as OutputType;
  return {
    index,
    kept: { name: `attachment-${index}.${outputExtensions[kept]}`, contentType: kept, data },
  };
}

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
    const response = await request(
      `${source.relayUrl}/v1/feedback/${encodeURIComponent(report.reportId)}/attachments/${index}`,
      source.operatorToken,
      undefined,
      120_000,
    );
    const input = await download(response, attachment.bytes);
    if (
      !input ||
      input.length !== attachment.bytes ||
      createHash("sha256").update(input).digest("hex") !== attachment.sha256
    ) {
      outcomes.push({ index, dropped: "failed validation", source: "transfer" });
      continue;
    }
    setStage("sanitization");
    outcomes.push(await sanitized(config, input, contentType, index));
  }
  return outcomes;
}

function pendingUrl(source: Pick<SourceConfig, "relayUrl" | "appId">): string {
  const params = new URLSearchParams({ limit: "50" });
  if (source.appId) params.set("appId", source.appId);
  return `${source.relayUrl}/v1/feedback/pending?${params.toString()}`;
}

type UploadFile = {
  name: string;
  contentType: OutputType | "application/json" | "text/plain";
  data: Buffer;
};

async function verifyKanvilTestFlightDelivery(
  project: string,
  source: SourceConfig,
  ticket: { id: string; key: string; description: string },
  tf: TestFlightMetadata,
  expectedFiles: UploadFile[],
) {
  const ticketUrl = `${project}/tickets/${encodeURIComponent(ticket.id)}`;
  const response = await request(`${ticketUrl}/intake-receipt`, source.kanvilIntakeKey);
  const receipt = (await response.json()) as Record<string, unknown>;
  if (
    receipt.id !== ticket.id ||
    receipt.key !== ticket.key ||
    receipt.projectId !== source.kanvilProjectId ||
    receipt.descriptionSha256 !== createHash("sha256").update(ticket.description).digest("hex")
  ) {
    throw new Error("Kanvil intake receipt mismatch");
  }

  const attachmentsResponse = await request(`${ticketUrl}/attachments`, source.kanvilIntakeKey);
  const stored = (await attachmentsResponse.json()) as Array<Record<string, unknown>>;
  if (!Array.isArray(stored)) throw new Error("Kanvil attachments read-back invalid");

  const verifiedAttachments: Array<{
    name: string;
    contentType: string;
    bytes: number;
    sha256: string;
  }> = [];
  for (const file of expectedFiles) {
    const sha256 = createHash("sha256").update(file.data).digest("hex");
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
    if (reportedSize !== undefined && reportedSize !== file.data.length) {
      throw new Error("Kanvil attachment size mismatch");
    }
    if (typeof match.sha256 === "string" && match.sha256.toLowerCase() !== sha256) {
      throw new Error("Kanvil attachment digest mismatch");
    }
    verifiedAttachments.push({
      name: file.name,
      contentType: file.contentType,
      bytes: file.data.length,
      sha256,
    });
  }

  return {
    ticketId: ticket.id,
    kanvilProjectId: source.kanvilProjectId,
    verifiedAt: Date.now(),
    attachments: verifiedAttachments,
    crashLogStatus:
      tf.submissionType === "crash"
        ? (tf.crashLogStatus ?? ("absent" as const))
        : ("not_applicable" as const),
  };
}

// Delivers one batch of up to 50 eligible reports for one source.
export async function deliverSource(
  config: Pick<Config, "kanvilUrl" | "sanitizerUrl" | "sanitizerToken">,
  source: SourceConfig,
  monitor?: SourceMonitor,
): Promise<number> {
  let reports: FeedbackReport[];
  try {
    const response = await request(pendingUrl(source), source.operatorToken);
    const pending = (await response.json()) as { reports?: FeedbackReport[] };
    if (!Array.isArray(pending.reports) || pending.reports.length > 50) throw new Error();
    reports = pending.reports;
  } catch {
    if (monitor) monitor.failureStage = "queue_read";
    console.error(`Feedback bridge: delivery failed at queue_read`);
    return 1;
  }
  if (monitor?.failureStage === "queue_read") monitor.failureStage = null;
  let failed = false;
  let unrecordedFailure: ReportFailureStage | null = null;
  for (const report of reports) {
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
        const logResponse = await request(
          `${source.relayUrl}/v1/feedback/${encodeURIComponent(report.reportId)}/crash-log`,
          source.operatorToken,
        );
        const data = await download(logResponse, report.crashLogBytes);
        if (
          !data ||
          data.length !== report.crashLogBytes ||
          createHash("sha256").update(data).digest("hex") !== report.crashLogSha256
        ) {
          throw new Error("TestFlight crash log verification failed");
        }
        kept.push({ name: "testflight-crash-log.txt", contentType: "text/plain", data });
      }
      stage = "ticket_creation";
      const project = `${config.kanvilUrl}/api/v1/projects/${encodeURIComponent(source.kanvilProjectId)}`;
      const labels = tf
        ? ["user-report", "unverified", `from-${payload.client.platform}`, "from-testflight"]
        : ["user-report", tierLabel(report.tier), `from-${payload.client.platform}`];
      const ticketDescription = description(report, outcomes, source.appId);
      const response = await request(`${project}/tickets`, source.kanvilIntakeKey, {
        requestId: payload.requestId,
        title: ticketTitle(payload.title),
        kind: payload.kind === "other" ? "research" : payload.kind,
        description: ticketDescription,
        priority: "none",
        labels,
      });
      const ticket = (await response.json()) as { id?: string; key?: string };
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
            `${source.relayUrl}/v1/feedback/${encodeURIComponent(report.reportId)}/diagnostic-reports`,
            source.operatorToken,
          );
          const data = await download(diagResponse, 2 * 1024 * 1024);
          if (!data?.length) throw new Error("Diagnostic reports unavailable");
          kept.push({ name: "app-diagnostic-reports.json", contentType: "application/json", data });
        }
        const files = `${project}/tickets/${encodeURIComponent(ticket.id)}/attachments`;
        const existing = (await (await request(files, source.kanvilIntakeKey)).json()) as Array<{
          name?: unknown;
        }>;
        if (!Array.isArray(existing)) throw new Error();
        const present = new Set(existing.map((file) => file.name));
        for (const file of kept.filter((item) => !present.has(item.name))) {
          const uploaded = await request(
            files,
            source.kanvilIntakeKey,
            { name: file.name, contentType: file.contentType, data: file.data.toString("base64") },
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
          { id: ticket.id, key: ticket.key, description: ticketDescription },
          tf,
          kept,
        );
      }
      if (report.requiresInboxIdentity && (typeof ticket.id !== "string" || !ticket.id.trim())) {
        throw new Error();
      }
      stage = "acknowledgement";
      const ack = await request(
        `${source.relayUrl}/v1/feedback/${encodeURIComponent(report.reportId)}/ack`,
        source.operatorToken,
        {
          ticketKey: ticket.key,
          ...(verification ? { verification } : {}),
          ...(report.requiresInboxIdentity
            ? { inbox: { ticketId: ticket.id, kanvilProjectId: source.kanvilProjectId } }
            : {}),
        },
      );
      await ack.body?.cancel();
    } catch {
      console.error(`Feedback bridge: delivery failed at ${stage}`);
      failed = true;
      try {
        const deferred = await request(
          `${source.relayUrl}/v1/feedback/${encodeURIComponent(report.reportId)}/defer`,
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
  if (monitor) monitor.failureStage = unrecordedFailure;
  return failed ? 1 : 0;
}
