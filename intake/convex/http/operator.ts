import { internal } from "../_generated/api";
import { httpAction } from "../_generated/server";
import { asObject, isDeliveryFailureStage, parseAckVerification, record } from "../lib/feedback";
import { feedbackGate, json, pathParts, readJsonRequest } from "./shared";

const ticketKeyPattern = /^[A-Z][A-Z0-9]{0,15}-[1-9][0-9]{0,9}$/u;

function operatorAction(handler: Parameters<typeof httpAction>[0]) {
  return httpAction(async (ctx, request) => {
    const closed = await feedbackGate(request, true);
    return closed ?? handler(ctx, request);
  });
}

export const listPending = operatorAction(async (ctx, request) => {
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
});

export const queueStatus = operatorAction(async (ctx, request) => {
  const appSlug = new URL(request.url).searchParams.get("appId") ?? undefined;
  return json(200, await ctx.runQuery(internal.feedback.queueStatus, { appSlug }));
});

export const testFlightStatus = operatorAction(async (ctx, request) => {
  const appSlug = new URL(request.url).searchParams.get("appId") ?? undefined;
  return json(200, await ctx.runQuery(internal.testflight.status, { appSlug }));
});

export const downloadEvidence = operatorAction(async (ctx, request) => {
  const parts = pathParts(request);
  const reportId = parts[2];
  if (parts.length === 4 && parts[3] === "diagnostic-reports" && reportId) {
    const chunks = await ctx.runQuery(internal.attachments.getDiagnosticReports, { reportId });
    return chunks.length
      ? new Response(new Blob(chunks), {
          status: 200,
          headers: { "content-type": "application/json", "x-content-type-options": "nosniff" },
        })
      : json(404, { error: "not_found" });
  }
  if (parts.length === 4 && parts[3] === "crash-log" && reportId) {
    const storageId = await ctx.runQuery(internal.attachments.storedCrashLog, { reportId });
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
    const storageId = await ctx.runQuery(internal.attachments.storedAttachment, {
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
});

export const updateDelivery = operatorAction(async (ctx, request) => {
  const parts = pathParts(request);
  const reportId = parts[2];
  if (parts.length !== 4 || !reportId) return json(404, { error: "not_found" });

  if (parts[3] === "defer") {
    const body = await readJsonRequest(request, 4_096, "invalid_request", { allowEmpty: true });
    if (body instanceof Response) return body;
    if (body.value === null) return json(400, { error: "invalid_request" });
    const stage = asObject(body.value)?.failureStage;
    const found = await ctx.runMutation(internal.feedback.deferDelivery, {
      reportId,
      failureStage: isDeliveryFailureStage(stage) ? stage : undefined,
      now: Date.now(),
    });
    return found ? new Response(null, { status: 204 }) : json(404, { error: "not_found" });
  }

  if (parts[3] === "ack") {
    const body = await readJsonRequest(request, 16_384, "invalid_ticket_key");
    if (body instanceof Response) return body;
    const fields = record(body.value, ["ticketKey", "verification", "inbox"]);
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
});
