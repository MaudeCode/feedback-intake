import { createHash, randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import sharp from "sharp";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { deliverSource, serveHealth } from "../bridge.ts";
import { mediaStubs, sanitizerToken, startSanitizer } from "./sanitizerProcess.ts";

const operatorToken = "synthetic-operator-secret";
const intakeKey = "synthetic-intake-secret";
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((close) => close()));
});

async function server(
  handler: (request: IncomingMessage, response: ServerResponse) => Promise<void>,
) {
  const http = createServer((request, response) => {
    void handler(request, response).catch(() => {
      if (!response.headersSent) response.writeHead(500).end();
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  cleanups.push(
    () =>
      new Promise<void>((resolve, reject) =>
        http.close((error) => (error ? reject(error) : resolve())),
      ),
  );
  const address = http.address();
  if (!address || typeof address === "string") throw new Error("Expected a TCP address");
  return `http://127.0.0.1:${address.port}`;
}

async function readJson(request: IncomingMessage) {
  let text = "";
  for await (const chunk of request) text += chunk;
  return JSON.parse(text) as Record<string, unknown>;
}

let stubs: Awaited<ReturnType<typeof mediaStubs>>;
let sanitizer: Awaited<ReturnType<typeof startSanitizer>>;

beforeAll(async () => {
  stubs = await mediaStubs();
  sanitizer = await startSanitizer(stubs.path);
});
afterAll(async () => {
  await sanitizer?.stop();
  await stubs?.remove();
});
beforeEach(async () => {
  await stubs.reset();
});

const image = (width: number, height: number) =>
  sharp({ create: { width, height, channels: 3, background: "#369" } });

const crashWithoutLog = () => ({
  reportId: randomUUID(),
  tier: "unverified" as const,
  createdAt: 1_800_000_002_000,
  payload: {
    requestId: randomUUID(),
    kind: "bug" as const,
    title: "TestFlight crash: Launch crash",
    body: "(No tester comment provided)",
    client: {
      platform: "ios" as const,
      appVersion: "2.4.0",
      osVersion: "18.4",
      deviceModel: "iPhone17,1",
    },
    server: { webVersion: "0.1.0" },
    testflight: {
      submissionType: "crash" as const,
      submissionId: "crash-2",
      buildVersion: "108",
      crashLogStatus: "absent" as const,
    },
  },
  attachments: [],
});

function receipt({ id, key, description }: { id: string; key: string; description: string }) {
  return {
    id,
    key,
    projectId: "xenon-inbox",
    descriptionSha256: createHash("sha256").update(description).digest("hex"),
  };
}

const receiptPath = /^\/api\/v1\/projects\/xenon-inbox\/tickets\/([^/]+)\/intake-receipt$/;

describe("TestFlight bridge delivery and Kanvil verification", () => {
  it("verifies the Kanvil receipt and attachments before verified /ack for TestFlight screenshots and crashes", async () => {
    const png = await image(32, 24).png().toBuffer();
    const crashLog = Buffer.from("Exception Type: EXC_CRASH\n0 App 0x1000\n", "utf8");
    const shotReport = {
      reportId: randomUUID(),
      tier: "unverified" as const,
      createdAt: 1_800_000_000_000,
      payload: {
        requestId: randomUUID(),
        kind: "bug" as const,
        title: "TestFlight screenshot: Menu clips",
        body: "Menu clips on iPhone",
        client: {
          platform: "ios" as const,
          appVersion: "2.4.0",
          osVersion: "18.4",
          deviceModel: "iPhone17,1",
        },
        server: { webVersion: "0.1.0" },
        testflight: {
          submissionType: "screenshot" as const,
          submissionId: "shot-1",
          buildVersion: "108",
          submittedAt: "2026-12-16T12:00:00Z",
        },
      },
      attachments: [
        {
          index: 0,
          contentType: "image/png",
          bytes: png.length,
          sha256: createHash("sha256").update(png).digest("hex"),
          status: "stored" as const,
        },
      ],
    };
    const crashWithLogReport = {
      reportId: randomUUID(),
      tier: "unverified" as const,
      createdAt: 1_800_000_001_000,
      payload: {
        requestId: randomUUID(),
        kind: "bug" as const,
        title: "TestFlight crash: Crash on tab close",
        body: "Closed last tab",
        client: {
          platform: "ios" as const,
          appVersion: "2.4.0",
          osVersion: "18.4",
          deviceModel: "iPhone17,1",
        },
        server: { webVersion: "0.1.0" },
        testflight: {
          submissionType: "crash" as const,
          submissionId: "crash-1",
          buildVersion: "108",
          crashLogStatus: "attached" as const,
        },
      },
      attachments: [],
      hasCrashLog: true,
      crashLogBytes: crashLog.length,
      crashLogSha256: createHash("sha256").update(crashLog).digest("hex"),
    };
    const crashWithoutLogReport = crashWithoutLog();

    const acked: Array<{ reportId: string; body: Record<string, unknown> }> = [];
    const deferred: Array<{ reportId: string; failureStage?: unknown }> = [];
    const tickets = new Map<
      string,
      {
        id: string;
        key: string;
        projectId: string;
        requestId: string;
        description: string;
        labels: string[];
      }
    >();
    const attachmentsByTicket = new Map<
      string,
      Array<{ name: string; contentType: string; size: number; sha256: string }>
    >();

    const intake = await server(async (request, response) => {
      const url = new URL(request.url!, "http://intake");
      if (request.method === "GET" && url.pathname === "/v1/feedback/pending") {
        response.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            reports: [shotReport, crashWithLogReport, crashWithoutLogReport],
          }),
        );
        return;
      }
      if (
        request.method === "GET" &&
        url.pathname === `/v1/feedback/${shotReport.reportId}/attachments/0`
      ) {
        response.writeHead(200, { "content-type": "application/octet-stream" }).end(png);
        return;
      }
      if (
        request.method === "GET" &&
        url.pathname === `/v1/feedback/${crashWithLogReport.reportId}/crash-log`
      ) {
        response.writeHead(200, { "content-type": "text/plain; charset=utf-8" }).end(crashLog);
        return;
      }
      const ackMatch = /^\/v1\/feedback\/([^/]+)\/ack$/.exec(url.pathname);
      if (request.method === "POST" && ackMatch) {
        acked.push({ reportId: ackMatch[1]!, body: await readJson(request) });
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ status: "delivered" }));
        return;
      }
      const deferMatch = /^\/v1\/feedback\/([^/]+)\/defer$/.exec(url.pathname);
      if (request.method === "POST" && deferMatch) {
        const payload = await readJson(request);
        deferred.push({ reportId: deferMatch[1]!, failureStage: payload.failureStage });
        response.writeHead(204).end();
        return;
      }
      response.writeHead(404).end();
    });

    const kanvil = await server(async (request, response) => {
      const url = new URL(request.url!, "http://kanvil");
      if (request.method === "POST" && url.pathname === "/api/v1/projects/xenon-inbox/tickets") {
        const input = await readJson(request);
        const existing = [...tickets.values()].find((t) => t.requestId === input.requestId);
        if (existing) {
          response
            .writeHead(200, { "content-type": "application/json" })
            .end(JSON.stringify({ id: existing.id, key: existing.key }));
          return;
        }
        const num = tickets.size + 1;
        const created = {
          id: `tid-${num}`,
          key: `XENIN-${num}`,
          projectId: "xenon-inbox",
          requestId: String(input.requestId),
          description: String(input.description),
          labels: (input.labels as string[]) ?? [],
        };
        tickets.set(created.id, created);
        attachmentsByTicket.set(created.id, []);
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ id: created.id, key: created.key }));
        return;
      }
      const match = receiptPath.exec(url.pathname);
      if (request.method === "GET" && match) {
        const found = tickets.get(match[1]!);
        if (!found) {
          response.writeHead(404).end();
          return;
        }
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify(receipt(found)));
        return;
      }
      const attachMatch = /^\/api\/v1\/projects\/xenon-inbox\/tickets\/([^/]+)\/attachments$/.exec(
        url.pathname,
      );
      if (attachMatch) {
        const tid = attachMatch[1]!;
        if (request.method === "GET") {
          response
            .writeHead(200, { "content-type": "application/json" })
            .end(JSON.stringify(attachmentsByTicket.get(tid) ?? []));
          return;
        }
        const input = (await readJson(request)) as {
          name: string;
          contentType: string;
          data: string;
        };
        const bytes = Buffer.from(input.data, "base64");
        const list = attachmentsByTicket.get(tid) ?? [];
        list.push({
          name: input.name,
          contentType: input.contentType,
          size: bytes.length,
          sha256: createHash("sha256").update(bytes).digest("hex"),
        });
        attachmentsByTicket.set(tid, list);
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ id: randomUUID() }));
        return;
      }
      response.writeHead(404).end();
    });

    const code = await deliverSource(
      { kanvilUrl: kanvil, sanitizerUrl: sanitizer.url, sanitizerToken },
      {
        name: "xenon",
        relayUrl: intake,
        appId: "xenon",
        operatorToken,
        kanvilProjectId: "xenon-inbox",
        kanvilIntakeKey: intakeKey,
      },
    );

    expect(code).toBe(0);
    expect(deferred).toEqual([]);
    expect(acked).toHaveLength(3);

    // Screenshot ticket: explicit TestFlight provenance, no signed-in/App Attest, verified attachment in /ack.
    const shotTicket = tickets.get("tid-1")!;
    expect(shotTicket.labels).toEqual(["user-report", "unverified", "from-ios", "from-testflight"]);
    expect(shotTicket.description).toContain("TestFlight");
    expect(shotTicket.description).toContain("shot-1");
    expect(shotTicket.description).toContain("108");
    expect(shotTicket.description).not.toContain("Install SHA-256");
    expect(acked[0]!.body).toMatchObject({
      ticketKey: "XENIN-1",
      verification: {
        ticketId: "tid-1",
        kanvilProjectId: "xenon-inbox",
        crashLogStatus: "not_applicable",
        attachments: [
          expect.objectContaining({ name: "attachment-0.png", contentType: "image/png" }),
        ],
      },
    });

    // Crash with log: verified crash log attachment in /ack.
    expect(acked[1]!.body).toMatchObject({
      ticketKey: "XENIN-2",
      verification: {
        ticketId: "tid-2",
        kanvilProjectId: "xenon-inbox",
        crashLogStatus: "attached",
        attachments: [
          {
            name: "testflight-crash-log.txt",
            contentType: "text/plain",
            bytes: crashLog.length,
            sha256: createHash("sha256").update(crashLog).digest("hex"),
          },
        ],
      },
    });

    // Crash without log: records confirmed absence on ticket and verifies absence in /ack.
    const absentTicket = tickets.get("tid-3")!;
    expect(absentTicket.description).toContain("Confirmed absent by Apple");
    expect(acked[2]!.body).toMatchObject({
      ticketKey: "XENIN-3",
      verification: {
        ticketId: "tid-3",
        kanvilProjectId: "xenon-inbox",
        crashLogStatus: "absent",
        attachments: [],
      },
    });
  });

  it.each([
    ["old server", 403, {}],
    ["missing", 404, {}],
    ["incomplete", 200, { descriptionSha256: undefined }],
    ["edited", 200, { descriptionSha256: "0".repeat(64) }],
    ["wrong project", 200, { projectId: "other" }],
    ["wrong ticket", 200, { id: "other" }],
    ["wrong key", 200, { key: "XENIN-99" }],
  ] as const)(
    "withholds acknowledgement until a matching receipt arrives (%s)",
    async (_, status, changes) => {
      const report = crashWithoutLog();
      const ticket = { id: randomUUID(), key: "XENIN-1" };
      const deferred: unknown[] = [];
      const acked: unknown[] = [];
      let stored: string | undefined;
      let corrected = false;
      const url = await server(async (request, response) => {
        const path = new URL(request.url!, "http://bridge-test").pathname;
        const send = (code: number, body: unknown) => {
          response
            .writeHead(code, { "content-type": "application/json" })
            .end(JSON.stringify(body));
        };
        if (path === "/v1/feedback/pending") return send(200, { reports: [report] });
        if (path === "/v1/feedback/" + report.reportId + "/ack") {
          acked.push(await readJson(request));
          return send(200, { status: "delivered" });
        }
        if (path === "/v1/feedback/" + report.reportId + "/defer") {
          deferred.push(await readJson(request));
          return send(200, {});
        }
        const tickets = "/api/v1/projects/xenon-inbox/tickets";
        if (path === tickets && request.method === "POST") {
          const input = await readJson(request);
          stored ??= String(input.description);
          return send(201, ticket);
        }
        if (path === tickets + "/" + ticket.id + "/intake-receipt" && stored) {
          const proof = receipt({ ...ticket, description: stored });
          return corrected
            ? send(200, proof)
            : send(status, status === 200 ? { ...proof, ...changes } : {});
        }
        if (path === tickets + "/" + ticket.id + "/attachments") return send(200, []);
        response.writeHead(403).end();
      });
      const deliver = () =>
        deliverSource(
          { kanvilUrl: url, sanitizerUrl: sanitizer.url, sanitizerToken },
          {
            name: "xenon",
            relayUrl: url,
            appId: "xenon",
            operatorToken,
            kanvilProjectId: "xenon-inbox",
            kanvilIntakeKey: intakeKey,
          },
        );
      expect(await deliver()).toBe(1);
      expect(deferred).toEqual([{ failureStage: "verification" }]);
      expect(acked).toEqual([]);
      corrected = true;
      expect(await deliver()).toBe(0);
      expect(acked).toEqual([expect.objectContaining({ ticketKey: ticket.key })]);
    },
  );

  it("defers without acknowledging when TestFlight evidence is dropped or missing on Kanvil read-back", async () => {
    const png = await image(32, 24).png().toBuffer();
    const corruptPng = Buffer.concat([
      Buffer.from("89504e470d0a1a0a", "hex"),
      Buffer.from("corrupt-not-real-png"),
    ]);

    const droppedReport = {
      reportId: randomUUID(),
      tier: "unverified" as const,
      createdAt: 1_800_000_000_000,
      payload: {
        requestId: randomUUID(),
        kind: "bug" as const,
        title: "TestFlight screenshot: Corrupt image",
        body: "Broken image",
        client: { platform: "ios" as const, appVersion: "2.4.0" },
        server: { webVersion: "0.1.0" },
        testflight: {
          submissionType: "screenshot" as const,
          submissionId: "shot-corrupt",
        },
      },
      attachments: [
        {
          index: 0,
          contentType: "image/png",
          bytes: corruptPng.length,
          sha256: createHash("sha256").update(corruptPng).digest("hex"),
          status: "stored" as const,
        },
      ],
    };

    const missingOnReadbackReport = {
      reportId: randomUUID(),
      tier: "unverified" as const,
      createdAt: 1_800_000_001_000,
      payload: {
        requestId: randomUUID(),
        kind: "bug" as const,
        title: "TestFlight screenshot: Missing attachment on readback",
        body: "Valid image",
        client: { platform: "ios" as const, appVersion: "2.4.0" },
        server: { webVersion: "0.1.0" },
        testflight: {
          submissionType: "screenshot" as const,
          submissionId: "shot-missing-readback",
        },
      },
      attachments: [
        {
          index: 0,
          contentType: "image/png",
          bytes: png.length,
          sha256: createHash("sha256").update(png).digest("hex"),
          status: "stored" as const,
        },
      ],
    };

    const acked: string[] = [];
    const deferred: Array<{ reportId: string; failureStage?: unknown }> = [];
    const createdTickets = new Map<string, { id: string; key: string; description: string }>();

    const intake = await server(async (request, response) => {
      const url = new URL(request.url!, "http://intake");
      if (request.method === "GET" && url.pathname === "/v1/feedback/pending") {
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ reports: [droppedReport, missingOnReadbackReport] }));
        return;
      }
      if (url.pathname === `/v1/feedback/${droppedReport.reportId}/attachments/0`) {
        response.writeHead(200, { "content-type": "application/octet-stream" }).end(corruptPng);
        return;
      }
      if (url.pathname === `/v1/feedback/${missingOnReadbackReport.reportId}/attachments/0`) {
        response.writeHead(200, { "content-type": "application/octet-stream" }).end(png);
        return;
      }
      const ackMatch = /^\/v1\/feedback\/([^/]+)\/ack$/.exec(url.pathname);
      if (request.method === "POST" && ackMatch) {
        acked.push(ackMatch[1]!);
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ status: "delivered" }));
        return;
      }
      const deferMatch = /^\/v1\/feedback\/([^/]+)\/defer$/.exec(url.pathname);
      if (request.method === "POST" && deferMatch) {
        const body = await readJson(request);
        deferred.push({ reportId: deferMatch[1]!, failureStage: body.failureStage });
        response.writeHead(204).end();
        return;
      }
      response.writeHead(404).end();
    });

    const kanvil = await server(async (request, response) => {
      const url = new URL(request.url!, "http://kanvil");
      if (request.method === "POST" && url.pathname === "/api/v1/projects/xenon-inbox/tickets") {
        const input = await readJson(request);
        const ticket = {
          id: `tid-${createdTickets.size + 1}`,
          key: `XENIN-${createdTickets.size + 1}`,
          description: String(input.description),
        };
        createdTickets.set(ticket.id, ticket);
        response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(ticket));
        return;
      }
      const match = receiptPath.exec(url.pathname);
      if (request.method === "GET" && match) {
        const found = createdTickets.get(match[1]!);
        response
          .writeHead(found ? 200 : 404, { "content-type": "application/json" })
          .end(JSON.stringify(found && receipt(found)));
        return;
      }
      const attachMatch = /^\/api\/v1\/projects\/xenon-inbox\/tickets\/([^/]+)\/attachments$/.exec(
        url.pathname,
      );
      if (attachMatch) {
        if (request.method === "GET") {
          // Simulate Kanvil silently missing the uploaded attachment on read-back!
          response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify([]));
          return;
        }
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ id: randomUUID() }));
        return;
      }
      response.writeHead(404).end();
    });

    const code = await deliverSource(
      { kanvilUrl: kanvil, sanitizerUrl: sanitizer.url, sanitizerToken },
      {
        name: "xenon",
        relayUrl: intake,
        appId: "xenon",
        operatorToken,
        kanvilProjectId: "xenon-inbox",
        kanvilIntakeKey: intakeKey,
      },
    );

    expect(code).toBe(1);
    expect(acked).toEqual([]);
    expect(deferred).toEqual([
      { reportId: droppedReport.reportId, failureStage: "sanitization" },
      { reportId: missingOnReadbackReport.reportId, failureStage: "verification" },
    ]);
  });

  it("resumes partial TestFlight uploads without duplicating tickets or attachments and surfaces TestFlight cleanup failures on /deliveryz", async () => {
    const pngOne = await image(32, 24).png().toBuffer();
    const pngTwo = await image(24, 32).png().toBuffer();
    const multiShotReport = {
      reportId: randomUUID(),
      tier: "unverified" as const,
      createdAt: 1_800_000_000_000,
      payload: {
        requestId: randomUUID(),
        kind: "bug" as const,
        title: "TestFlight screenshot: Two screenshots",
        body: "Both images must survive restart",
        client: { platform: "ios" as const, appVersion: "2.4.0" },
        server: { webVersion: "0.1.0" },
        testflight: {
          submissionType: "screenshot" as const,
          submissionId: "shot-partial-restart",
          buildVersion: "112",
        },
      },
      attachments: [
        {
          index: 0,
          contentType: "image/png",
          bytes: pngOne.length,
          sha256: createHash("sha256").update(pngOne).digest("hex"),
          status: "stored" as const,
        },
        {
          index: 1,
          contentType: "image/png",
          bytes: pngTwo.length,
          sha256: createHash("sha256").update(pngTwo).digest("hex"),
          status: "stored" as const,
        },
      ],
    };

    const acked: Array<{ reportId: string; body: Record<string, unknown> }> = [];
    const createdByRequestId = new Map<string, { id: string; key: string; description: string }>();
    const uploadedAttachments: Array<{
      name: string;
      contentType: string;
      size: number;
      sha256: string;
    }> = [];
    let failSecondUploadOnce = true;

    const intake = await server(async (request, response) => {
      const url = new URL(request.url!, "http://intake");
      if (request.method === "GET" && url.pathname === "/v1/feedback/pending") {
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ reports: [multiShotReport] }));
        return;
      }
      if (url.pathname === `/v1/feedback/${multiShotReport.reportId}/attachments/0`) {
        response.writeHead(200, { "content-type": "application/octet-stream" }).end(pngOne);
        return;
      }
      if (url.pathname === `/v1/feedback/${multiShotReport.reportId}/attachments/1`) {
        response.writeHead(200, { "content-type": "application/octet-stream" }).end(pngTwo);
        return;
      }
      if (url.pathname === `/v1/feedback/${multiShotReport.reportId}/defer`) {
        response.writeHead(204).end();
        return;
      }
      if (url.pathname === `/v1/feedback/${multiShotReport.reportId}/ack`) {
        acked.push({ reportId: multiShotReport.reportId, body: await readJson(request) });
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ status: "delivered" }));
        return;
      }
      if (request.method === "GET" && url.pathname === "/v1/feedback/queue-status") {
        response.writeHead(200, { "content-type": "application/json" }).end(
          JSON.stringify({
            oldestPendingCreatedAt: 1_800_000_000_000,
            lastSuccessfulDeliveryAt: 1_800_000_000_000,
            failureStage: "apple_cleanup",
            testflight: {
              pendingFetch: 0,
              failedFetch: 0,
              pendingCleanup: 1,
              failedCleanup: 1,
            },
          }),
        );
        return;
      }
      response.writeHead(404).end();
    });

    const kanvil = await server(async (request, response) => {
      const url = new URL(request.url!, "http://kanvil");
      if (request.method === "POST" && url.pathname === "/api/v1/projects/xenon-inbox/tickets") {
        const input = await readJson(request);
        const reqId = String(input.requestId);
        let ticket = createdByRequestId.get(reqId);
        if (!ticket) {
          ticket = { id: "tid-partial", key: "XENIN-50", description: String(input.description) };
          createdByRequestId.set(reqId, ticket);
        }
        response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(ticket));
        return;
      }
      if (request.method === "GET" && receiptPath.exec(url.pathname)?.[1] === "tid-partial") {
        const ticket = [...createdByRequestId.values()][0]!;
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify(receipt(ticket)));
        return;
      }
      if (url.pathname === "/api/v1/projects/xenon-inbox/tickets/tid-partial/attachments") {
        if (request.method === "GET") {
          response
            .writeHead(200, { "content-type": "application/json" })
            .end(JSON.stringify(uploadedAttachments));
          return;
        }
        const input = (await readJson(request)) as {
          name: string;
          contentType: string;
          data: string;
        };
        if (input.name === "attachment-1.png" && failSecondUploadOnce) {
          failSecondUploadOnce = false;
          response.writeHead(502).end();
          return;
        }
        const bytes = Buffer.from(input.data, "base64");
        uploadedAttachments.push({
          name: input.name,
          contentType: input.contentType,
          size: bytes.length,
          sha256: createHash("sha256").update(bytes).digest("hex"),
        });
        response
          .writeHead(200, { "content-type": "application/json" })
          .end(JSON.stringify({ id: randomUUID() }));
        return;
      }
      response.writeHead(404).end();
    });

    const source = {
      name: "xenon",
      relayUrl: intake,
      appId: "xenon",
      operatorToken,
      kanvilProjectId: "xenon-inbox",
      kanvilIntakeKey: intakeKey,
    };

    // First attempt uploads attachment-0.png then fails on attachment-1.png: must not ack.
    expect(
      await deliverSource(
        { kanvilUrl: kanvil, sanitizerUrl: sanitizer.url, sanitizerToken },
        source,
      ),
    ).toBe(1);
    expect(acked).toEqual([]);
    expect(uploadedAttachments.map((a) => a.name)).toEqual(["attachment-0.png"]);

    // Second attempt (after restart) reuses the same ticket, skips attachment-0.png, uploads attachment-1.png,
    // verifies both on read-back, and sends verified /ack.
    expect(
      await deliverSource(
        { kanvilUrl: kanvil, sanitizerUrl: sanitizer.url, sanitizerToken },
        source,
      ),
    ).toBe(0);
    expect(createdByRequestId.size).toBe(1);
    expect(uploadedAttachments.map((a) => a.name)).toEqual([
      "attachment-0.png",
      "attachment-1.png",
    ]);
    expect(acked).toHaveLength(1);
    expect(acked[0]!.body).toMatchObject({
      ticketKey: "XENIN-50",
      verification: {
        ticketId: "tid-partial",
        attachments: [
          expect.objectContaining({ name: "attachment-0.png" }),
          expect.objectContaining({ name: "attachment-1.png" }),
        ],
      },
    });

    // /deliveryz surfaces degraded TestFlight cleanup status and counts.
    const deliveryzToken = "synthetic-deliveryz-token";
    const healthServer = await serveHealth(0, () => true, {
      multiSource: true,
      token: deliveryzToken,
      sources: [{ source, failureStage: null }],
    });
    cleanups.push(
      () =>
        new Promise<void>((resolve, reject) =>
          healthServer.close((error) => (error ? reject(error) : resolve())),
        ),
    );
    const addr = healthServer.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
    const healthRes = await fetch(`http://127.0.0.1:${addr.port}/deliveryz`, {
      headers: { authorization: `Bearer ${deliveryzToken}` },
    });
    expect(healthRes.status).toBe(503);
    expect(await healthRes.json()).toMatchObject({
      status: "degraded",
      failureStage: "apple_cleanup",
      sources: {
        xenon: {
          status: "degraded",
          failureStage: "apple_cleanup",
          testflight: { pendingCleanup: 1, failedCleanup: 1 },
        },
      },
    });
  });
});
