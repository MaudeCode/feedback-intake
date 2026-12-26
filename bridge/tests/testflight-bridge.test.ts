import { createHash, randomUUID } from "node:crypto";
import sharp from "sharp";
import { expect, it, onTestFinished, vi } from "vitest";
import * as format from "../format.ts";

import { deliverSource, serveHealth } from "../bridge.ts";
import { localOrigin, readJson, server } from "./httpServer.ts";
import { sanitizerToken, useSanitizer } from "./sanitizerProcess.ts";

const operatorToken = "synthetic-operator-secret";
const intakeKey = "synthetic-intake-secret";
const sanitizer = useSanitizer();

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

const digest = (data: Buffer) => createHash("sha256").update(data).digest("hex");

function screenshot(images: Buffer[]) {
  const crash = crashWithoutLog();
  return {
    ...crash,
    payload: {
      ...crash.payload,
      title: "TestFlight screenshot: Menu clips",
      body: "Menu clips on iPhone",
      testflight: {
        submissionType: "screenshot",
        submissionId: "shot-1",
        buildVersion: "108",
        submittedAt: "2026-12-16T12:00:00Z",
      },
    },
    attachments: images.map((data, index) => ({
      index,
      contentType: "image/png",
      bytes: data.length,
      sha256: digest(data),
      status: "stored",
    })),
  };
}

type StoredFile = { name: string; contentType: string; size: number; sha256: string };
async function delivery(report: { reportId: string }, images: Buffer[] = [], crashLog?: Buffer) {
  const acked: unknown[] = [];
  const deferred: unknown[] = [];
  const tickets = new Map<
    string,
    { id: string; key: string; description: string; labels: unknown }
  >();
  const files: StoredFile[] = [];
  const fault = {
    receiptStatus: 200,
    receiptChanges: {} as Record<string, unknown>,
    readBack: (stored: StoredFile[]) => stored,
    failUpload: "",
  };
  const project = "/api/v1/projects/xenon-inbox/tickets";
  const url = await server(async (request, response) => {
    const base = "/v1/feedback/" + report.reportId;
    const path = new URL(request.url!, "http://fixture").pathname;
    const send = (body: unknown, status = 200) => {
      response.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
    };
    const get = request.method === "GET";
    if (get && path === "/v1/feedback/pending") return send({ reports: [report] });
    if (get && path === base + "/crash-log" && crashLog) return void response.end(crashLog);
    const index = images.findIndex((_, i) => path === base + "/attachments/" + i);
    if (get && index >= 0) return void response.end(images[index]);
    if (!get && path === base + "/ack") {
      acked.push(await readJson(request));
      return send({ status: "delivered" });
    }
    if (!get && path === base + "/defer") {
      deferred.push(await readJson(request));
      return send({});
    }
    if (!get && path === project) {
      const input = await readJson(request);
      const id = String(input.requestId);
      if (!tickets.has(id)) {
        const n = tickets.size + 1;
        tickets.set(id, {
          id: "tid-" + n,
          key: "XENIN-" + n,
          description: String(input.description),
          labels: input.labels,
        });
      }
      const ticket = tickets.get(id)!;
      return send({ id: ticket.id, key: ticket.key }, 201);
    }
    const ticket = [...tickets.values()][0];
    if (ticket && get && path === project + "/" + ticket.id + "/intake-receipt") {
      return send(
        fault.receiptStatus === 200 ? { ...receipt(ticket), ...fault.receiptChanges } : {},
        fault.receiptStatus,
      );
    }
    if (ticket && path === project + "/" + ticket.id + "/attachments") {
      if (get) return send(fault.readBack(files));
      const { name, contentType, data } = (await readJson(request)) as {
        name: string;
        contentType: string;
        data: string;
      };
      if (name === fault.failUpload) return send({}, 502);
      const bytes = Buffer.from(data, "base64");
      files.push({ name, contentType, size: bytes.length, sha256: digest(bytes) });
      return send({ id: randomUUID() });
    }
    response.writeHead(404).end();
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
  return { deliver, acked, deferred, files, tickets, fault };
}

it("acknowledges a sanitized screenshot with TestFlight provenance", async () => {
  const images = [await image(32, 24).png().toBuffer()];
  const f = await delivery(screenshot(images), images);
  expect(await f.deliver()).toBe(0);
  expect(f.deferred).toEqual([]);
  const [ticket] = f.tickets.values();
  expect(ticket.labels).toEqual(["user-report", "unverified", "from-ios", "from-testflight"]);
  expect(ticket.description).toContain("TestFlight");
  expect(ticket.description).toContain("shot-1");
  expect(ticket.description).toContain("108");
  expect(ticket.description).not.toContain("Install SHA-256");
  expect(f.acked).toMatchObject([
    {
      ticketKey: "XENIN-1",
      verification: {
        ticketId: "tid-1",
        kanvilProjectId: "xenon-inbox",
        crashLogStatus: "not_applicable",
        attachments: [{ name: "attachment-0.png", contentType: "image/png" }],
      },
    },
  ]);
});

it("acknowledges a crash with the verified log digest and length", async () => {
  const log = Buffer.from("Exception Type: EXC_CRASH\n0 App 0x1000\n");
  const crash = crashWithoutLog();
  const report = {
    ...crash,
    payload: {
      ...crash.payload,
      testflight: { ...crash.payload.testflight, crashLogStatus: "attached" },
    },
    hasCrashLog: true,
    crashLogBytes: log.length,
    crashLogSha256: digest(log),
  };
  const f = await delivery(report, [], log);
  const hash = vi.spyOn(format, "sha256Hex");
  onTestFinished(() => hash.mockRestore());
  expect(await f.deliver()).toBe(0);
  expect(
    hash.mock.calls.filter(([data]) => Buffer.isBuffer(data) && data.equals(log)),
  ).toHaveLength(1);
  expect(f.acked).toMatchObject([
    {
      ticketKey: "XENIN-1",
      verification: {
        ticketId: "tid-1",
        kanvilProjectId: "xenon-inbox",
        crashLogStatus: "attached",
        attachments: [
          {
            name: "testflight-crash-log.txt",
            contentType: "text/plain",
            bytes: log.length,
            sha256: digest(log),
          },
        ],
      },
    },
  ]);
});

it("records confirmed absence of a crash log in the ticket and acknowledgement", async () => {
  const report = crashWithoutLog();
  const f = await delivery(report);
  expect(await f.deliver()).toBe(0);
  const [ticket] = f.tickets.values();
  expect(ticket.description).toContain(`| Report ID | ${report.payload.requestId} |`);
  expect(ticket.description).toContain(
    `| Received at | ${new Date(report.createdAt).toISOString()} |`,
  );
  expect(ticket.description).toContain("Confirmed absent by Apple");
  expect(f.acked).toMatchObject([
    {
      ticketKey: "XENIN-1",
      verification: {
        ticketId: "tid-1",
        kanvilProjectId: "xenon-inbox",
        crashLogStatus: "absent",
        attachments: [],
      },
    },
  ]);
});

it("acknowledges a refetched TestFlight report against the original ticket", async () => {
  const report = { ...crashWithoutLog(), testflightReceivedAt: 1_800_000_000_000 };
  const f = await delivery(report);
  f.fault.receiptStatus = 503;
  expect(await f.deliver()).toBe(1);
  expect(f.acked).toEqual([]);
  expect(f.tickets.size).toBe(1);

  report.reportId = randomUUID();
  report.createdAt += 31 * 86_400_000;
  f.fault.receiptStatus = 200;
  expect(await f.deliver()).toBe(0);
  expect(f.acked).toMatchObject([{ ticketKey: "XENIN-1", verification: { ticketId: "tid-1" } }]);
  expect(f.tickets.size).toBe(1);
  const ticket = f.tickets.get(report.payload.requestId)!;
  expect(ticket.description).toContain(`| Report ID | ${report.payload.requestId} |`);
  expect(ticket.description).toContain("| Received at | 2027-01-15T08:00:00.000Z |");
});

it("acknowledges an in-flight TestFlight ticket with a pre-rollout receipt", async () => {
  const report = {
    ...crashWithoutLog(),
    reportId: "original-queue-row",
    testflightReceivedAt: 1_800_000_000_000,
  };
  const f = await delivery(report);
  // Digest of the pre-rollout crash description with the queue ID and enqueue time.
  f.fault.receiptChanges = {
    descriptionSha256: "ce248226391a7b0ef0df434871d589122151568885c7111bc1ba14991f07b7ae",
  };
  expect(await f.deliver()).toBe(0);
  expect(f.acked).toMatchObject([{ ticketKey: "XENIN-1" }]);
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
    const f = await delivery(crashWithoutLog());
    f.fault.receiptStatus = status;
    f.fault.receiptChanges = changes;
    expect(await f.deliver()).toBe(1);
    expect(f.deferred).toEqual([{ failureStage: "verification" }]);
    expect(f.acked).toEqual([]);
    f.fault.receiptStatus = 200;
    f.fault.receiptChanges = {};
    expect(await f.deliver()).toBe(0);
    expect(f.acked).toMatchObject([{ ticketKey: "XENIN-1" }]);
  },
);

it("defers a sanitizer drop before creating a TestFlight ticket", async () => {
  const images = [Buffer.from("89504e470d0a1a0a0000", "hex")];
  const f = await delivery(screenshot(images), images);
  expect(await f.deliver()).toBe(1);
  expect(f.acked).toEqual([]);
  expect(f.tickets.size).toBe(0);
  expect(f.deferred).toEqual([{ failureStage: "sanitization" }]);
});

it.each([
  ["missing", null],
  ["contentType", { contentType: "image/jpeg" }],
  ["size", { size: 1 }],
  ["sha256", { sha256: "0".repeat(64) }],
] as const)("defers an attachment read-back mismatch (%s) until corrected", async (_, change) => {
  const images = [await image(32, 24).png().toBuffer()];
  const f = await delivery(screenshot(images), images);
  f.fault.readBack = (files) => (change ? files.map((file) => ({ ...file, ...change })) : []);
  expect(await f.deliver()).toBe(1);
  expect(f.files).toHaveLength(1);
  expect(f.deferred).toEqual([{ failureStage: "verification" }]);
  expect(f.acked).toEqual([]);
  f.fault.readBack = (files) => files;
  expect(await f.deliver()).toBe(0);
  expect(f.acked).toMatchObject([{ ticketKey: "XENIN-1" }]);
});

it("resumes a partial upload without duplicating the ticket or first file", async () => {
  const images = [await image(32, 24).png().toBuffer(), await image(24, 32).png().toBuffer()];
  const report = screenshot(images);
  const f = await delivery(report, images);
  f.fault.failUpload = "attachment-1.png";
  expect(await f.deliver()).toBe(1);
  expect(f.acked).toEqual([]);
  expect(f.deferred).toEqual([{ failureStage: "attachment_transfer" }]);
  expect(f.files.map((file) => file.name)).toEqual(["attachment-0.png"]);
  // A pre-rollout ticket uses the queue ID and still lists both sanitized files.
  const ticket = f.tickets.get(report.payload.requestId)!;
  ticket.description = ticket.description.replace(report.payload.requestId, report.reportId);
  expect(ticket.description).toContain("attachment-1.png");
  f.fault.failUpload = "";
  expect(await f.deliver()).toBe(0);
  expect(f.tickets.size).toBe(1);
  expect(f.files.map((file) => file.name)).toEqual(["attachment-0.png", "attachment-1.png"]);
  expect(f.acked).toMatchObject([
    {
      ticketKey: "XENIN-1",
      verification: {
        ticketId: "tid-1",
        attachments: [{ name: "attachment-0.png" }, { name: "attachment-1.png" }],
      },
    },
  ]);
});

it("surfaces TestFlight cleanup failures on /deliveryz", async () => {
  const relayUrl = await server(async (_, res) => {
    res.end(
      JSON.stringify({
        oldestPendingCreatedAt: 1800000000000,
        lastSuccessfulDeliveryAt: 1800000000000,
        failureStage: "apple_cleanup",
        testflight: { pendingFetch: 0, failedFetch: 0, pendingCleanup: 1, failedCleanup: 1 },
      }),
    );
  });
  const token = "synthetic-deliveryz-token";
  const origin = localOrigin(
    await serveHealth(0, () => true, {
      multiSource: true,
      token,
      sources: [{ source: { name: "xenon", relayUrl, operatorToken }, failureStage: null }],
    }),
  );
  const res = await fetch(origin + "/deliveryz", { headers: { authorization: "Bearer " + token } });
  expect(res.status).toBe(503);
  expect(await res.json()).toMatchObject({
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
