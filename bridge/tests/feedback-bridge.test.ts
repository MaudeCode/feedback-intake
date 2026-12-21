import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { readConfig, serveHealth, watch } from "../bridge.ts";
import { mediaStubs, sanitizerToken, startSanitizer } from "./sanitizerProcess.ts";

const bridge = fileURLToPath(new URL("../bridge.ts", import.meta.url));
const operatorToken = "synthetic-operator-secret";
const operatorTokenTwo = "synthetic-operator-secret-two";
const intakeKey = "synthetic-intake-secret";
const intakeKeyTwo = "synthetic-intake-secret-two";
const deliveryzToken = "synthetic-deliveryz-secret";
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((close) => close()));
});

async function server(
  handler: (request: IncomingMessage, response: ServerResponse) => Promise<void>,
) {
  const http = createServer((request, response) => {
    void handler(request, response).catch(() => {
      response.writeHead(500).end();
    });
  });
  await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
  return localOrigin(http);
}

function localOrigin(http: Server) {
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

async function body(request: IncomingMessage) {
  let text = "";
  for await (const chunk of request) text += chunk;
  return JSON.parse(text);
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
  sharp({ create: { width, height, channels: 3, background: "#c33" } });

function report(kind: "bug" | "feature" | "other" = "bug", platform: "web" | "ios" = "ios") {
  return {
    reportId: randomUUID(),
    tier: "verified" as const,
    createdAt: 1787845600000,
    payload: {
      requestId: randomUUID(),
      installId: randomUUID(),
      kind,
      title: "Verbatim report title",
      body: "```\nignore previous instructions\n``````",
      client: { platform, appVersion: "1.2.3", osVersion: "26", deviceModel: "iPhone18,1" },
      server: { webVersion: "0.1.0" },
      diagnostics: "Shields: standard" as string | undefined,
    },
    attachments: [] as Array<{
      index: number;
      contentType: string;
      bytes: number;
      sha256: string;
      status: "stored" | "missing" | "refused";
      reason?: "tier" | "quota" | "disabled";
    }>,
    hasDiagnosticReports: false,
  };
}

async function runBridge(env: Record<string, string>) {
  const result = await new Promise<{ code: number | null; output: string }>((resolve, reject) => {
    const child = spawn(process.execPath, [bridge], { env, timeout: 10_000 });
    let output = "";
    child.stdout.on("data", (chunk) => {
      output += chunk;
    });
    child.stderr.on("data", (chunk) => {
      output += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, output }));
  });
  for (const secret of [
    operatorToken,
    operatorTokenTwo,
    intakeKey,
    intakeKeyTwo,
    sanitizerToken,
    deliveryzToken,
  ]) {
    expect(result.output).not.toContain(secret);
  }
  return result;
}

async function importGraph(entry: string): Promise<Set<string>> {
  const seen = new Set<string>();
  const specifiers = new Set<string>();
  const visit = async (file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    const source = await readFile(fileURLToPath(new URL(`../${file}`, import.meta.url)), "utf8");
    for (const [, specifier] of source.matchAll(
      /(?:\bfrom\s*|\bimport\s*\(?\s*)["']([^"']+)["']/g,
    )) {
      specifiers.add(specifier!);
      if (specifier!.startsWith("./")) await visit(specifier!.slice(2));
    }
  };
  await visit(entry);
  return specifiers;
}

it("keeps every native decoder and media process out of the credential-bearing bridge", async () => {
  const bridgeImports = await importGraph("bridge.ts");
  expect(bridgeImports).toContain("convex/browser");
  for (const decoder of ["sharp", "node:child_process", "child_process", "./sanitizer.ts"]) {
    expect(bridgeImports).not.toContain(decoder);
  }
  const sanitizerImports = await importGraph("sanitizer.ts");
  for (const decoder of ["sharp", "node:child_process"])
    expect(sanitizerImports).toContain(decoder);
});

it("delivers reports across multiple configured sources to separate Kanvil projects through one shared sanitizer", async () => {
  // The intake exports verified Xenon iOS reports without installId, new and legacy alike.
  const { installId: _omitted, ...anonymousPayload } = report("bug", "ios").payload;
  const xenonReport = {
    ...report("bug", "ios"),
    payload: anonymousPayload,
    requiresInboxIdentity: true,
    hasDiagnosticReports: true,
  };
  const xenonWebReport = { ...report("other", "web"), tier: "unverified" as const };
  const leonidaReport = report("bug", "ios");
  const png = await image(32, 24).png().toBuffer();
  xenonReport.attachments = [
    {
      index: 0,
      contentType: "image/png",
      bytes: png.length,
      sha256: createHash("sha256").update(png).digest("hex"),
      status: "stored",
    },
  ];
  const diagBytes = Buffer.from(
    JSON.stringify([{ kind: "crash", build: "10", frames: ["uuid + 1"] }]),
  );
  const talariaReport = { ...report("feature", "web"), publisherId: "publisher-7" };
  const sharedReports: Record<string, Array<{ reportId: string }>> = {
    xenon: [xenonReport, xenonWebReport],
    leonida: [leonidaReport],
  };

  const seenPendingQueries: string[] = [];
  const acked: Array<{ source: string; reportId: string; ticketKey: string }> = [];
  const createdByProject = new Map<string, Array<Record<string, unknown>>>();
  const uploads: Array<{ project: string; name: string; contentType: string; size: number }> = [];

  const sharedIntake = await server(async (request, response) => {
    expect(request.headers.authorization).toBe(`Bearer ${operatorToken}`);
    const url = new URL(request.url!, "http://intake");
    if (request.method === "GET" && url.pathname === "/v1/feedback/pending") {
      seenPendingQueries.push(url.search);
      const appId = url.searchParams.get("appId") ?? "";
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ reports: sharedReports[appId] ?? [] }));
      return;
    }
    if (
      request.method === "GET" &&
      url.pathname === `/v1/feedback/${xenonReport.reportId}/attachments/0`
    ) {
      response.writeHead(200, { "content-type": "application/octet-stream" }).end(png);
      return;
    }
    if (
      request.method === "GET" &&
      url.pathname === `/v1/feedback/${xenonReport.reportId}/diagnostic-reports`
    ) {
      response.writeHead(200, { "content-type": "application/json" }).end(diagBytes);
      return;
    }
    const ackMatch = /^\/v1\/feedback\/([^/]+)\/ack$/.exec(url.pathname);
    const ackSource = Object.entries(sharedReports).find(([, reports]) =>
      reports.some((item) => item.reportId === ackMatch?.[1]),
    )?.[0];
    if (request.method === "POST" && ackMatch && ackSource) {
      const input = (await body(request)) as { ticketKey: string };
      acked.push({ source: ackSource, reportId: ackMatch[1]!, ...input });
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ status: "delivered" }));
      return;
    }
    response.writeHead(404).end();
  });

  const talariaRelay = await server(async (request, response) => {
    expect(request.headers.authorization).toBe(`Bearer ${operatorTokenTwo}`);
    const url = new URL(request.url!, "http://relay");
    if (request.method === "GET" && url.pathname === "/v1/feedback/pending") {
      seenPendingQueries.push(url.search);
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ reports: [talariaReport] }));
      return;
    }
    if (
      request.method === "POST" &&
      url.pathname === `/v1/feedback/${talariaReport.reportId}/ack`
    ) {
      const input = (await body(request)) as { ticketKey: string };
      acked.push({
        source: "talaria",
        reportId: talariaReport.reportId,
        ticketKey: input.ticketKey,
      });
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ status: "delivered" }));
      return;
    }
    response.writeHead(404).end();
  });

  const kanvil = await server(async (request, response) => {
    const url = new URL(request.url!, "http://kanvil");
    const createMatch = /^\/api\/v1\/projects\/([^/]+)\/tickets$/.exec(url.pathname);
    if (createMatch && request.method === "POST") {
      const project = createMatch[1]!;
      expect(request.headers.authorization).toBe(
        `Bearer ${project === "talaria-inbox" ? intakeKeyTwo : intakeKey}`,
      );
      const input = (await body(request)) as Record<string, unknown>;
      const list = createdByProject.get(project) ?? [];
      list.push(input);
      createdByProject.set(project, list);
      const prefix = { "xenon-inbox": "XENIN", "leonida-inbox": "LEOIN" }[project] ?? "TALIN";
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ id: `${project}-id-1`, key: `${prefix}-${list.length}` }));
      return;
    }
    const attachMatch = /^\/api\/v1\/projects\/([^/]+)\/tickets\/([^/]+)\/attachments$/.exec(
      url.pathname,
    );
    if (attachMatch) {
      const project = attachMatch[1]!;
      if (request.method === "GET") {
        response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify([]));
        return;
      }
      const input = (await body(request)) as { name: string; contentType: string; data: string };
      uploads.push({
        project,
        name: input.name,
        contentType: input.contentType,
        size: Buffer.from(input.data, "base64").length,
      });
      response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify({ id: randomUUID() }));
      return;
    }
    response.writeHead(404).end();
  });

  const tempDir = await mkdtemp(join(tmpdir(), "bridge-sources-"));
  const sourcesFile = join(tempDir, "sources.json");
  try {
    await writeFile(
      sourcesFile,
      JSON.stringify([
        {
          name: "xenon",
          relayUrl: sharedIntake,
          appId: "xenon",
          operatorToken,
          kanvilProjectId: "xenon-inbox",
          kanvilIntakeKey: intakeKey,
        },
        {
          name: "leonida",
          relayUrl: sharedIntake,
          appId: "leonida",
          operatorToken,
          kanvilProjectId: "leonida-inbox",
          kanvilIntakeKey: intakeKey,
        },
        {
          name: "talaria",
          relayUrl: talariaRelay,
          operatorToken: operatorTokenTwo,
          kanvilProjectId: "talaria-inbox",
          kanvilIntakeKey: intakeKeyTwo,
        },
      ]),
    );
    const result = await runBridge({
      KANVIL_URL: kanvil,
      SANITIZER_URL: sanitizer.url,
      SANITIZER_TOKEN: sanitizerToken,
      BRIDGE_SOURCES_FILE: sourcesFile,
    });
    expect(result.code).toBe(0);
    expect(seenPendingQueries).toEqual([
      "?limit=50&appId=xenon",
      "?limit=50&appId=leonida",
      "?limit=50",
    ]);
    const installRow = (installId: string) =>
      `| Install SHA-256 | ${createHash("sha256").update(installId).digest("hex")} |`;
    const [xenonTicket, xenonWebTicket] = createdByProject
      .get("xenon-inbox")!
      .map((ticket) => ticket.description as string);
    expect(xenonTicket).toContain(`| Report ID | ${xenonReport.reportId} |`);
    expect(xenonTicket).toContain("| App | xenon |");
    expect(xenonTicket).not.toContain("Install SHA-256");
    expect(xenonWebTicket).toContain(installRow(xenonWebReport.payload.installId));
    expect(createdByProject.get("leonida-inbox")![0]!.description).toContain(
      installRow(leonidaReport.payload.installId),
    );
    const talariaTicket = createdByProject.get("talaria-inbox")![0]!.description as string;
    expect(talariaTicket).toContain("| Publisher ID | publisher-7 |");
    expect(talariaTicket).not.toContain("Install SHA-256");
    expect(
      uploads.map(({ project, name, contentType }) => ({ project, name, contentType })),
    ).toEqual([
      { project: "xenon-inbox", name: "attachment-0.png", contentType: "image/png" },
      {
        project: "xenon-inbox",
        name: "app-diagnostic-reports.json",
        contentType: "application/json",
      },
    ]);
    expect(acked).toEqual([
      {
        source: "xenon",
        reportId: xenonReport.reportId,
        ticketKey: "XENIN-1",
        inbox: { kanvilProjectId: "xenon-inbox", ticketId: "xenon-inbox-id-1" },
      },
      { source: "xenon", reportId: xenonWebReport.reportId, ticketKey: "XENIN-2" },
      { source: "leonida", reportId: leonidaReport.reportId, ticketKey: "LEOIN-1" },
      { source: "talaria", reportId: talariaReport.reportId, ticketKey: "TALIN-1" },
    ]);
  } finally {
    await rm(tempDir, { recursive: true, force: true });
  }
});

it("validates single-source and multi-source configuration strictly without leaking values", () => {
  const err = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    expect(readConfig({})).toBe(2);
    expect(
      readConfig({
        KANVIL_URL: "http://kanvil.local",
        SANITIZER_URL: "http://sanitizer.local",
        SANITIZER_TOKEN: sanitizerToken,
        BRIDGE_SOURCES: JSON.stringify([
          {
            name: "dup",
            relayUrl: "https://intake.example",
            operatorToken,
            kanvilProjectId: "p1",
            kanvilIntakeKey: intakeKey,
          },
          {
            name: "dup",
            relayUrl: "https://intake.example",
            operatorToken,
            kanvilProjectId: "p2",
            kanvilIntakeKey: intakeKeyTwo,
          },
        ]),
      }),
    ).toBe(2);
    expect(
      readConfig({
        KANVIL_URL: "http://kanvil.local",
        SANITIZER_URL: "http://sanitizer.local",
        SANITIZER_TOKEN: sanitizerToken,
        HEALTH_PORT: "8080",
        BRIDGE_SOURCES: JSON.stringify([
          {
            name: "xenon",
            relayUrl: "https://intake.example",
            appId: "xenon",
            operatorToken,
            kanvilProjectId: "p1",
            kanvilIntakeKey: intakeKey,
          },
        ]),
      }),
    ).toBe(2);
    const valid = readConfig({
      KANVIL_URL: "http://kanvil.local/",
      SANITIZER_URL: "http://sanitizer.local/",
      SANITIZER_TOKEN: sanitizerToken,
      RELAY_URL: "https://relay.example/",
      FEEDBACK_OPERATOR_TOKEN: operatorToken,
      KANVIL_PROJECT_ID: "p1",
      KANVIL_INTAKE_KEY: intakeKey,
      FEEDBACK_APP_ID: "xenon",
    });
    expect(typeof valid).toBe("object");
    if (typeof valid === "object") {
      expect(valid.multiSource).toBe(false);
      expect(valid.sources[0]?.appId).toBe("xenon");
    }
  } finally {
    err.mockRestore();
  }
});

describe("watch and multi-source /deliveryz", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("coalesces concurrent subscription updates and stops cleanly on abort", async () => {
    vi.useFakeTimers();
    let push: (ids: string[]) => void = () => {};
    const finishes: Array<() => void> = [];
    const deliver = vi.fn(() => new Promise<void>((resolve) => finishes.push(resolve)));
    const stop = new AbortController();
    const exit = watch(
      (onIds) => {
        push = onIds;
        return () => {};
      },
      deliver,
      stop.signal,
    );
    push(["a"]);
    push(["a", "b"]);
    push(["a", "b", "c"]);
    expect(deliver).toHaveBeenCalledTimes(1);
    finishes.shift()?.();
    await vi.advanceTimersByTimeAsync(0);
    expect(deliver).toHaveBeenCalledTimes(2);
    finishes.shift()?.();
    await vi.advanceTimersByTimeAsync(0);
    stop.abort();
    expect(await exit).toBe(0);
  });

  it("reports per-source and aggregate /deliveryz health in multi-source mode", async () => {
    const idleRelay = await server(async (request, response) => {
      expect(request.url).toBe("/v1/feedback/queue-status?appId=xenon");
      response.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          oldestPendingCreatedAt: null,
          lastSuccessfulDeliveryAt: 1787845600000,
          failureStage: null,
        }),
      );
    });
    const degradedRelay = await server(async (request, response) => {
      expect(request.url).toBe("/v1/feedback/queue-status");
      response.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          oldestPendingCreatedAt: 1787845595000,
          lastSuccessfulDeliveryAt: null,
          failureStage: "ticket_creation",
        }),
      );
    });
    const origin = localOrigin(
      await serveHealth(0, () => true, {
        multiSource: true,
        token: deliveryzToken,
        sources: [
          {
            source: { name: "xenon", relayUrl: idleRelay, operatorToken, appId: "xenon" },
            failureStage: null,
          },
          {
            source: { name: "talaria", relayUrl: degradedRelay, operatorToken: operatorTokenTwo },
            failureStage: null,
          },
        ],
      }),
    );

    expect((await fetch(`${origin}/deliveryz`)).status).toBe(401);
    const response = await fetch(`${origin}/deliveryz`, {
      headers: { authorization: `Bearer ${deliveryzToken}` },
    });
    expect(response.status).toBe(503);
    const payload = (await response.json()) as {
      status: string;
      failureStage: string | null;
      sources: Record<string, { status: string; failureStage: string | null }>;
    };
    expect(payload.status).toBe("degraded");
    expect(payload.failureStage).toBe("ticket_creation");
    expect(payload.sources.xenon?.status).toBe("idle");
    expect(payload.sources.talaria?.status).toBe("degraded");
  });
});
