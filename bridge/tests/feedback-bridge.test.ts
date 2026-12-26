import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { afterEach, describe, expect, it, onTestFinished, vi } from "vitest";

import { deliverSource, readConfig, serveHealth, watch } from "../bridge.ts";
import { download, request } from "../deliver.ts";
import { closeServer } from "../health.ts";
import { localOrigin, readJson, server } from "./httpServer.ts";
import { sanitizerToken, useSanitizer } from "./sanitizerProcess.ts";

const bridge = fileURLToPath(new URL("../bridge.ts", import.meta.url));
const operatorToken = "synthetic-operator-secret";
const operatorTokenTwo = "synthetic-operator-secret-two";
const intakeKey = "synthetic-intake-secret";
const intakeKeyTwo = "synthetic-intake-secret-two";
const deliveryzToken = "synthetic-deliveryz-secret";
const sanitizer = useSanitizer();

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
    const child = spawn(process.execPath, [bridge], { env });
    onTestFinished(() => {
      if (child.exitCode === null) child.kill();
    });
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
      const input = (await readJson(request)) as { ticketKey: string };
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
      const input = (await readJson(request)) as { ticketKey: string };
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
      const input = (await readJson(request)) as Record<string, unknown>;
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
      const input = (await readJson(request)) as {
        name: string;
        contentType: string;
        data: string;
      };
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
    const source = {
      name: "xenon",
      relayUrl: "https://intake.example",
      operatorToken,
      kanvilProjectId: "p1",
      kanvilIntakeKey: intakeKey,
    };
    const base = {
      KANVIL_URL: "http://kanvil.local",
      SANITIZER_URL: "http://sanitizer.local",
      SANITIZER_TOKEN: sanitizerToken,
    };
    const reject = (env: NodeJS.ProcessEnv, reason: string) => {
      err.mockClear();
      expect(readConfig(env)).toBe(2);
      expect(err.mock.calls).toEqual([["Feedback bridge: " + reason]]);
      for (const secret of [operatorToken, intakeKey, intakeKeyTwo, sanitizerToken])
        expect(JSON.stringify(err.mock.calls)).not.toContain(secret);
    };
    reject({}, "missing KANVIL_URL");
    reject(
      {
        ...base,
        BRIDGE_SOURCES: JSON.stringify([
          source,
          { ...source, kanvilProjectId: "p2", kanvilIntakeKey: intakeKeyTwo },
        ]),
      },
      "invalid BRIDGE_SOURCES[1].name",
    );
    reject(
      { ...base, HEALTH_PORT: "8080", BRIDGE_SOURCES: JSON.stringify([source]) },
      "missing DELIVERYZ_TOKEN",
    );
    const single = {
      KANVIL_URL: "http://kanvil.local/",
      SANITIZER_URL: "http://sanitizer.local/",
      SANITIZER_TOKEN: sanitizerToken,
      RELAY_URL: "https://relay.example/",
      FEEDBACK_OPERATOR_TOKEN: operatorToken,
      KANVIL_PROJECT_ID: "p1",
      KANVIL_INTAKE_KEY: intakeKey,
      FEEDBACK_APP_ID: "xenon",
    };
    reject({ ...single, HEALTH_PORT: "8080" }, "missing DELIVERYZ_TOKEN");
    expect(
      readConfig({ ...single, HEALTH_PORT: "8080", DELIVERYZ_TOKEN: deliveryzToken }),
    ).toMatchObject({ deliveryzToken });
    const valid = readConfig(single);
    expect(typeof valid).toBe("object");
    if (typeof valid === "object") {
      expect(valid.multiSource).toBe(false);
      expect(valid.deliveryzToken).toBeUndefined();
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

  it("retries idle queues every 120 seconds and stops on subscription failure", async () => {
    vi.useFakeTimers();
    const stop = new AbortController();
    const run = vi.fn(async () => {});
    const unsubscribe = vi.fn();
    let fail!: () => void;
    const exit = watch(
      (_, onError) => {
        fail = onError;
        return unsubscribe;
      },
      run,
      stop.signal,
    );
    try {
      await vi.advanceTimersByTimeAsync(119999);
      expect(run).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(run).toHaveBeenCalledTimes(1);
      fail();
      expect(await exit).toBe(1);
      expect(unsubscribe).toHaveBeenCalledOnce();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      stop.abort();
    }
  });

  it("stops a pre-aborted watch before the first poll", async () => {
    vi.useFakeTimers();
    const run = vi.fn(async () => {});
    const exit = watch(
      (onIds) => {
        onIds(["poll"]);
        return () => {};
      },
      run,
      AbortSignal.abort(),
    );
    expect(await Promise.race([exit, "still watching"])).toBe(0);
    expect(run).not.toHaveBeenCalled();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("returns 500 when the readiness check throws", async () => {
    const http = await serveHealth(0, () => {
      throw new Error("internal readiness failure");
    });
    const origin = localOrigin(http);
    const request = once(http, "request");
    const result = fetch(origin + "/healthz").catch(() => null);
    const [, response] = await request;
    expect(response.statusCode).toBe(500);
    const reply = await result;
    expect(reply?.status).toBe(500);
    expect(await reply?.text()).toBe("");
  });

  it("closes an active keep-alive probe without waiting for its remaining body", async () => {
    const http = await serveHealth(0, () => true);
    const origin = localOrigin(http);
    const request = once(http, "request");
    const client = httpRequest(origin + "/healthz", {
      headers: { connection: "keep-alive", "content-length": 1 },
    });
    try {
      client.flushHeaders();
      const [[incoming], [reply]] = await Promise.all([request, once(client, "response")]);
      expect(reply.statusCode).toBe(200);
      expect(incoming.socket.destroyed).toBe(false);
      const closed = closeServer(http);
      expect(incoming.socket.destroyed).toBe(true);
      await closed;
    } finally {
      client.destroy();
    }
  });

  it("reflects current readiness on /healthz", async () => {
    let ready = false;
    const http = await serveHealth(0, () => ready);
    const origin = localOrigin(http);
    expect(
      (await fetch(origin + "/healthz", { headers: { "x-padding": "x".repeat(8192) } })).status,
    ).toBe(431);
    expect(http.requestTimeout).toBe(15_000);
    const health = async () => {
      const r = await fetch(origin + "/healthz");
      return [r.status, await r.text()];
    };
    expect(await health()).toEqual([503, "unavailable"]);
    ready = true;
    expect(await health()).toEqual([200, "ok"]);
  });

  it("rechecks /deliveryz at five seconds and reports unreadable queues", async () => {
    vi.useFakeTimers({ toFake: ["performance"] });
    let reads = 0;
    const relayUrl = await server(async (_, res) => {
      if (++reads === 1)
        res.end(
          JSON.stringify({
            oldestPendingCreatedAt: null,
            lastSuccessfulDeliveryAt: null,
            failureStage: null,
          }),
        );
      else res.writeHead(502).end();
    });
    const origin = localOrigin(
      await serveHealth(0, () => true, {
        multiSource: false,
        token: deliveryzToken,
        sources: [{ source: { name: "one", relayUrl, operatorToken }, failureStage: null }],
      }),
    );
    const status = async () => {
      const r = await fetch(origin + "/deliveryz", {
        headers: { authorization: "Bearer " + deliveryzToken },
      });
      return { code: r.status, body: await r.json() };
    };
    const initial = await status();
    expect(initial).toMatchObject({ code: 200, body: { status: "idle" } });
    vi.advanceTimersByTime(4999);
    expect(await status()).toEqual(initial);
    expect(reads).toBe(1);
    vi.advanceTimersByTime(1);
    expect(await status()).toMatchObject({
      code: 503,
      body: { status: "degraded", failureStage: "queue_read" },
    });
    expect(reads).toBe(2);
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
    expect(
      (
        await fetch(`${origin}/deliveryz`, {
          headers: { authorization: `Bearer ${deliveryzToken} extra` },
        })
      ).status,
    ).toBe(401);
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

it("delivers ordinary reports with a reason for each dropped attachment", async () => {
  const item = report();
  const clip = Buffer.from("LONG synthetic clip");
  const file = {
    contentType: "video/mp4",
    bytes: clip.length,
    sha256: createHash("sha256").update(clip).digest("hex"),
  };
  item.attachments = [
    { ...file, index: 0, status: "missing" },
    { ...file, index: 1, status: "refused", reason: "quota" },
    { ...file, index: 2, status: "stored", sha256: "0".repeat(64) },
    { ...file, index: 3, status: "stored" },
  ];
  const base = "/v1/feedback/" + item.reportId;
  const acked: unknown[] = [];
  let description: unknown;
  const url = await server(async (req, res) => {
    const path = new URL(req.url!, "http://fixture").pathname;
    if (path === "/v1/feedback/pending") res.end(JSON.stringify({ reports: [item] }));
    else if (path === base + "/attachments/2" || path === base + "/attachments/3") res.end(clip);
    else if (path === "/api/v1/projects/inbox/tickets") {
      description = (await readJson(req)).description;
      res.end(JSON.stringify({ id: "ticket", key: "IN-1" }));
    } else if (path === base + "/ack") {
      acked.push(await readJson(req));
      res.end(JSON.stringify({ status: "delivered" }));
    } else res.writeHead(404).end();
  });
  expect(
    await deliverSource(
      { kanvilUrl: url, sanitizerUrl: sanitizer.url, sanitizerToken },
      {
        name: "one",
        relayUrl: url,
        operatorToken,
        kanvilProjectId: "inbox",
        kanvilIntakeKey: intakeKey,
      },
    ),
  ).toBe(0);
  expect(acked).toEqual([{ ticketKey: "IN-1" }]);
  expect(description).toContain(
    [
      "## Attachments",
      "",
      "| Index | Result |",
      "| --- | --- |",
      "| 0 | dropped: missing |",
      "| 1 | dropped: refused (quota) |",
      "| 2 | dropped: failed validation |",
      "| 3 | dropped: too long |",
    ].join("\n"),
  );
});

it.each(["pending", "ticket"])("withholds acknowledgement for oversized %s JSON", async (stage) => {
  const item = report();
  const events: unknown[] = [];
  let oversize = true;
  const url = await server(async (req, res) => {
    const path = new URL(req.url!, "http://fixture").pathname;
    if (path === "/v1/feedback/pending") {
      if (oversize && stage === "pending") res.write(" ".repeat(4 * 1024 * 1024));
      res.end(JSON.stringify({ reports: [item] }));
    } else if (path === "/api/v1/projects/inbox/tickets") {
      await readJson(req);
      if (oversize && stage === "ticket") res.write(" ".repeat(1024 * 1024));
      res.end(JSON.stringify({ id: "ticket", key: "IN-1" }));
    } else {
      events.push([path, await readJson(req)]);
      res.end("{}");
    }
  });
  const deliver = () =>
    deliverSource(
      { kanvilUrl: url, sanitizerUrl: sanitizer.url, sanitizerToken },
      {
        name: "one",
        relayUrl: url,
        operatorToken,
        kanvilProjectId: "inbox",
        kanvilIntakeKey: intakeKey,
      },
    );
  const base = "/v1/feedback/" + item.reportId;
  expect(await deliver()).toBe(1);
  expect(events).toEqual(
    stage === "pending" ? [] : [[base + "/defer", { failureStage: "ticket_creation" }]],
  );
  oversize = false;
  expect(await deliver()).toBe(0);
  expect(events.at(-1)).toEqual([base + "/ack", { ticketKey: "IN-1" }]);
});

it("sends only the selected buffer view without copying its bytes", async () => {
  const original = Buffer.alloc(9, "~payload~");
  const input = original.subarray(1, -1);
  const transport = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response());
  onTestFinished(() => transport.mockRestore());
  await request("https://sanitizer.invalid", sanitizerToken, input);
  const body = transport.mock.calls[0][1]?.body as Uint8Array;
  expect(Buffer.from(body).toString()).toBe("payload");
  expect(body.buffer).toBe(input.buffer);
  expect(body.byteOffset).toBe(input.byteOffset);
});

it("joins the original download chunks in one allocation", async () => {
  const chunks = [new Uint8Array([1, 2]), new Uint8Array([3])];
  const response = new Response(
    new ReadableStream({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(chunk);
        controller.close();
      },
    }),
  );
  const concat = vi.spyOn(Buffer, "concat");
  onTestFinished(() => concat.mockRestore());
  expect(await download(response, 3)).toEqual(Buffer.from([1, 2, 3]));
  const [parts, length] = concat.mock.calls[0];
  expect(parts[0]).toBe(chunks[0]);
  expect(parts[1]).toBe(chunks[1]);
  expect(length).toBe(3);
});

const config = {
  kanvilUrl: "https://tickets.invalid",
  sanitizerUrl: "https://sanitizer.invalid",
  sanitizerToken,
};
const source = {
  name: "one",
  relayUrl: "https://relay.invalid",
  operatorToken,
  kanvilProjectId: "inbox",
  kanvilIntakeKey: intakeKey,
};

it.each([
  { refusals: 1, firstResult: 0, firstAction: "ack" },
  { refusals: 4, firstResult: 1, firstAction: "defer" },
])(
  "serializes concurrent sources across $refusals busy responses and releases the queue",
  async ({ refusals, firstResult, firstAction }) => {
    vi.useFakeTimers();
    const input = Buffer.from("clip");
    const items = [report(), report()];
    for (const item of items) {
      item.attachments.push({
        index: 0,
        contentType: "video/mp4",
        status: "stored",
        bytes: input.length,
        sha256: createHash("sha256").update(input).digest("hex"),
      });
    }
    const events: string[] = [];
    let busy = false;
    let attempts = 0;
    const transport = vi.spyOn(globalThis, "fetch").mockImplementation(async (url, init) => {
      const { pathname, searchParams } = new URL(String(url));
      if (pathname.endsWith("/pending"))
        return Response.json({ reports: [items[Number(searchParams.get("appId"))]] });
      if (pathname.endsWith("/attachments/0")) return new Response(input);
      if (pathname === "/v1/sanitize") {
        if (busy) {
          events.push("collision");
          return new Response(null, { status: 503 });
        }
        busy = true;
        const bytes = await new Response(init?.body).text();
        busy = false;
        if (bytes !== "clip") return new Response(null, { status: 400 });
        if (++attempts <= refusals) return new Response(null, { status: 503 });
        return Response.json({ dropped: "too long" });
      }
      if (pathname.endsWith("/tickets")) return Response.json({ key: "IN-1" });
      events.push(pathname);
      return Response.json({});
    });
    try {
      const results = Promise.all(
        items.map((_, index) =>
          deliverSource(config, { ...source, name: String(index), appId: String(index) }),
        ),
      );
      await vi.runAllTimersAsync();
      expect(await results).toEqual([firstResult, 0]);
      expect(events.sort()).toEqual(
        items
          .map(
            (item, index) => "/v1/feedback/" + item.reportId + "/" + (index ? "ack" : firstAction),
          )
          .sort(),
      );
      expect(attempts).toBe(firstResult ? 5 : 3);
    } finally {
      transport.mockRestore();
      vi.useRealTimers();
    }
  },
);

it("drains a full poll or one-shot page and stops after a partial page", async () => {
  const pending = Array.from({ length: 51 }, () => report());
  const acked: string[] = [];
  let reads = 0;
  const transport = vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
    const { pathname, searchParams } = new URL(String(url));
    if (pathname.endsWith("/pending")) {
      reads++;
      return Response.json({ reports: pending.splice(0, Number(searchParams.get("limit"))) });
    }
    if (pathname.endsWith("/tickets")) return Response.json({ key: "IN-1" });
    acked.push(pathname);
    return Response.json({ status: "delivered" });
  });
  onTestFinished(() => transport.mockRestore());
  const expected = pending.map((item) => "/v1/feedback/" + item.reportId + "/ack");
  expect(await deliverSource(config, source)).toBe(0);
  expect(acked).toHaveLength(51);
  expect(acked).toEqual(expected);
  expect(reads).toBe(2);
});
