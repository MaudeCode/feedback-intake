import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { bearerVerifier } from "./bearer.ts";
import type { SourceConfig } from "./config.ts";
import { downloadJson, request, type SourceMonitor } from "./deliver.ts";
import { isReportFailureStage } from "./delivery-status.ts";

type HealthMonitor = {
  multiSource: boolean;
  token: string;
  sources: SourceMonitor[];
};

type TestFlightQueueSummary = {
  pendingFetch: number;
  failedFetch: number;
  pendingCleanup: number;
  failedCleanup: number;
};

type SourceDeliveryStatus = {
  status: "idle" | "pending" | "degraded";
  oldestPendingAgeMs: number | null;
  lastSuccessfulDeliveryAt: number | null;
  failureStage: SourceMonitor["failureStage"];
  testflight?: TestFlightQueueSummary;
};

function queueStatusUrl(source: Pick<SourceConfig, "relayUrl" | "appId">): string {
  const suffix = source.appId ? `?appId=${encodeURIComponent(source.appId)}` : "";
  return `${source.relayUrl}/v1/feedback/queue-status${suffix}`;
}

function isNullableTimestamp(value: unknown): value is number | null {
  return value === null || (typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
}

function parseTestFlightQueueSummary(value: unknown): TestFlightQueueSummary | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const entry = value as Record<string, unknown>;
  const isCount = (n: unknown): n is number =>
    typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
  if (
    !isCount(entry.pendingFetch) ||
    !isCount(entry.failedFetch) ||
    !isCount(entry.pendingCleanup) ||
    !isCount(entry.failedCleanup)
  ) {
    return undefined;
  }
  return {
    pendingFetch: entry.pendingFetch,
    failedFetch: entry.failedFetch,
    pendingCleanup: entry.pendingCleanup,
    failedCleanup: entry.failedCleanup,
  };
}

async function sourceDeliveryStatus(monitor: SourceMonitor): Promise<SourceDeliveryStatus> {
  const { source } = monitor;
  try {
    const response = await request(queueStatusUrl(source), source.operatorToken, undefined, 5_000);
    const {
      oldestPendingCreatedAt,
      lastSuccessfulDeliveryAt,
      failureStage: recordedFailure,
      testflight: rawTestFlight,
    } = (await downloadJson(response, 4_096)) as Record<string, unknown>;
    if (
      !isNullableTimestamp(oldestPendingCreatedAt) ||
      !isNullableTimestamp(lastSuccessfulDeliveryAt) ||
      (recordedFailure !== null && !isReportFailureStage(recordedFailure))
    ) {
      throw new Error();
    }
    const testflight = parseTestFlightQueueSummary(rawTestFlight);

    const oldestPendingAgeMs =
      oldestPendingCreatedAt === null ? null : Math.max(0, Date.now() - oldestPendingCreatedAt);
    const failureStage =
      monitor.failureStage === "queue_read"
        ? "queue_read"
        : (recordedFailure ?? (oldestPendingAgeMs === null ? null : monitor.failureStage));
    return {
      status: failureStage ? "degraded" : oldestPendingAgeMs === null ? "idle" : "pending",
      oldestPendingAgeMs,
      lastSuccessfulDeliveryAt,
      failureStage,
      ...(testflight ? { testflight } : {}),
    };
  } catch {
    return {
      status: "degraded",
      oldestPendingAgeMs: null,
      lastSuccessfulDeliveryAt: null,
      failureStage: "queue_read",
    };
  }
}

async function aggregateDeliveryStatus(monitor: HealthMonitor) {
  if (!monitor.multiSource) {
    return await sourceDeliveryStatus(monitor.sources[0]!);
  }
  const entries = await Promise.all(
    monitor.sources.map(
      async (entry) => [entry.source.name, await sourceDeliveryStatus(entry)] as const,
    ),
  );
  const sources = Object.fromEntries(entries);
  const values = entries.map(([, value]) => value);
  const degraded = values.find((value) => value.status === "degraded");
  const pending = values.find((value) => value.status === "pending");
  const oldestAges = values
    .map((value) => value.oldestPendingAgeMs)
    .filter((age): age is number => age !== null);
  const deliveredTimes = values
    .map((value) => value.lastSuccessfulDeliveryAt)
    .filter((timestamp): timestamp is number => timestamp !== null);
  return {
    status: degraded ? ("degraded" as const) : pending ? ("pending" as const) : ("idle" as const),
    oldestPendingAgeMs: oldestAges.length ? Math.max(...oldestAges) : null,
    lastSuccessfulDeliveryAt: deliveredTimes.length ? Math.max(...deliveredTimes) : null,
    failureStage: degraded?.failureStage ?? null,
    sources,
  };
}

const deliveryStatusCacheMs = 5_000;

export function closeServer(http: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    http.close((error) => (error ? reject(error) : resolve()));
    http.closeAllConnections();
  });
}

export function serveHealth(
  port: number,
  healthy: () => boolean,
  monitor?: HealthMonitor,
): Promise<Server> {
  const verifyOperator = monitor && bearerVerifier(monitor.token);
  let lastStatus: ReturnType<typeof aggregateDeliveryStatus> | undefined;
  let reuseUntil = 0;
  const handle = async (request: IncomingMessage, response: ServerResponse) => {
    if (request.method === "GET" && request.url === "/healthz") {
      const ok = healthy();
      response
        .writeHead(ok ? 200 : 503, { "content-type": "text/plain" })
        .end(ok ? "ok" : "unavailable");
      return;
    }
    if (request.method === "GET" && request.url === "/deliveryz" && monitor) {
      if (!verifyOperator?.(request.headers.authorization)) {
        return void response.writeHead(401, { "www-authenticate": "Bearer" }).end();
      }
      if (!lastStatus || performance.now() >= reuseUntil) {
        reuseUntil = Infinity;
        lastStatus = aggregateDeliveryStatus(monitor).finally(() => {
          reuseUntil = performance.now() + deliveryStatusCacheMs;
        });
      }
      const status = await lastStatus;
      response
        .writeHead(status.status === "degraded" ? 503 : 200, {
          "content-type": "application/json",
          "cache-control": "no-store",
        })
        .end(JSON.stringify(status));
      return;
    }
    response.writeHead(404).end();
  };
  const server = createServer(
    { requestTimeout: 15_000, maxHeaderSize: 8_192 },
    (request, response) => {
      void handle(request, response).catch(() => {
        if (response.destroyed || response.writableEnded) return;
        try {
          if (!response.headersSent) response.writeHead(500);
          response.end();
        } catch {
          response.destroy();
        }
      });
    },
  );
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "0.0.0.0", () => resolve(server));
  });
}
