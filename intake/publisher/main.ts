import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { authorize, coalesce, deliveryLimit, triggerPaths } from "./service.ts";
import { boundedJSON, publish, type Config } from "./worker.ts";
import type { Evidence } from "./milestones.ts";

type Service = Config & { evidence: string; githubSecret: string; kanvilSecret: string };
export async function loadConfig() {
  const file = process.env.PUBLISHER_CONFIG;
  if (!file) throw new Error("Missing input");
  const bytes = await readFile(file);
  if (bytes.length > 16 * 1024) throw new Error("Invalid input");
  const c: Service = JSON.parse(bytes.toString("utf8"));
  const url = new URL(c.evidence);
  const port = process.env.PORT ?? "8080";
  if (
    !(url.protocol === "https:" || (url.protocol === "http:" && url.hostname === "127.0.0.1")) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !/^[1-9]\d{0,4}$/u.test(port) ||
    Number(port) > 65535 ||
    !(c.githubSecret?.length >= 32) ||
    !(c.kanvilSecret?.length >= 32)
  )
    throw new Error("Invalid configuration");
  return { ...c, port: Number(port) };
}

export function createPublisher(config: Service) {
  const evidenceURL = new URL(config.evidence);
  const secrets = { github: config.githubSecret, kanvil: config.kanvilSecret };

  const stats = { success: 0, failure: 0, failures: 0 };
  let retry: NodeJS.Timeout | undefined;
  let attempt = 0;

  // GitHub never redelivers on its own, so the service schedules its own reruns.
  const later = (delay: number) => {
    retry = setTimeout(() => void reconcile().catch(() => {}), delay);
  };
  const reconcile = coalesce(async () => {
    clearTimeout(retry);
    try {
      const response = await fetch(evidenceURL, {
        method: "POST",
        redirect: "error",
        credentials: "omit",
        cache: "no-store",
        signal: AbortSignal.timeout(300_000),
      });
      if (response.status !== 200) {
        await response.body?.cancel();
        throw new Error("Evidence unavailable");
      }
      const { awaiting } = await publish(
        config,
        await boundedJSON<Evidence>(response, 8 * 1024 * 1024),
      );
      stats.success = Date.now();
      // A new follow waits for the bridge's inbox acknowledgement, which sends no trigger.
      attempt = 0;
      if (awaiting) later(60_000);
    } catch (error) {
      stats.failure = Date.now();
      stats.failures++;
      later(Math.min(60_000 * 2 ** attempt++, 3_600_000));
      console.error("Feedback reconciliation failed");
      throw error;
    }
  });

  const metrics = () =>
    [
      "# TYPE feedback_publisher_last_success_timestamp_seconds gauge",
      "feedback_publisher_last_success_timestamp_seconds " + stats.success / 1000,
      "# TYPE feedback_publisher_last_failure_timestamp_seconds gauge",
      "feedback_publisher_last_failure_timestamp_seconds " + stats.failure / 1000,
      "# TYPE feedback_publisher_failures_total counter",
      "feedback_publisher_failures_total " + stats.failures,
      "",
    ].join("\n");

  let inFlight = 0;
  async function handle(req: IncomingMessage, res: ServerResponse) {
    if (req.method === "GET" && (req.url === "/healthz" || req.url === "/metrics"))
      return res
        .writeHead(200, { "content-type": "text/plain" })
        .end(req.url === "/metrics" ? metrics() : "ok");
    const refuse = (status: number) =>
      res.writeHead(status, { connection: "close" }).end(() => req.destroy());
    if (req.method !== "POST" || !req.url || !Object.values(triggerPaths).includes(req.url))
      return refuse(404);
    if (Number(req.headers["content-length"]) > deliveryLimit) return refuse(413);
    if (inFlight >= 16) return refuse(503);

    async function* body() {
      if (req.headers.expect) res.writeContinue();
      // Flush the rejection before destroying an oversized, unfinished upload.
      yield* req.iterator({ destroyOnReturn: false });
    }
    inFlight++;
    try {
      const decision = await authorize(req.url, req.headers, body(), secrets);
      if (decision === "oversized") return refuse(413);
      if (decision === "deny") return refuse(401);
      // Accept before the run: GitHub abandons a delivery after ten seconds.
      if (decision === "run") void reconcile().catch(() => {});
      res.writeHead(202).end();
    } finally {
      inFlight--;
    }
  }
  function serve(req: IncomingMessage, res: ServerResponse) {
    // An interrupted delivery fails only its own request.
    handle(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(400, { connection: "close" });
      res.end();
    });
  }
  const server = createServer(
    { requestTimeout: 30_000, headersTimeout: 10_000, maxHeaderSize: 8192 },
    serve,
  );
  server.on("checkContinue", serve);
  return { server, reconcile };
}

if (import.meta.main) {
  let config: Awaited<ReturnType<typeof loadConfig>>;
  try {
    config = await loadConfig();
  } catch {
    console.error("Feedback publisher configuration invalid");
    process.exit(1);
  }
  const { server, reconcile } = createPublisher(config);
  server.listen(config.port);
  void reconcile().catch(() => {});
}
