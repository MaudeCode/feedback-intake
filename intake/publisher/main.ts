import { readFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { authorize, coalesce, triggerPaths } from "./service.ts";
import { boundedJSON, publish, type Config } from "./worker.ts";
import type { Evidence } from "./milestones.ts";

type Service = Config & { evidence: string; githubSecret: string; kanvilSecret: string };
export async function loadConfig(): Promise<Service> {
  const file = process.env.PUBLISHER_CONFIG;
  if (!file) throw new Error("Missing input");
  const bytes = await readFile(file);
  if (bytes.length > 16 * 1024) throw new Error("Invalid input");
  const c: Service = JSON.parse(bytes.toString("utf8"));
  const url = new URL(c.evidence);
  if (
    !(url.protocol === "https:" || (url.protocol === "http:" && url.hostname === "127.0.0.1")) ||
    !(c.githubSecret?.length >= 32) ||
    !(c.kanvilSecret?.length >= 32)
  )
    throw new Error("Invalid configuration");
  return c;
}

export function createPublisher(config: Service) {
  const evidenceURL = new URL(config.evidence);
  const secrets = { github: config.githubSecret, kanvil: config.kanvilSecret };

  const stats = { success: 0, failure: 0, failures: 0 };
  let retry: NodeJS.Timeout | undefined;
  let attempt = 0;

  // GitHub never redelivers on its own, so the service schedules its own reruns.
  const later = () => {
    retry = setTimeout(
      () => void reconcile().catch(() => {}),
      Math.min(60_000 * 2 ** attempt++, 3_600_000),
    );
  };
  const reconcile = coalesce(async () => {
    clearTimeout(retry);
    try {
      const response = await fetch(evidenceURL, {
        method: "POST",
        redirect: "error",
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
      if (awaiting) later();
      else attempt = 0;
    } catch (error) {
      stats.failure = Date.now();
      stats.failures++;
      later();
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

  // GitHub allows a delivery up to 25 MiB.
  const limit = 25 * 1024 * 1024;
  async function handle(req: IncomingMessage, res: ServerResponse) {
    if (req.method === "GET" && (req.url === "/healthz" || req.url === "/metrics"))
      return res
        .writeHead(200, { "content-type": "text/plain" })
        .end(req.url === "/metrics" ? metrics() : "ok");
    if (req.method !== "POST" || !req.url || !Object.values(triggerPaths).includes(req.url))
      return res.writeHead(404).end();
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > limit) return res.writeHead(413).end();
      chunks.push(chunk);
    }
    const decision = authorize(req.url, req.headers, Buffer.concat(chunks), secrets);
    if (decision === "deny") return res.writeHead(401).end();
    // Accept before the run: GitHub abandons a delivery after ten seconds.
    if (decision === "run") void reconcile().catch(() => {});
    res.writeHead(202).end();
  }
  const server = createServer((req, res) => {
    // An interrupted delivery fails only its own request.
    handle(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(400);
      res.end();
    });
  });
  return { server, reconcile };
}

if (import.meta.main) {
  let config: Service;
  try {
    config = await loadConfig();
  } catch {
    console.error("Feedback publisher configuration invalid");
    process.exit(1);
  }
  const { server, reconcile } = createPublisher(config);
  server.listen(Number(process.env.PORT ?? 8080));
  void reconcile().catch(() => {});
}
