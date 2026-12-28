import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout } from "node:timers/promises";
import { openQueue } from "./queue.ts";
import { peerServer } from "./peer.ts";

function configuration(dir: string) {
  const routes = new Map<string, string>();
  const keys = new Set<string>();
  const peers: Buffer[] = [];
  for (const name of readdirSync(dir)) {
    const secret = readFileSync(join(dir, name), "utf8").trimEnd();
    const peer = name === "peer-a" || name === "peer-b";
    if (keys.has(secret) || !/^[!-~]{16,256}$/.test(secret) || (peer && secret.length < 32))
      throw new Error("invalid gateway credential");
    keys.add(secret);
    if (peer) peers.push(Buffer.from("Bearer " + secret));
    else if (name === "github" || /^apple-[0-9]+$/.test(name))
      routes.set("/webhooks/" + name.replace("-", "/"), secret);
    else throw new Error("invalid source");
  }
  if (peers.length !== 2 || !routes.size) throw new Error("missing configuration");
  return { routes, peers };
}

export function gateway(dir: string, queue: ReturnType<typeof openQueue>) {
  const { routes, peers } = configuration(dir);
  const peer = peerServer(peers, queue);
  let retiring = false;
  async function handle(req: IncomingMessage) {
    const route = req.url ?? "";
    if (req.method === "GET" && route === "/healthz") {
      queue.probe();
      return !retiring && peer.server.listening ? 200 : 503;
    }
    const secret = routes.get(route);
    if (req.method !== "POST" || !secret || req.headers.upgrade) return 404;
    const github = route === "/webhooks/github";
    const limit = github ? 1024 * 1024 : 64 * 1024;
    if (Number(req.headers["content-length"]) > limit) return 413;
    if (
      req.headers["content-encoding"] ||
      !/^application\/json(?:\s*;|$)/i.test(req.headers["content-type"] ?? "")
    )
      return 415;
    const signature = github ? "x-hub-signature-256" : "x-apple-signature";
    const headers: Record<string, string> = {};
    for (const field of [signature, ...(github ? ["x-github-event", "x-github-delivery"] : [])]) {
      const values = req.headersDistinct[field];
      if (values?.length !== 1 || !/^[A-Za-z0-9_=-]{1,128}$/.test(values[0])) return 400;
      headers[field] = values[0];
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > limit) return 413;
      chunks.push(chunk);
    }
    const body = Buffer.concat(chunks, size);
    const expected = Buffer.from(
      (github ? "sha256=" : "hmacsha256=") +
        createHmac("sha256", secret).update(body).digest("hex"),
    );
    const given = Buffer.from(headers[signature]);
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return 401;
    try {
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
    } catch {
      return 400;
    }
    const digest = createHash("sha256").update(body).digest("hex");
    const id = createHash("sha256")
      .update(route + "\0" + (github ? headers["x-github-delivery"] : digest))
      .digest("hex");
    return queue.accept(
      { id, route, provider: github ? "github" : "apple", headers, body: body.toString("base64") },
      digest,
    );
  }
  const server = createServer({ requestTimeout: 10000, maxHeaderSize: 8192 }, (req, res) => {
    void handle(req)
      .catch(() => 503)
      .then((status) => {
        if (status >= 400) res.setHeader("connection", "close");
        res.writeHead(status, { "cache-control": "no-store" }).end();
      });
  });
  server.maxConnections = 32;
  return {
    server,
    peer,
    retire: () => {
      retiring = true;
    },
  };
}

async function main() {
  process.umask(0o077);
  const db = new DatabaseSync("/data/gateway.sqlite", { timeout: 3000 });
  const queue = openQueue(db, Date.now, 10000);
  const [command, id] = process.argv.slice(2);
  if (command) {
    if (command === "failures") for (const row of queue.failures()) console.log(row.id);
    else if (command !== "replay" || !id || !queue.replay(id)) process.exitCode = 1;
    db.close();
    return;
  }
  const app = gateway("/config", queue);
  app.peer.server.listen(8081, "0.0.0.0");
  app.server.listen(8080, "0.0.0.0");
  process.once("SIGTERM", async () => {
    app.retire();
    await setTimeout(2000);
    app.peer.server.close();
    app.peer.disconnect();
    app.server.close(() => db.close());
  });
}

if (import.meta.main) {
  const fail = () => {
    console.error("Gateway unavailable");
    process.exit(2);
  };
  process.on("uncaughtException", fail);
  process.on("unhandledRejection", fail);
  void main().catch(fail);
}
