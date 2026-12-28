import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { setTimeout } from "node:timers/promises";
import { openQueue } from "./queue.ts";
import { operation } from "./live.ts";
import { app as publicApp } from "./changelog.ts";
import { peerServer } from "./peer.ts";

function configuration(dir: string) {
  const routes = new Map<string, string>();
  const keys = new Set<string>();
  const peers: Buffer[] = [];
  for (const name of readdirSync(dir).sort()) {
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

async function readBody(req: IncomingMessage, limit: number) {
  if (Number(req.headers["content-length"]) > limit) return;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    size += chunk.length;
    if (size > limit) return;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

export function gateway(dir: string, queue: ReturnType<typeof openQueue>) {
  const { routes, peers } = configuration(dir);
  const peer = peerServer(peers, queue);
  let retiring = false;
  async function handle(req: IncomingMessage, res: ServerResponse) {
    const route = req.url ?? "";
    if (
      req.headers.upgrade !== undefined ||
      /(?:^|,)\s*upgrade\s*(?:,|$)/i.test(req.headers.connection ?? "")
    )
      return 404;
    if (req.method === "GET" && route === "/livez")
      return !retiring && peer.live.healthy() ? 200 : 503;
    if (req.method === "GET" && route === "/changelog/v1/" + publicApp) {
      const current = queue.changelog();
      if (!current) return 503;
      const tags = req.headers["if-none-match"];
      const match =
        tags === "*" ||
        tags?.split(",").some((tag) => tag.trim().replace(/^W\//, "") === current.etag);
      res
        .writeHead(match ? 304 : 200, {
          "content-type": "application/json",
          "cache-control": "public, no-cache",
          etag: current.etag,
        })
        .end(match ? undefined : current.body);
      return;
    }
    const target = operation(req.method, route);
    if (target) {
      if (req.headers["content-encoding"]) return 415;
      const headers: Record<string, string> = {};
      for (const name of ["authorization", "content-type"]) {
        const values = req.headersDistinct[name];
        if (!values) continue;
        if (values.length !== 1) return 400;
        headers[name] = values[0];
      }
      if (Buffer.byteLength(JSON.stringify(headers)) > 16384) return 431;
      const body = await readBody(req, req.method === "GET" ? 0 : 1024 * 1024);
      if (!body) return 413;
      if (retiring || res.destroyed) return 503;
      const controller = new AbortController();
      res.once("close", () => controller.abort());
      const reply = await peer.live.request(
        { ...target, headers, body: body.toString("base64") },
        controller.signal,
      );
      if (!reply) return 503;
      res.writeHead(reply.status, reply.headers).end(reply.body);
      return;
    }
    if (req.method === "GET" && route === "/healthz") {
      queue.probe();
      return !retiring && peer.server.listening ? 200 : 503;
    }
    const secret = routes.get(route);
    if (req.method !== "POST" || !secret) return 404;
    const github = route === "/webhooks/github";
    const limit = github ? 1024 * 1024 : 64 * 1024;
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
    const body = await readBody(req, limit);
    if (!body) return 413;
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
  const server = createServer({ requestTimeout: 10000, maxHeaderSize: 16384 }, (req, res) => {
    void handle(req, res)
      .catch(() => 503)
      .then((status) => {
        if (status === undefined || res.destroyed) return;
        if (status === 503) res.setHeader("retry-after", "1");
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
