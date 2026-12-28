import { fork } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, expect, test } from "vitest";
import type { Delivery } from "../gateway/queue.ts";

const [github, apple]: { secret: string; delivery: Delivery }[] = JSON.parse(
  readFileSync(join(import.meta.dirname, "../gateway/v1.json"), "utf8"),
);
const tokens = ["a".repeat(32), "b".repeat(32)];
const next = { v: 1, type: "next" };
const receipt = ({ id, lease }: { id: string; lease: string }, type = "ack") => ({
  v: 1,
  type,
  id,
  lease,
});
let root: string;
const stops = new Set<() => Promise<void>>();

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "gateway-"));
  mkdirSync(join(root, "config"));
  for (const [name, value] of Object.entries({
    github: github.secret,
    "apple-42": apple.secret,
    "peer-a": tokens[0],
    "peer-b": tokens[1],
  }))
    writeFileSync(join(root, "config", name), value);
});
afterEach(async () => {
  await Promise.all([...stops].map((stop) => stop()));
  rmSync(root, { recursive: true, force: true });
});

async function start() {
  const child = fork(join(import.meta.dirname, "gateway-process.ts"), [root], {
    execArgv: [],
    env: {},
    detached: true,
  });
  const exited = once(child, "exit");
  async function stop() {
    if (child.exitCode === null && child.signalCode === null) process.kill(-child.pid!, "SIGKILL");
    await exited;
    stops.delete(stop);
  }
  stops.add(stop);
  const [{ port, ws }] = await once(child, "message");
  const url = "http://127.0.0.1:" + port;
  const connect = (token: string) =>
    new WebSocket("ws://127.0.0.1:" + ws + "/v1/pipeline", {
      headers: { authorization: "Bearer " + token },
    });
  return {
    url,
    stop,
    exited,
    connect,
    async control(cmd: string | number) {
      const response = once(child, "message");
      child.send(cmd);
      return (await response)[0];
    },
    async send({ route, headers, body }: Delivery, method = "POST") {
      const res = await fetch(url + route, {
        method,
        headers: { "content-type": "application/json", ...headers },
        body: Buffer.from(body, "base64"),
      });
      await res.arrayBuffer();
      return res.status;
    },
    async socket(token: string) {
      const client = connect(token);
      await once(client, "open");
      const ask = async (cmd: object) => {
        const reply = once(client, "message");
        client.send(JSON.stringify(cmd));
        return JSON.parse((await reply)[0].data);
      };
      return { client, ask };
    },
    async worker(token: string) {
      return (await this.socket(token)).ask;
    },
    async live(token = tokens[0]) {
      const { client, ask } = await this.socket(token);
      const ready = await ask({ v: 1, type: "live" });
      expect(ready.type).toBe("ready");
      return { client, ask, ready };
    },
  };
}

test("only configured, bounded, signed originals reach authenticated workers", async () => {
  const a = await start();
  const event = apple.delivery;
  for (const route of [event.route + "?x", event.route + "/", "/webhooks/apple/43", "/v1/signal"])
    expect(await a.send({ ...event, route })).toBe(404);
  expect(await a.send(event, "PUT")).toBe(404);
  expect(await a.send({ ...event, body: Buffer.alloc(65537).toString("base64") })).toBe(413);
  for (const item of [event, github.delivery])
    expect(await a.send({ ...item, body: "e30=" })).toBe(401);
  await once(a.connect("x".repeat(32)), "error");
  const worker = await a.worker(tokens[1]);
  expect(await worker(next)).toEqual({ ...next, type: "empty" });
  expect(await a.send(event)).toBe(202);
  expect(await worker(next)).toEqual({ ...event, lease: expect.any(String) });
});

test("simultaneous deliveries share one claim and an acknowledgement erases only the payload", async () => {
  const a = await start(),
    b = await start();
  const event = github.delivery;
  expect(await Promise.all([a.send(event), b.send(event)])).toEqual([202, 202]);
  const left = await a.worker(tokens[0]),
    right = await b.worker(tokens[1]);
  const claims = await Promise.all([left(next), right(next)]);
  const index = claims.findIndex((c) => c.type === "delivery");
  expect(claims[index]).toEqual({ ...event, lease: expect.any(String) });
  expect(claims[1 - index].type).toBe("empty");
  expect((await [left, right][index](receipt(claims[index]))).type).toBe("ok");
  expect(await b.send(event)).toBe(202);
  expect((await right(next)).type).toBe("empty");
  const db = new DatabaseSync(join(root, "queue"), { readOnly: true });
  try {
    expect(db.prepare("SELECT id,payload FROM deliveries").all()).toEqual([
      { id: event.id, payload: null },
    ]);
  } finally {
    db.close();
  }
});

test("queued work survives restart and lost acknowledgements cannot clear a reclaimed lease", async () => {
  const a = await start();
  expect(await a.send(apple.delivery)).toBe(202);
  await a.stop();
  const b = await start(),
    c = await start();
  const first = await b.worker(tokens[0]),
    second = await c.worker(tokens[0]);
  const old = await first(next);
  expect(old.id).toBe(apple.delivery.id);
  await c.control(30999);
  expect((await second(next)).type).toBe("empty");
  await c.control(31000);
  const reclaimed = await second(next);
  expect(reclaimed.id).toBe(old.id);
  expect((await first(receipt(old))).type).toBe("stale");
  await c.stop();
  await b.control(63000);
  const live = await first(next);
  expect(live.id).toBe(old.id);
  expect((await first(receipt(live))).type).toBe("ok");
});

test("exhausted deliveries survive backoff and can be replayed from the other copy", async () => {
  const a = await start(),
    b = await start();
  expect(await a.send(github.delivery)).toBe(202);
  const worker = await b.worker(tokens[0]);
  let time = 0;
  for (let n = 0; n < 8; n++) {
    const item = await worker(next);
    expect(item.id).toBe(github.delivery.id);
    expect((await worker(receipt(item, "retry"))).type).toBe("ok");
    time += 1000 * 2 ** n;
    await b.control(time - 1);
    expect((await worker(next)).type).toBe("empty");
    await b.control(time);
  }
  expect((await worker(next)).type).toBe("empty");
  expect(await a.control("failed")).toEqual([{ id: github.delivery.id }]);
  expect(await a.control(github.delivery.id)).toBe(true);
  expect(await worker(next)).toEqual({ ...github.delivery, lease: expect.any(String) });
});

test("a crash between insert and commit gives no receipt and leaves the other copy ready for retry", async () => {
  const a = await start(),
    b = await start();
  await a.control("crash");
  await expect(a.send(apple.delivery)).rejects.toThrow("fetch failed");
  expect((await a.exited)[0]).toBe(86);
  const worker = await b.worker(tokens[1]);
  expect((await worker(next)).type).toBe("empty");
  expect(await b.send(apple.delivery)).toBe(202);
  expect((await worker(next)).id).toBe(apple.delivery.id);
});

test("a full SQLite file and shared capacity refuse new work without evicting queued data", async () => {
  const a = await start(),
    b = await start();
  expect(await b.send(apple.delivery)).toBe(202);
  await a.control("full");
  const body = Buffer.from(JSON.stringify({ value: "x".repeat(16000) }));
  const large = {
    ...github.delivery,
    body: body.toString("base64"),
    headers: {
      ...github.delivery.headers,
      "x-hub-signature-256":
        "sha256=" + createHmac("sha256", github.secret).update(body).digest("hex"),
    },
  };
  expect(await a.send(large)).toBe(503);
  const worker = await b.worker(tokens[1]);
  const pending = await worker(next);
  expect(pending.id).toBe(apple.delivery.id);
  expect(await b.send(large)).toBe(202);
  expect(await b.send(github.delivery)).toBe(409);
  const other = {
    ...github.delivery,
    headers: { ...github.delivery.headers, "x-github-delivery": "other" },
  };
  expect(await b.send(other)).toBe(503);
  expect(await a.send(apple.delivery)).toBe(202);
  expect((await worker(receipt(pending))).type).toBe("ok");
  expect(await b.send(other)).toBe(202);
});

const feed = JSON.parse(readFileSync(join(import.meta.dirname, "../gateway/public.json"), "utf8"));
const changelog = "/changelog/v1/xenon";
const builds = "/api/builds/v1/";
const auth = { authorization: "Bearer synthetic-runner", "content-type": "application/json" };
function publication(revision: number, data = feed) {
  const bytes = Buffer.from(JSON.stringify(data));
  const etag = '"' + createHash("sha256").update(bytes).digest("hex").slice(0, 32) + '"';
  return { v: 1, type: "publish", app: "xenon", revision, etag, body: bytes.toString("base64") };
}
function reply(id: string, text: string, status = 200) {
  return JSON.stringify({
    v: 1,
    type: "response",
    id,
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
    body: Buffer.from(text).toString("base64"),
  });
}

test("live builds preserve only allowed requests and responses while signed work drains", async () => {
  const a = await start();
  const base = a.url + builds;
  expect(await a.send(github.delivery)).toBe(202);
  const worker = await a.worker(tokens[1]);
  const lease = await worker(next);
  expect(lease.id).toBe(github.delivery.id);
  expect((await fetch(base + "snapshot")).status).toBe(503);
  const { client } = await a.live();
  for (const path of [
    "preview/",
    "preview?sha=abc",
    "preview?sha=" + "a".repeat(40) + "&x",
    "notes?sha=" + "a".repeat(40),
    "%73napshot",
    "notes//history",
    "receipt",
    "../../metrics",
  ]) {
    expect((await fetch(base + path)).status, path).toBe(404);
  }
  expect((await fetch(base + "snapshot", { method: "POST" })).status).toBe(404);
  const sha = "1".repeat(40);
  const ids = new Set<string>();
  for (const [method, path, op] of [
    ["GET", "preview?sha=" + sha, "preview"],
    ["GET", "preview", "preview"],
    ["GET", "snapshot", "snapshot"],
    ["GET", "notes", "notes"],
    ["GET", "notes/history", "notes/history"],
    ["POST", "notes", "writeNotes"],
    ["POST", "reserve", "reserve"],
    ["POST", "receipt", "receipt"],
  ]) {
    const body = method === "POST" ? '{"input":"é"}\n' : undefined;
    const incoming = once(client, "message");
    const result = fetch(base + path, { method, headers: { ...auth, cookie: "private" }, body });
    const cmd = JSON.parse((await incoming)[0].data);
    expect(cmd).toEqual({
      v: 1,
      type: "request",
      id: expect.any(String),
      op,
      headers: auth,
      body: Buffer.from(body ?? "").toString("base64"),
      ...(path.includes("?") ? { sha } : {}),
    });
    expect(ids.has(cmd.id)).toBe(false);
    ids.add(cmd.id);
    const text = JSON.stringify({ op, data: "é".repeat(26000) });
    client.send(reply(cmd.id, text, 409));
    const res = await result;
    expect([
      res.status,
      res.headers.get("cache-control"),
      res.headers.get("content-type"),
      await res.text(),
    ]).toEqual([409, "no-store", "application/json", text]);
  }
  expect((await worker(receipt(lease))).type).toBe("ok");
  expect((await worker(next)).type).toBe("empty");
});

test("live builds never replay a write with a lost response or accept another socket's reply", async () => {
  const a = await start();
  const url = a.url + builds + "reserve";
  const post = () => fetch(url, { method: "POST", headers: auth, body: "{}" });
  expect((await post()).status).toBe(503);
  const first = await a.live();
  const other = await a.live(tokens[1]);
  const arrived = once(first.client, "message");
  const pending = post();
  const lost = JSON.parse((await arrived)[0].data);
  const retry = once(other.client, "message");
  first.client.close();
  expect((await pending).status).toBe(503);
  const current = post();
  const cmd = JSON.parse((await retry)[0].data);
  expect(cmd.id).not.toBe(lost.id);
  other.client.send(reply(lost.id, "{}"));
  other.client.send(reply(cmd.id, '{"saved":true}'));
  expect(await (await current).json()).toEqual({ saved: true });
  const db = new DatabaseSync(join(root, "queue"), { readOnly: true });
  try {
    expect(db.prepare("SELECT * FROM deliveries").all()).toEqual([]);
  } finally {
    db.close();
  }
});

test("public changelog serves only the last complete publication across copies and offline restart", async () => {
  const a = await start(),
    b = await start();
  expect((await fetch(a.url + changelog)).status).toBe(503);
  for (const suffix of ["/events", "?x", "/", "-private"])
    expect((await fetch(a.url + changelog + suffix)).status).toBe(404);
  await once(b.connect("invalid"), "error");
  const left = await a.live(),
    right = await b.live(tokens[1]);
  expect(left.ready.revision).toBe(0);
  const seed = publication(2);
  expect((await left.ask(seed)).type).toBe("published");
  const read = await fetch(b.url + changelog);
  expect([read.status, read.headers.get("etag"), await read.text()]).toEqual([
    200,
    seed.etag,
    JSON.stringify(feed),
  ]);
  const changed = structuredClone(feed);
  changed.versions[0].active = false;
  expect((await right.ask(publication(3, changed))).type).toBe("published");
  expect((await left.ask(seed)).type).toBe("stale");
  expect((await left.ask(publication(3))).type).toBe("stale");
  const version = feed.versions[0];
  for (const bad of [
    { ...seed, revision: 4, etag: '"bad"' },
    { ...seed, revision: 4, app: "other" },
    publication(4, { error: "private" }),
    publication(4, { schema: 1, versions: [] }),
    ...[
      { ...version, history: [] },
      { ...version, version: "2.0.0" },
      { ...version, notes: [] },
      { ...version, sourceId: "private" },
      { ...version, history: [{ ...version.history[0], channel: "internal" }] },
      { ...version, notes: [{ ...version.notes[0], testing: "private" }] },
    ].map((row) => publication(4, { schema: 1, versions: [row] })),
  ])
    expect((await left.ask(bad)).type).toBe("invalid");
  await Promise.all([a.stop(), b.stop()]);
  const c = await start();
  const offline = await fetch(c.url + changelog);
  expect(offline.headers.get("cache-control")).toBe("public, no-cache");
  expect(await offline.json()).toEqual(changed);
  const etag = publication(3, changed).etag;
  expect(
    (await fetch(c.url + changelog, { headers: { "if-none-match": '"old", W/' + etag } })).status,
  ).toBe(304);
  expect((await c.live()).ready).toMatchObject({ revision: 3, etag });
});

test("build deadlines and response limits fail closed without stranding the next caller", async () => {
  const a = await start();
  const url = a.url + builds + "snapshot";
  await a.control("clock");
  expect((await fetch(url)).status).toBe(503);
  for (const failure of ["timeout", "oversize", "redirect"]) {
    const { client } = await a.live();
    const request = once(client, "message");
    const result = fetch(url);
    const { id } = JSON.parse((await request)[0].data);
    if (failure === "timeout") await a.control("expire");
    else if (failure === "oversize") client.send(reply(id, "x".repeat(1024 * 1024 + 1)));
    else client.send(reply(id, "{}", 302));
    expect((await result).status).toBe(503);
  }
  const { client } = await a.live();
  const request = once(client, "message");
  const result = fetch(url);
  const { id } = JSON.parse((await request)[0].data);
  client.send(reply(id, '{"error":"Unauthorized"}', 401));
  expect((await result).status).toBe(401);
});

test("live builds bypass a saturated peer and bind concurrent replies to their issuing sockets", async () => {
  const a = await start();
  const url = a.url + builds + "snapshot";
  expect((await fetch(url)).status).toBe(503);
  const first = await a.live();
  const held = [];
  for (let i = 0; i < 8; i++) {
    const next = once(first.client, "message");
    const result = fetch(url);
    const { id } = JSON.parse((await next)[0].data);
    held.push({ id, result });
  }
  expect((await fetch(a.url + "/livez")).status).toBe(503);
  const other = await a.live(tokens[1]);
  const next = once(other.client, "message");
  const result = fetch(url);
  const { id } = JSON.parse((await next)[0].data);
  other.client.send(reply(held[0].id, "{}"));
  other.client.send(reply(id, "{}", 403));
  expect((await result).status).toBe(403);
  for (const item of held.reverse()) {
    first.client.send(reply(item.id, JSON.stringify(item.id)));
    expect(await (await item.result).json()).toBe(item.id);
  }
  expect((await fetch(a.url + "/livez")).status).toBe(200);
});

test("private health scopes retained failures and replays the observed generation only once", async () => {
  const a = await start(),
    b = await start();
  const { id } = apple.delivery;
  expect(await a.send(apple.delivery)).toBe(202);
  const worker = await b.worker(tokens[1]);
  let time = 0;
  for (let n = 0; n < 8; n++) {
    const item = await worker(next);
    expect((await worker(receipt(item, "retry"))).type).toBe("ok");
    time += 1000 * 2 ** n;
    await b.control(time);
  }
  const { client, ask } = await b.socket(tokens[0]);
  const scope = { repository: "org/app", appId: "42" };
  const health = { v: 1, type: "health", scope, after: null };
  const observed = await Promise.race([
    ask(health),
    once(client, "close").then(() => "disconnected"),
  ]);
  expect(observed).toEqual({
    v: 1,
    type: "health",
    peers: ["peer-b"],
    depth: 1,
    oldest: 0,
    retrying: 0,
    failed: 1,
    lastSuccess: null,
    pressure: false,
    failures: [{ id, generation: 0, source: "apple:42", reason: "refused" }],
    more: false,
  });
  const other = await a.worker(tokens[1]);
  const wrong = { repository: "org/other", appId: null };
  expect(await other({ ...health, scope: wrong })).toMatchObject({
    depth: 0,
    failed: 0,
    oldest: null,
    failures: [],
  });
  const replay = { v: 1, type: "replay", scope, id, generation: 0 };
  expect((await other({ ...replay, scope: wrong })).type).toBe("stale");
  const results = await Promise.all([ask(replay), other(replay)]);
  expect(results.map((r) => r.type).sort()).toEqual(["queued", "stale"]);
  const item = await worker(next);
  expect(item).toEqual({ ...apple.delivery, lease: expect.any(String) });
  expect((await worker(receipt(item))).type).toBe("ok");
  expect(await other(health)).toMatchObject({ depth: 0, lastSuccess: time });
});
