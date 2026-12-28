import { fork } from "node:child_process";
import { createHmac } from "node:crypto";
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
    async worker(token: string) {
      const client = connect(token);
      await once(client, "open");
      return async (cmd: object) => {
        const reply = once(client, "message");
        client.send(JSON.stringify(cmd));
        return JSON.parse((await reply)[0].data);
      };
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
