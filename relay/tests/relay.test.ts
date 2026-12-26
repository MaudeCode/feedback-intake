import { once } from "node:events";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { afterEach, expect, test } from "vitest";
import { createRelay, type Route } from "../relay.ts";

const token = "ab".repeat(32);
const replacement = "cd".repeat(32);
const owner = "12".repeat(32);
const other = "34".repeat(32);
const scope = { app: "one", environment: "sandbox" };
// At depth 0 the one bucket is "", which every receipt falls in.
const follow = { ...scope, prefixes: [""] };
const registration = { ...follow, token };
const key = Buffer.alloc(32, 1);
const signalKey = Buffer.alloc(32, 2);
const start = 1_800_000_000_000;
const minute = 60_000;
const cleanup: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanup.length) await cleanup.pop()!();
});

async function fixture(enabled = true) {
  const directory = mkdtempSync(join(tmpdir(), "wake-"));
  const path = join(directory, "state");
  let now = start;
  const deliveries: string[] = [];
  const results: (Awaited<ReturnType<Route["send"]>> | (() => ReturnType<Route["send"]>))[] = [];
  const route = (topic: string, environment: Route["environment"]): Route => ({
    topic,
    environment,
    async send(device, expiration) {
      deliveries.push([topic, environment, device, expiration].join("/"));
      const result = results.shift();
      return typeof result === "function" ? result() : (result ?? "sent");
    },
  });
  const apps = [
    {
      id: "one",
      signalKey,
      routes: [route("example.one", "sandbox"), route("example.one", "production")],
    },
    { id: "two", signalKey: Buffer.alloc(32, 3), routes: [route("example.two", "production")] },
  ];
  function open() {
    return createRelay({ apps, key, path, enabled, now: () => now });
  }
  let relay = open();
  async function listen() {
    relay.server.listen(0, "127.0.0.1");
    await once(relay.server, "listening");
  }
  async function close() {
    await new Promise<void>((resolve) => relay.server.close(() => resolve()));
  }
  cleanup.push(async () => {
    await close();
    rmSync(directory, { recursive: true, force: true });
  });
  await listen();
  const url = () => "http://127.0.0.1:" + (relay.server.address() as AddressInfo).port;
  async function post(action: string, body: unknown, credential = owner) {
    const response = await fetch(url() + "/v1/" + action, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " + credential },
      body: JSON.stringify(body),
    });
    expect(await response.text()).toBe("");
    return response.status;
  }
  const signal = (generation: number, app = "one", secret = signalKey, prefixes = [""]) =>
    post(
      "signal",
      { app, generation, prefixes },
      createHmac("sha256", secret)
        .update(["v2", app, generation, ...prefixes].join("\n"))
        .digest("hex"),
    );
  const bucketSignal = (generation: number, prefixes: string[]) =>
    signal(generation, "one", signalKey, prefixes);
  return {
    bucketSignal,
    secondWriter() {
      const second = open();
      second.server.close();
    },
    post,
    signal,
    deliveries,
    results,
    path,
    url,
    async restart(next = enabled, between?: (path: string) => void) {
      await close();
      between?.(path);
      enabled = next;
      relay = open();
      await listen();
    },
    async tick(minutes = 0) {
      now += minutes * minute;
      await relay.tick();
    },
  };
}

test("refresh accepts a maximum-size token and prefix list during capability rotation", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  const prefixes = Array.from({ length: 16 }, (_, i) => i.toString(2).padStart(24, "0"));
  const body = { ...scope, token: "cd".repeat(256), prefixes, nextCapability: other };
  expect(await f.post("refresh", body)).toBe(204);
  expect(await f.post("unsubscribe", scope, other)).toBe(204);
});

test("only the device capability can replace a subscription or revoke it", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("register", registration, other)).toBe(403);
  expect(await f.post("refresh", { ...follow, token: replacement }, other)).toBe(403);
  expect(await f.post("unsubscribe", scope, other)).toBe(403);
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(f.deliveries).toEqual([`example.one/sandbox/${token}/${start / 1000 + 300}`]);
  expect(await f.post("refresh", { ...follow, token: replacement, nextCapability: other })).toBe(
    204,
  );
  expect(await f.post("unsubscribe", scope)).toBe(403);
  expect(await f.signal(2)).toBe(202);
  await f.tick(30);
  expect(f.deliveries.at(-1)).toContain(replacement);
  expect(await f.post("unsubscribe", scope, other)).toBe(204);
  expect(await f.signal(3)).toBe(202);
  await f.tick(30);
  expect(f.deliveries).toHaveLength(2);
});

test("signed generations coalesce durably across restarts and fan out only within the app", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(
    await f.post(
      "register",
      { ...registration, environment: "production", token: replacement },
      other,
    ),
  ).toBe(204);
  expect(await f.post("register", { ...registration, app: "two", environment: "production" })).toBe(
    204,
  );
  expect(await f.signal(1, "two")).toBe(401);
  expect(await f.signal(1, "one", Buffer.alloc(32, 3))).toBe(401);
  expect(await f.post("signal", { app: "one", generation: 1, token })).toBe(400);
  await f.tick();
  expect(f.deliveries).toEqual([]);
  expect(await f.signal(1)).toBe(202);
  expect(await f.signal(2)).toBe(202);
  await f.restart();
  expect(await f.signal(2)).toBe(409);
  expect(await f.signal(1)).toBe(409);
  await f.tick();
  const expected = [`example.one/sandbox/${token}`, `example.one/production/${replacement}`];
  expect(f.deliveries.map((item) => item.slice(0, item.lastIndexOf("/")))).toEqual(expected);
  expect(await f.signal(3)).toBe(202);
  await f.restart();
  await f.tick(29);
  expect(f.deliveries).toHaveLength(2);
  await f.tick(1);
  expect(f.deliveries).toHaveLength(4);
  expect(await f.signal(1, "two", Buffer.alloc(32, 3))).toBe(202);
  await f.tick();
  expect(f.deliveries.at(-1)).toContain("example.two/production/");
});

test.each([
  { ...registration, app: "unknown" },
  { ...registration, app: "two" },
  { ...registration, environment: "prod" },
  { ...registration, token: "abc" },
  { ...registration, report: "private" },
  { ...registration, alert: "hello" },
])("refuses an invalid registration %# without adding it", async (body) => {
  const f = await fixture();
  expect(await f.post("register", body)).toBe(400);
  expect(await f.post("register", registration, other)).toBe(204);
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(f.deliveries).toHaveLength(1);
});

test("expired subscriptions are purged without exposing credentials in storage or metrics", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  const bytes = readFileSync(f.path);
  expect(bytes.length).toBeGreaterThan(0);
  expect(bytes.includes(token)).toBe(false);
  expect(bytes.includes(owner)).toBe(false);
  await f.tick(30 * 24 * 60);
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(f.deliveries).toEqual([]);
  expect(await f.post("refresh", registration)).toBe(403);
  expect(await f.post("register", registration, other)).toBe(204);
  expect(await (await fetch(f.url() + "/metrics")).json()).toEqual({
    sent: 0,
    invalid: 0,
    retry: 0,
    failed: 0,
  });
});

test("invalid tokens are removed and transient failures retry once with backoff", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("register", { ...follow, token: replacement }, other)).toBe(204);
  f.results.push("invalid", "retry", "retry");
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(f.deliveries).toHaveLength(2);
  expect(await f.post("refresh", registration)).toBe(403);
  await f.tick(14);
  expect(f.deliveries).toHaveLength(2);
  await f.tick(1);
  expect(f.deliveries.at(-1)).toContain(replacement);
  await f.tick(60);
  expect(f.deliveries).toHaveLength(3);
  expect(await (await fetch(f.url() + "/metrics")).json()).toEqual({
    sent: 0,
    invalid: 1,
    retry: 1,
    failed: 1,
  });
});

test("turning delivery off preserves opt-out and suppresses scheduled wakes", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.signal(1)).toBe(202);
  await f.restart(false);
  expect(await f.signal(2)).toBe(503);
  await f.tick();
  expect(f.deliveries).toEqual([]);
  expect(await f.post("unsubscribe", scope)).toBe(204);
});

test("a second writer cannot overwrite a committed opt-out from a stale snapshot", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(f.secondWriter).toThrow(/locked/);
  expect(await f.post("unsubscribe", scope)).toBe(204);
  await f.restart();
  expect(await f.post("refresh", registration)).toBe(403);
});

test("refresh during delivery cannot replay the same wake or lose the replacement token", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.signal(1)).toBe(202);
  let refreshed = 0;
  f.results.push(async () => {
    refreshed = await f.post("refresh", { ...follow, token: replacement });
    return "invalid";
  });
  await f.tick();
  expect(refreshed).toBe(204);
  await f.tick();
  expect(f.deliveries).toHaveLength(1);
  expect(await f.signal(2)).toBe(202);
  await f.tick(30);
  expect(f.deliveries.at(-1)).toContain(replacement);
  // Rotating only the capability keeps the token: the stale response still has no authority.
  expect(await f.signal(3)).toBe(202);
  f.results.push(async () => {
    refreshed = await f.post("refresh", { ...follow, token: replacement, nextCapability: other });
    return "invalid";
  });
  await f.tick(30);
  expect(refreshed).toBe(204);
  expect(await f.post("refresh", { ...follow, token: replacement }, other)).toBe(204);
});

test("re-enabling the relay discards wakes queued before shutdown", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.signal(1)).toBe(202);
  await f.restart(false);
  await f.restart(true);
  await f.tick();
  expect(f.deliveries).toEqual([]);
  expect(await f.signal(1)).toBe(409);
  expect(await f.signal(2)).toBe(202);
  await f.tick();
  expect(f.deliveries).toHaveLength(1);
});

test("the APNs token cannot double as the device capability", async () => {
  const f = await fixture();
  expect(await f.post("register", registration, token)).toBe(400);
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("refresh", { ...registration, nextCapability: token })).toBe(400);
  expect(await f.post("unsubscribe", scope)).toBe(204);
});

const deep = "101100111000101011";

test("bucket signals wake only subscriptions whose prefix covers a changed bucket", async () => {
  const f = await fixture();
  const third = "ef".repeat(32);
  expect(await f.post("register", { ...registration, prefixes: ["10", "0"] })).toBe(204);
  expect(await f.post("register", { ...follow, token: replacement, prefixes: [deep] }, other)).toBe(
    204,
  );
  expect(await f.post("register", { ...follow, token: third }, "56".repeat(32))).toBe(204);
  expect(
    await f.post("register", { ...follow, token: "aa".repeat(32), prefixes: [] }, "78".repeat(32)),
  ).toBe(400);
  expect(readFileSync(f.path).includes(deep)).toBe(false);
  // The depth grew from 2 to 18 bits: the coarser "10" still covers the changed bucket.
  expect(await f.bucketSignal(1, ["111", deep])).toBe(202);
  await f.tick();
  const woken = () => f.deliveries.map((item) => item.split("/")[2]).sort();
  expect(woken()).toEqual([token, replacement, third].sort());
  expect(await f.bucketSignal(2, ["11"])).toBe(202);
  await f.tick(30);
  expect(f.deliveries.at(-1)).toContain(third);
  expect(f.deliveries).toHaveLength(4);
  expect(
    await f.post(
      "signal",
      { app: "one", generation: 3, prefixes: ["0"] },
      createHmac("sha256", signalKey).update("v1\none\n3").digest("hex"),
    ),
  ).toBe(401);
});

test("a token gets at most one wake per 30 minutes however many of its buckets change", async () => {
  const f = await fixture();
  expect(await f.post("register", { ...registration, prefixes: ["0", "1"] })).toBe(204);
  expect(await f.bucketSignal(1, ["0"])).toBe(202);
  await f.tick();
  expect(await f.bucketSignal(2, ["1"])).toBe(202);
  expect(await f.signal(3)).toBe(202);
  await f.tick(29);
  expect(f.deliveries).toHaveLength(1);
  await f.restart();
  await f.tick(1);
  expect(f.deliveries).toHaveLength(2);
  await f.tick(30);
  expect(f.deliveries).toHaveLength(2);
});

test("drops subscriptions stored without prefixes once, on the first start of version 1", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("register", { ...follow, token: replacement, prefixes: ["0"] }, other)).toBe(
    204,
  );
  // An older relay stored a registration without prefixes as [""], at user_version 0.
  await f.restart(true, (path) => {
    const db = new DatabaseSync(path);
    db.exec("PRAGMA user_version=0");
    db.close();
  });
  expect(await f.post("refresh", registration)).toBe(403);
  expect(await f.post("register", registration)).toBe(204);
  await f.restart();
  expect(await f.bucketSignal(1, ["0"])).toBe(202);
  await f.tick();
  expect(f.deliveries.map((item) => item.split("/")[2]).sort()).toEqual(
    [token, replacement].sort(),
  );
});
