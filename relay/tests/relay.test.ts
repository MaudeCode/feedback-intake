import { request } from "node:http";
import { once } from "node:events";
import { createHmac, Decipheriv, Hmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { afterEach, expect, test, vi } from "vitest";
import { createRelay, type Route } from "../relay.ts";
import { openStore } from "../store.ts";
import signalV2 from "../../intake/tests/signal-v2.json" with { type: "json" };

const token = "ab".repeat(32);
const replacement = "cd".repeat(32);
const owner = "12".repeat(32);
const other = "34".repeat(32);
const scope = { app: "one", environment: "sandbox" };
// At depth 0 the one bucket is "", which every receipt falls in.
const follow = { ...scope, prefixes: [""] };
const registration = { ...follow, token };
const key = Buffer.alloc(32, 1);
const signalKey = Buffer.from(signalV2.signalKey, "hex");
const start = 1_800_000_000_000;
const minute = 60_000;
const cleanup: (() => Promise<void>)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  while (cleanup.length) await cleanup.pop()!();
});

function signature(generation: number, app: string, secret: Buffer, prefixes: string[]) {
  return createHmac("sha256", secret)
    .update(["v2", app, generation, ...prefixes].join("\n"))
    .digest("hex");
}

const counts = ({ sent = 0, invalid = 0, retry = 0, failed = 0 }) =>
  `feedback_relay_wakes_total{result="sent"} ${sent}
feedback_relay_wakes_total{result="invalid"} ${invalid}
feedback_relay_wakes_total{result="retry"} ${retry}
feedback_relay_wakes_total{result="failed"} ${failed}
`;

async function fixture({
  maxSubscriptions,
  minPrefixLength,
}: { maxSubscriptions?: number; minPrefixLength?: number } = {}) {
  let enabled = true;
  const directory = mkdtempSync(join(tmpdir(), "wake-"));
  const path = join(directory, "state");
  let now = start;
  const deliveries: string[] = [];
  const results: (Awaited<ReturnType<Route["send"]>> | (() => ReturnType<Route["send"]>))[] = [];
  const route = (topic: string, environment: Route["environment"]): Route => ({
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
      minPrefixLength,
      signalKey,
      routes: [route("example.one", "sandbox"), route("example.one", "production")],
    },
    { id: "two", signalKey: Buffer.alloc(32, 3), routes: [route("example.two", "production")] },
  ];
  function open(storageKey = key, configured = apps) {
    return createRelay({
      apps: configured,
      key: storageKey,
      path,
      enabled,
      maxSubscriptions,
      now: () => now,
    });
  }
  let relay = await open();
  async function listen() {
    relay.server.listen(0, "127.0.0.1");
    await once(relay.server, "listening");
  }
  async function close() {
    if (!relay.server.listening) return;
    const closing = relay.close();
    relay.server.closeAllConnections();
    await closing;
  }
  cleanup.push(async () => {
    await close();
    rmSync(directory, { recursive: true, force: true });
  });
  await listen();
  const urlOf = ({ server }: typeof relay) =>
    "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  const url = () => urlOf(relay);
  const connections: (string | null)[] = [];
  async function post(
    action: string,
    body: unknown,
    credential = owner,
    contentType = "application/json",
    base = url(),
  ) {
    const response = await fetch(base + "/v1/" + action, {
      method: "POST",
      headers: { "content-type": contentType, authorization: "Bearer " + credential },
      body: JSON.stringify(body),
    });
    expect(await response.text()).toBe("");
    connections.push(response.headers.get("connection"));
    return response.status;
  }
  const signal = (
    generation: number,
    app = "one",
    secret = signalKey,
    prefixes = [""],
    base = url(),
  ) =>
    post(
      "signal",
      { app, generation, prefixes },
      signature(generation, app, secret, prefixes),
      undefined,
      base,
    );
  const bucketSignal = (generation: number, prefixes: string[]) =>
    signal(generation, "one", signalKey, prefixes);
  return {
    bucketSignal,
    connections,
    metrics: async () => (await fetch(url() + "/metrics")).text(),
    get server() {
      return relay.server;
    },
    retire: () => relay.retire(),
    apps,
    // A second relay on the same volume.
    async peer() {
      const second = await open();
      second.server.listen(0, "127.0.0.1");
      await once(second.server, "listening");
      cleanup.push(async () => {
        const closing = second.close();
        second.server.closeAllConnections();
        await closing;
      });
      return { base: urlOf(second), tick: () => second.tick() };
    },
    post,
    signal,
    deliveries,
    results,
    path,
    storedBytes: () => Buffer.concat([readFileSync(path), readFileSync(path + "-wal")]),
    url,
    async restart(
      next = enabled,
      between?: (path: string) => void,
      configured = apps,
      storageKey = key,
    ) {
      await close();
      between?.(path);
      enabled = next;
      relay = await open(storageKey, configured);
      await listen();
    },
    async tick(minutes = 0) {
      now += minutes * minute;
      await relay.tick();
    },
  };
}

test("the subscription cap limits only new owners across an app's environments", async () => {
  const f = await fixture({ maxSubscriptions: 1 });
  const second = { ...registration, environment: "production" };
  expect(await f.post("register", registration)).toBe(204);
  await f.restart();
  expect(await f.post("register", second, other)).toBe(503);
  expect(await f.post("refresh", second, other)).toBe(403);
  expect(await f.post("register", { ...second, app: "two" }, other)).toBe(204);
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("refresh", { ...follow, token: replacement })).toBe(204);
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(f.deliveries).toEqual([`example.one/sandbox/${replacement}/${start / 1000 + 300}`]);
  expect(await f.post("unsubscribe", scope)).toBe(204);
  expect(await f.post("register", second, other)).toBe(204);
});

test("a prefix minimum rejects short device prefixes without changing the subscription", async () => {
  const f = await fixture({ minPrefixLength: 2 });
  const valid = { ...registration, prefixes: ["10"] };
  expect(await f.post("register", registration)).toBe(400);
  expect(await f.post("register", valid, other)).toBe(204);
  expect(await f.post("refresh", { ...valid, prefixes: ["10", "1"] }, other)).toBe(400);
  expect(await f.bucketSignal(1, ["11"])).toBe(202);
  await f.tick();
  expect(f.deliveries).toEqual([]);
  expect(await f.post("refresh", { ...valid, prefixes: ["11"] }, other)).toBe(204);
  expect(await f.bucketSignal(2, ["110"])).toBe(202);
  await f.tick();
  expect(f.deliveries).toHaveLength(1);
});

test("sweep and drain process bounded pages even when the first page is deleted", async () => {
  const f = await fixture({ maxSubscriptions: 514 });
  const tokens = Array.from({ length: 513 }, (_, i) => i.toString(16).padStart(64, "0"));
  await f.restart(true, (path) => {
    const store = openStore(path, key, ["one"]);
    try {
      store.transaction(() => {
        for (const [i, device] of [...tokens, replacement].entries()) {
          store.put("one", String(i), {
            environment: "sandbox",
            token: device,
            prefixes: [""],
            last: 0,
            expires: i === tokens.length ? start : start + minute,
          });
        }
        store.signal("one", [""]);
      });
      expect(store.all("one", 0, Number.MAX_SAFE_INTEGER)).toHaveLength(512);
      expect(store.queued("one", 0, Number.MAX_SAFE_INTEGER)).toHaveLength(512);
    } finally {
      store.close();
    }
  });
  // Only a sweep reaching the expired tail can make room for this owner.
  const status: number[] = [];
  f.results.push(async () => {
    status.push(await f.post("register", registration), await f.signal(1));
    return "sent";
  });
  await f.tick();
  expect(status).toEqual([204, 202]);
  expect(f.deliveries.map((item) => item.split("/")[2])).toEqual([...tokens, token]);
});

test("refresh accepts a maximum-size token and prefix list during capability rotation", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  const prefixes = Array.from({ length: 16 }, (_, i) => i.toString(2).padStart(24, "0"));
  const body = { ...scope, token: "cd".repeat(256), prefixes, nextCapability: other };
  expect(await f.post("refresh", body)).toBe(204);
  expect(await f.post("unsubscribe", scope, other)).toBe(204);
});

test("a relay retries on time after the other one recorded the failure and stopped", async () => {
  const f = await fixture();
  const peer = await f.peer();
  const reply = Promise.withResolvers<"retry">();
  expect(await f.post("register", registration)).toBe(204);
  f.results.push(() => reply.promise);
  try {
    expect(await f.signal(1, undefined, undefined, undefined, peer.base)).toBe(202);
    // This relay now knows the normal 30-minute wait.
    expect(await f.signal(2)).toBe(202);
    await f.tick();
  } finally {
    reply.resolve("retry");
  }
  await peer.tick();
  expect(f.deliveries).toHaveLength(1);
  await f.tick(15);
  expect(f.deliveries).toHaveLength(2);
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

test("rollback restores the last committed generation", () => {
  const store = openStore(":memory:", key, ["one"]);
  try {
    store.transaction(() => store.setGeneration("one", 7));
    expect(() =>
      store.transaction(() => {
        store.setGeneration("one", 8);
        store.enqueue(999); // No such subscription. SQLite rejects the wake.
      }),
    ).toThrow(/FOREIGN KEY/);
    expect(store.generation("one")).toBe(7);
  } finally {
    store.close();
  }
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
  { ...registration, prefixes: Array.from({ length: 17 }, (_, i) => i.toString(2)) },
  { ...registration, prefixes: ["1", "1"] },
  { ...registration, prefixes: ["0".repeat(25)] },
  { ...registration, prefixes: ["012"] },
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
  const bytes = f.storedBytes();
  expect(bytes.length).toBeGreaterThan(0);
  expect(bytes.includes(token)).toBe(false);
  expect(bytes.includes(owner)).toBe(false);
  await f.tick(30 * 24 * 60);
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(f.deliveries).toEqual([]);
  expect(await f.post("refresh", registration)).toBe(403);
  expect(await f.post("register", registration, other)).toBe(204);
  expect(await f.metrics()).toBe(counts({}));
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
  expect(await f.metrics()).toBe(counts({ invalid: 1, retry: 1, failed: 1 }));
});

test("turning delivery off preserves opt-out and suppresses scheduled wakes", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.signal(1)).toBe(202);
  expect(await f.signal(2)).toBe(202);
  await f.restart(false);
  expect(await f.signal(3)).toBe(503);
  await f.tick(30);
  expect(f.deliveries).toHaveLength(1);
  expect(await f.post("unsubscribe", scope)).toBe(204);
});

test("two relays on one volume share the cap, signals, wakes and opt-outs", async () => {
  const f = await fixture({ maxSubscriptions: 1 });
  const peer = await f.peer();
  const second = { ...registration, token: replacement };
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("register", second, other, undefined, peer.base)).toBe(503);
  expect(await f.signal(1)).toBe(202);
  expect(await f.signal(1, undefined, undefined, undefined, peer.base)).toBe(409);
  expect(await f.signal(2, undefined, undefined, undefined, peer.base)).toBe(202);
  expect(f.deliveries).toHaveLength(1);
  await Promise.all([f.tick(30), peer.tick()]);
  expect(f.deliveries).toHaveLength(2);
  expect(await f.post("unsubscribe", scope, undefined, undefined, peer.base)).toBe(204);
  expect(await f.post("refresh", registration)).toBe(403);
  expect(await f.post("register", second, other)).toBe(204);
});

test("refresh during delivery cannot replay the same wake or lose the replacement token", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  let refreshed = 0;
  f.results.push(async () => {
    refreshed = await f.post("refresh", { ...follow, token: replacement });
    return "invalid";
  });
  expect(await f.signal(1)).toBe(202);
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
  expect(await f.signal(2)).toBe(202);
  await f.restart(false);
  await f.restart(true);
  await f.tick(30);
  expect(f.deliveries).toHaveLength(1);
  expect(await f.signal(2)).toBe(409);
  expect(await f.signal(3)).toBe(202);
  await f.tick();
  expect(f.deliveries).toHaveLength(2);
});

test("the APNs token cannot double as the device capability", async () => {
  const f = await fixture();
  expect(await f.post("register", registration, token)).toBe(400);
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("refresh", { ...registration, nextCapability: token })).toBe(400);
  expect(await f.post("unsubscribe", scope)).toBe(204);
});

test("accepts the shared v2 signal and rejects a one-bit MAC change", async () => {
  const { post } = await fixture();
  const { app, generation, prefixes, mac } = signalV2;
  const body = { app, generation, prefixes };
  const altered = Buffer.from(mac, "hex");
  altered[0] ^= 1;
  expect(await post("signal", body, altered.toString("hex"))).toBe(401);
  expect(await post("signal", body, mac)).toBe(202);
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
  expect(await f.post("refresh", { ...follow, token: third }, "56".repeat(32))).toBe(204);
  expect(await f.post("refresh", { ...registration, prefixes: ["10"] })).toBe(204);
  expect(
    await f.post("register", { ...follow, token: "aa".repeat(32), prefixes: [] }, "78".repeat(32)),
  ).toBe(400);
  expect(f.storedBytes().includes(deep)).toBe(false);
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

test("a wrong storage key fails closed and leaves the subscription available to its owner", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  await expect(f.restart(true, undefined, f.apps, Buffer.alloc(32, 9))).rejects.toThrow(
    "storage unavailable",
  );
  await f.restart();
  expect(await f.post("refresh", registration)).toBe(204);
});

test.each([false, true])(
  "a wrong key cannot purge a removed app (watermark present: %s)",
  async (watermark) => {
    const f = await fixture();
    expect(await f.post("register", registration)).toBe(204);
    if (watermark) expect(await f.signal(1)).toBe(202);
    await expect(
      f.restart(true, undefined, f.apps.slice(1), Buffer.alloc(32, 9)),
    ).rejects.toThrow();
    await f.restart();
    expect(await f.post("refresh", registration)).toBe(204);
  },
);

test.each(["app", "environment"])(
  "startup purges only subscriptions for the removed %s",
  async (removal) => {
    const f = await fixture();
    const retained = { ...registration, app: "two", environment: "production" };
    expect(await f.post("register", registration)).toBe(204);
    expect(await f.post("register", retained)).toBe(204);
    const reduced =
      removal === "app"
        ? f.apps.slice(1)
        : f.apps.map((app) => ({
            ...app,
            routes: app.routes.filter((r) => r.environment !== "sandbox"),
          }));
    await f.restart(true, undefined, reduced);
    // Restore the route so a refusal proves deletion, not just an unavailable route.
    await f.restart();
    expect(await f.post("refresh", registration)).toBe(403);
    expect(await f.post("refresh", retained)).toBe(204);
  },
);

test("JSON with a charset is accepted for registration and signed signals", async () => {
  const { post } = await fixture();
  const { app, generation, prefixes, mac } = signalV2;
  const device = await post("register", registration, owner, "application/json; charset=utf-8");
  const signal = await post(
    "signal",
    { app, generation, prefixes },
    mac,
    "Application/JSON ; charset=utf-8",
  );
  expect([device, signal]).toEqual([204, 202]);
});

const auth = { authorization: "Bearer " + owner, "content-type": "application/json" };
test.each([
  [200, 201, 400],
  [201, 200, 400],
  [2049, 2048, 413],
] as const)(
  "streamed body of %i bytes with declared length %i returns %i",
  async (size, length, status) => {
    const f = await fixture();
    // Node frames the wire request first. Vary the handler's header independently of EOF.
    f.server.prependOnceListener("request", (req) => {
      req.headers["content-length"] = String(length);
    });
    const response = await fetch(f.url() + "/v1/register", {
      method: "POST",
      headers: auth,
      body: JSON.stringify(registration).padEnd(size),
    });
    expect(response.status).toBe(status);
    expect(await f.post("register", registration, other)).toBe(204);
  },
);

test.each([
  ["non-POST", 404, "register", { method: "GET" }],
  ["unknown path", 404, "unknown", {}],
  ["missing bearer", 401, "register", { headers: { "content-type": "application/json" } }],
  ["malformed bearer", 401, "register", { headers: { ...auth, authorization: "Bearer xyz" } }],
  ["wrong content type", 415, "register", { headers: { ...auth, "content-type": "text/plain" } }],
  ["malformed JSON", 400, "register", { body: "{" }],
] as const)("rejects %s before mutation", async (_, status, path, init) => {
  const f = await fixture();
  const r = await fetch(f.url() + "/v1/" + path, {
    method: "POST",
    headers: auth,
    body: "method" in init ? undefined : JSON.stringify(registration),
    ...init,
  });
  expect([r.status, await r.text()]).toEqual([status, ""]);
  expect(await f.post("register", registration, other)).toBe(204);
});

test.each([
  ["register", 2048],
  ["signal", 16384],
] as const)("%s requires an explicit length through %i bytes", async (action, limit) => {
  const f = await fixture();
  const url = f.url() + "/v1/" + action;
  const signal = action === "signal";
  const headers = signal
    ? { ...auth, authorization: "Bearer " + signature(1, "one", signalKey, [""]) }
    : auth;
  const body = JSON.stringify(
    signal ? { app: "one", generation: 1, prefixes: [""] } : registration,
  );
  const chunked = request(url, {
    method: "POST",
    headers: { ...headers, "transfer-encoding": "chunked" },
  });
  try {
    const done = once(chunked, "response");
    chunked.end(body);
    const [response] = await done;
    response.resume();
    expect(response.statusCode).toBe(413);
  } finally {
    chunked.destroy();
  }
  const send = async (size: number) => {
    const r = await fetch(url, { method: "POST", headers, body: body.padEnd(size) });
    expect(await r.text()).toBe("");
    return r.status;
  };
  expect(await send(limit + 1)).toBe(413);
  expect(await send(limit)).toBe(signal ? 202 : 204);
});

test.each(["SQLite write", "queued row read"])(
  "health turns unavailable after a failed %s",
  async (failure) => {
    const f = await fixture();
    await f.restart(true, (path) => {
      const db = new DatabaseSync(path);
      try {
        db.exec(
          failure === "SQLite write"
            ? "CREATE TRIGGER reject_insert BEFORE INSERT ON subs BEGIN SELECT RAISE(FAIL, 'write failed'); END"
            : "CREATE TRIGGER corrupt_queue AFTER INSERT ON wake BEGIN UPDATE subs SET sealed=zeroblob(length(sealed)) WHERE id=new.sub; END",
        );
      } finally {
        db.close();
      }
    });
    const health = async () => {
      const r = await fetch(f.url() + "/healthz");
      return [r.status, await r.text()];
    };
    expect(await health()).toEqual([200, "ok"]);
    if (failure === "SQLite write") {
      expect(await f.post("register", registration)).toBe(503);
    } else {
      expect(await f.post("register", registration)).toBe(204);
      expect(await f.signal(1)).toBe(202);
      expect(f.deliveries).toEqual([]);
    }
    expect(await health()).toEqual([503, ""]);
  },
);

test("rotation cannot claim another owner or use the old device token as a capability", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.post("register", { ...registration, token: replacement }, other)).toBe(204);
  const refresh = { ...follow, token: "ef".repeat(32) };
  expect(await f.post("refresh", { ...refresh, nextCapability: other })).toBe(403);
  expect(await f.post("refresh", { ...refresh, nextCapability: token })).toBe(400);
  expect(await f.post("unsubscribe", scope, other)).toBe(204);
  expect(await f.post("refresh", { ...refresh, nextCapability: other })).toBe(204);
});

test("refuses more than 512 signed buckets without consuming the generation", async () => {
  const f = await fixture();
  const prefixes = Array.from({ length: 513 }, (_, i) => i.toString(2).padStart(10, "0"));
  expect(await f.bucketSignal(1, prefixes)).toBe(400);
  expect(await f.bucketSignal(1, prefixes.slice(1))).toBe(202);
});

test("a thrown route error schedules one retry", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  f.results.push(async () => {
    throw new Error("offline");
  });
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  await f.tick(15);
  expect(f.deliveries).toHaveLength(2);
  expect(await f.metrics()).toBe(counts({ retry: 1, sent: 1 }));
});

test("a signal during delivery requests a follow-up drain without overlapping sends", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  const status: number[] = [];
  f.results.push(async () => {
    status.push(await f.post("register", { ...registration, token: replacement }, other));
    status.push(await f.signal(2), f.deliveries.length);
    return "sent";
  });
  expect(await f.signal(1)).toBe(202);
  await f.tick();
  expect(status).toEqual([204, 202, 1]);
  expect(f.deliveries).toHaveLength(2);
  expect(f.deliveries[1]).toContain(replacement);
});

test("relay storage uses WAL and incremental vacuum even on existing volumes", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  await f.restart(true, (path) => {
    const db = new DatabaseSync(path);
    try {
      db.exec("PRAGMA journal_mode=DELETE; PRAGMA auto_vacuum=NONE; VACUUM");
    } finally {
      db.close();
    }
  });
  expect(await f.post("refresh", registration)).toBe(204);
  await f.restart(true, (path) => {
    const db = new DatabaseSync(path);
    try {
      expect(db.prepare("SELECT * FROM pragma_journal_mode, pragma_auto_vacuum").get()).toEqual({
        journal_mode: "wal",
        auto_vacuum: 2,
      });
    } finally {
      db.close();
    }
  });
});

test("a signal hashes shared prefixes once and enqueues the ancestor only once", () => {
  const store = openStore(":memory:", key, ["one"]);
  try {
    const id = store.put("one", owner, {
      ...registration,
      prefixes: ["1"],
      expires: start,
      last: 0,
    });
    const hashes = vi.spyOn(Hmac.prototype, "digest");
    store.signal("one", ["100", "101"]);
    expect(store.queued("one", 0, id).map((row) => row.id)).toEqual([id]);
    expect(hashes).toHaveBeenCalledTimes(5); // "", 1, 10, 100, 101
  } finally {
    store.close();
  }
});

test.each(["sent", "retry"] as const)(
  "a %s wake skips decryption until due and invalidates on changes",
  async (result) => {
    const f = await fixture();
    expect(await f.post("register", registration)).toBe(204);
    f.results.push(result);
    expect(await f.signal(1)).toBe(202);
    await f.tick();
    expect(await f.signal(2)).toBe(202);
    await f.tick();
    const decrypt = vi.spyOn(Decipheriv.prototype, "final");
    await f.tick(1);
    expect(decrypt).not.toHaveBeenCalled();
    expect(await f.post("refresh", { ...follow, token: replacement })).toBe(204);
    decrypt.mockClear();
    await f.tick();
    expect(decrypt).toHaveBeenCalledTimes(1);
    expect(f.deliveries).toHaveLength(1);
    expect(await f.post("unsubscribe", scope)).toBe(204);
    expect(await f.post("register", registration, other)).toBe(204);
    decrypt.mockClear();
    expect(await f.signal(3)).toBe(202);
    await f.tick();
    expect(f.deliveries).toHaveLength(2);
    // The signal's watermark and the subscription.
    expect(decrypt).toHaveBeenCalledTimes(2);
  },
);

async function register17(f: Awaited<ReturnType<typeof fixture>>) {
  for (let i = 1; i <= 17; i++) {
    const device = i.toString(16).padStart(64, "0");
    const credential = (i + 17).toString(16).padStart(64, "0");
    expect(await f.post("register", { ...follow, token: device }, credential)).toBe(204);
  }
}

test("shutdown finishes the sends in flight and leaves the rest of the queue", async () => {
  const f = await fixture();
  const hold = Promise.withResolvers<"sent">();
  await register17(f);
  for (let i = 0; i < 16; i++) f.results.push(() => hold.promise);
  try {
    expect(await f.signal(1)).toBe(202);
    const restarting = f.restart();
    hold.resolve("sent");
    await restarting;
  } finally {
    hold.resolve("sent");
  }
  expect(f.deliveries).toHaveLength(16);
  await f.tick();
  expect(f.deliveries).toHaveLength(17);
});

test("a retiring relay reports unhealthy but still answers requests", async () => {
  const f = await fixture();
  f.retire();
  expect((await fetch(f.url() + "/healthz")).status).toBe(503);
  expect(await f.post("register", registration)).toBe(204);
});

test("a committed signal fills sixteen slots and refills a free slot while the others wait", async () => {
  const f = await fixture();
  const hold = Promise.withResolvers<"sent">();
  const first = Promise.withResolvers<"sent">();
  const last = Promise.withResolvers<"sent">();
  await register17(f);
  for (let i = 1; i <= 17; i++)
    f.results.push(async () => {
      if (i === 17) {
        last.resolve("sent");
        return "sent";
      }
      return i === 1 ? first.promise : hold.promise;
    });
  try {
    expect(await f.signal(1)).toBe(202);
    expect(f.deliveries).toHaveLength(16);
    first.resolve("sent");
    await last.promise;
    expect(f.deliveries).toHaveLength(17);
  } finally {
    first.resolve("sent");
    hold.resolve("sent");
    await f.tick();
  }
});

test("normal relay responses keep connections reusable but oversized bodies close them", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  expect(await f.signal(1, "one", key)).toBe(401);
  expect(await f.post("unsubscribe", scope, other)).toBe(403);
  expect(await f.signal(1)).toBe(202);
  expect(await f.signal(1)).toBe(409);
  expect(f.connections).not.toContain("close");
  expect(await f.post("register", { ...registration, token: "a".repeat(2048) })).toBe(413);
  expect(f.connections.at(-1)).toBe("close");
});

test("shutdown preserves a pending signal delivery's retry across restart", async () => {
  const f = await fixture();
  expect(await f.post("register", registration)).toBe(204);
  const reply = Promise.withResolvers<"retry">();
  f.results.push(() => reply.promise);
  try {
    expect(await f.signal(1)).toBe(202);
    expect(f.deliveries).toHaveLength(1);
    const closed = once(f.server, "close");
    const restarting = f.restart();
    await closed;
    reply.resolve("retry");
    await restarting;
  } finally {
    reply.resolve("retry");
  }
  await f.tick(15);
  expect(f.deliveries).toHaveLength(2);
});
