import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { setImmediate } from "node:timers/promises";
import { openStore, pageSize, type Store, type Subscription } from "./store.ts";

export type Route = {
  environment: "sandbox" | "production";
  send: (token: string, expiration: number) => Promise<"sent" | "invalid" | "retry" | "failed">;
};

export type App = { id: string; signalKey: Buffer; routes: Route[]; minPrefixLength?: number };

const minute = 60_000;
const concurrency = 16;
const dueAt = (sub: Subscription) => sub.last + (sub.retry ? 15 : 30) * minute;
const lifetime = 30 * 24 * 60 * minute;
export const validSecret = (value: unknown): value is string =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const digest = (value: string) => createHash("sha256").update(value).digest("hex");
// Bucket prefixes are bit strings of a receipt public key's SHA-256, most significant bit first.
const prefixList = (value: unknown, max: number, minLength = 0): value is string[] =>
  Array.isArray(value) &&
  value.length >= 1 &&
  value.length <= max &&
  new Set(value).size === value.length &&
  value.every(
    (prefix) =>
      typeof prefix === "string" && prefix.length >= minLength && /^[01]{0,24}$/.test(prefix),
  );

function isStale(app: App, sub: Subscription, time: number): boolean {
  return sub.expires <= time || !app.routes.some((route) => route.environment === sub.environment);
}

function mutate(
  action: string,
  body: Record<string, unknown>,
  credential: string,
  app: App,
  store: Store,
  now: number,
  maxSubscriptions: number,
) {
  const { environment, token, nextCapability, generation, prefixes } = body;
  const exact = (...keys: string[]) =>
    Object.keys(body).length === keys.length && keys.every((key) => Object.hasOwn(body, key));
  const live = (row: ReturnType<Store["byOwner"]>) => {
    if (row && isStale(app, row.sub, now)) {
      store.remove(row.id);
      return undefined;
    }
    return row;
  };
  if (action === "signal") {
    if (
      !exact("app", "generation", "prefixes") ||
      typeof generation !== "number" ||
      !Number.isSafeInteger(generation) ||
      generation < 1 ||
      !prefixList(prefixes, 512)
    )
      return 400;
    const message = ["v2", app.id, generation, ...prefixes].join("\n");
    const signature = createHmac("sha256", app.signalKey).update(message).digest();
    if (!timingSafeEqual(signature, Buffer.from(credential, "hex"))) return 401;
    if (generation <= store.generation(app.id)) return 409;
    store.setGeneration(app.id, generation);
    store.signal(app.id, prefixes);
    return 202;
  }
  if (
    !app.routes.some((route) => route.environment === environment) ||
    typeof environment !== "string"
  )
    return 400;
  const owner = digest(credential);
  const current = live(store.byOwner(app.id, environment, owner));
  if (action === "unsubscribe") {
    if (!exact("app", "environment")) return 400;
    if (!current) return 403;
    store.remove(current.id);
    return 204;
  }
  if (
    !exact(
      "app",
      "environment",
      "token",
      "prefixes",
      ...(action === "refresh" && nextCapability !== undefined ? ["nextCapability"] : []),
    ) ||
    typeof token !== "string" ||
    token === credential ||
    token === nextCapability ||
    (current && current.sub.token === nextCapability) ||
    !/^(?:[0-9a-f]{2}){16,256}$/.test(token) ||
    (nextCapability !== undefined && !validSecret(nextCapability)) ||
    !prefixList(prefixes, 16, app.minPrefixLength)
  )
    return 400;
  if (action === "refresh" && !current) return 403;
  if (action === "register" && current && current.sub.token !== token) return 403;
  const next = nextCapability === undefined ? owner : digest(nextCapability);
  const holder = live(store.byToken(app.id, environment, token));
  const successor = next === owner ? undefined : live(store.byOwner(app.id, environment, next));
  if ((holder && holder.id !== current?.id) || successor) return 403;
  if (!current && store.count(app.id) >= maxSubscriptions) return 503;
  const sub: Subscription = {
    last: 0,
    ...current?.sub,
    environment,
    token,
    expires: now + lifetime,
    prefixes,
  };
  store.put(app.id, next, sub, current?.id);
  return 204;
}

class Refused extends Error {
  status: number;
  constructor(status: number) {
    super("refused");
    this.status = status;
  }
}

export async function createRelay(options: {
  apps: App[];
  key: Buffer;
  path: string;
  enabled: boolean;
  now: () => number;
  maxSubscriptions?: number;
}) {
  const { apps, key, path, enabled, now, maxSubscriptions = 100_000 } = options;
  if (!Number.isSafeInteger(maxSubscriptions) || maxSubscriptions < 1)
    throw new Error("invalid subscription limit");
  const store = openStore(
    path,
    key,
    apps.map((app) => app.id),
  );
  const metrics = { sent: 0, invalid: 0, retry: 0, failed: 0 };
  let healthy = true;
  let stopping = false;
  let swept = 0;
  function guard<T>(fn: () => T, run: (fn: () => T) => T = store.transaction): T {
    try {
      return run(fn);
    } catch (error) {
      if (error instanceof Refused) throw error;
      healthy = false;
      throw new Error("storage unavailable");
    }
  }
  async function pages(
    app: string,
    visit: (after: number, through: number) => { id: number }[] | Promise<{ id: number }[]>,
  ) {
    // Don't chase registrations appended while an APNs send is in flight.
    const through = guard(() => store.lastId(app));
    let after = 0;
    while (healthy && !stopping && after < through) {
      const page = await visit(after, through);
      if (page.length < pageSize) return;
      after = page[page.length - 1].id;
      if (after < through) await setImmediate();
    }
  }
  // Read without the write lock, which would keep the other relay waiting, and lock only to change rows.
  async function sweep() {
    swept = now();
    if (!enabled) guard(store.clearQueue);
    for (const app of apps)
      await pages(app.id, (after, through) => {
        const page = guard(
          () => store.all(app.id, after, through),
          (read) => read(),
        );
        const outdated = page.filter(
          ({ sub }) => isStale(app, sub, swept) || (!enabled && sub.retry),
        );
        if (outdated.length)
          guard(() => {
            for (const { id } of outdated) {
              const row = store.byId(app.id, id);
              if (row && isStale(app, row.sub, swept)) store.remove(id);
              else if (row && !enabled)
                store.rewrite(app.id, { ...row, sub: { ...row.sub, retry: false } });
            }
          });
        return page;
      });
    guard(store.vacuum);
  }
  try {
    await sweep();
  } catch (error) {
    store.close();
    throw error;
  }
  const server = createServer(
    { requestTimeout: 10000, maxHeaderSize: 4096 },
    (request, response) => {
      response.setHeader("cache-control", "no-store");
      const end = (status: number, close = status === 413) => {
        if (close) response.setHeader("connection", "close");
        response.writeHead(status).end();
      };
      async function handle() {
        if (!healthy) return end(503);
        if (request.method === "GET" && request.url === "/healthz")
          return stopping ? end(503) : void response.end("ok");
        if (request.method === "GET" && request.url === "/metrics") {
          response.setHeader("content-type", "text/plain; version=0.0.4");
          return void response.end(
            Object.entries(metrics)
              .map(([result, n]) => `feedback_relay_wakes_total{result="${result}"} ${n}\n`)
              .join(""),
          );
        }
        const action = /^\/v1\/(register|refresh|unsubscribe|signal)$/.exec(request.url ?? "")?.[1];
        if (request.method !== "POST" || !action) return end(404);
        if (!enabled && action !== "unsubscribe") return end(503);
        const credential = /^Bearer (.+)$/.exec(request.headers.authorization ?? "")?.[1];
        if (!validSecret(credential)) return end(401);
        const mediaType = request.headers["content-type"]?.split(";", 1)[0].trim().toLowerCase();
        if (mediaType !== "application/json") return end(415);
        const length = Number(request.headers["content-length"]);
        const limit = action === "signal" ? 16384 : 2048;
        if (!Number.isSafeInteger(length) || length < 1 || length > limit) return end(413);
        const chunks: Buffer[] = [];
        let received = 0;
        for await (const chunk of request) {
          received += chunk.length;
          if (received > limit) return end(413);
          chunks.push(chunk);
        }
        if (received !== length) return end(400, true);
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString());
        } catch {
          return end(400);
        }
        const app = apps.find((a) => a.id === body?.app);
        if (!app) return end(400);
        if (!healthy) return end(503);
        try {
          const status = guard(() => {
            const result = mutate(action, body, credential, app, store, now(), maxSubscriptions);
            // Refused requests leave no trace.
            if (result >= 300) throw new Refused(result);
            return result;
          });
          end(status);
          if (status === 202) {
            signalled = true;
            queueMicrotask(() => void tick());
          }
        } catch (error) {
          if (!(error instanceof Refused)) throw error;
          end(error.status);
        }
      }
      void handle().catch(() => end(503, true));
    },
  );

  async function deliver(app: App, id: number, sub: Subscription, retry: boolean) {
    if (sub.expires <= now()) return;
    const route = app.routes.find((r) => r.environment === sub.environment)!;
    const expiration = Math.floor(Math.min(now() + 5 * minute, sub.expires) / 1000);
    let result: Awaited<ReturnType<Route["send"]>>;
    try {
      result = await route.send(sub.token, expiration);
    } catch {
      result = "retry";
    }
    if (result === "retry" && retry) result = "failed";
    metrics[result]++;
    if (result !== "invalid" && result !== "retry") return;
    return () => {
      // An in-flight response has no authority over a refreshed or revoked registration.
      const row = store.byId(app.id, id);
      if (!row || row.sub.revision !== sub.revision) return;
      if (result === "invalid") store.remove(id);
      else {
        const next = { ...row.sub, retry: true };
        store.rewrite(app.id, { ...row, sub: next });
        store.notBefore.set(id, dueAt(next));
        store.enqueue(id);
      }
    };
  }

  // A page can outlive a registration. Read the sealed row only when a slot is
  // free, and check that this ID is still queued before committing the attempt.
  function take(app: string, id: number, time: number) {
    if ((store.notBefore.get(id) ?? 0) > time) return;
    const row = store.byId(app, id);
    if (!row) return;
    const due = dueAt(row.sub);
    if (due > time) {
      store.notBefore.set(id, due);
      return;
    }
    if (!store.dequeue(id)) return;
    const sub = { ...row.sub, last: time, retry: false };
    store.rewrite(app, { ...row, sub });
    store.notBefore.set(id, dueAt(sub));
    return { id, sub, retry: !!row.sub.retry };
  }

  async function drain(app: App) {
    const failures: (() => void)[] = [];
    let active = 0;
    let resume: (() => void) | undefined;
    function flush() {
      for (const apply of failures) apply();
      failures.length = 0;
    }
    function waitForSlot() {
      return new Promise<void>((resolve) => {
        resume = resolve;
      });
    }
    async function sendPage(after: number, through: number) {
      const page = guard(() => store.queued(app.id, after, through));
      let index = 0;
      while (index < page.length && healthy && !stopping) {
        if (active === concurrency) {
          await waitForSlot();
          if (!healthy || stopping) break;
        }
        // Commit completed failures together with the next attempts before I/O.
        const batch = guard(() => {
          flush();
          const attempts = [];
          const time = now();
          while (index < page.length && active + attempts.length < concurrency) {
            const attempt = take(app.id, page[index++].id, time);
            if (attempt) attempts.push(attempt);
          }
          return attempts;
        });
        for (const { id, sub, retry } of batch) {
          active++;
          void deliver(app, id, sub, retry).then((apply) => {
            if (apply) failures.push(apply);
            active--;
            resume?.();
            resume = undefined;
          });
        }
      }
      return page;
    }
    try {
      await pages(app.id, sendPage);
    } finally {
      while (active) await waitForSlot();
    }
    if (healthy && failures.length) guard(flush);
  }
  let running: Promise<void> | undefined;
  let signalled = false;
  async function run() {
    do {
      signalled = false;
      if (now() - swept >= 60 * minute) await sweep();
      if (enabled && healthy) {
        // Shutdown must wait for every app even if one fails a storage operation.
        const results = await Promise.allSettled(apps.map(drain));
        for (const result of results) if (result.status === "rejected") throw result.reason;
      }
    } while (signalled && healthy && !stopping);
  }
  function tick() {
    if (!healthy) return;
    return (running ??= run()
      .catch(() => {
        healthy = false;
        console.error("Relay tick failed.");
      })
      .finally(() => {
        running = undefined;
      }));
  }
  // Report unhealthy but keep answering, so the proxy moves on before the listener closes. The queue is left to the
  // other relay or the next start: a long one cannot outlast the stop timeout.
  function retire() {
    stopping = true;
  }
  async function close() {
    retire();
    await new Promise((resolve) => server.close(resolve));
    await running;
    store.close();
  }
  return { server, tick, retire, close, healthy: () => healthy };
}
