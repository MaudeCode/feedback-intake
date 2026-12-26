import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { openStore, pageSize, type Store, type Subscription } from "./store.ts";

export type Route = {
  environment: "sandbox" | "production";
  send: (token: string, expiration: number) => Promise<"sent" | "invalid" | "retry" | "failed">;
};

export type App = { id: string; signalKey: Buffer; routes: Route[]; minPrefixLength?: number };

const minute = 60_000;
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

export function createRelay(options: {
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
  let swept = 0;
  function guard<T>(fn: () => T): T {
    try {
      return store.transaction(fn);
    } catch (error) {
      if (error instanceof Refused) throw error;
      healthy = false;
      throw new Error("storage unavailable");
    }
  }
  function* pages(app: string, read: Store["all"]) {
    // Don't chase registrations appended while an APNs batch is in flight.
    const through = store.lastId(app);
    let after = 0;
    while (after < through) {
      const page = read(app, after, through);
      if (!page.length) return;
      yield page;
      if (page.length < pageSize) return;
      after = page[page.length - 1].id;
    }
  }
  // Expiry needs the sealed rows, so it runs on startup and hourly; lookups also skip expired rows.
  function sweep() {
    const time = now();
    swept = time;
    guard(() => {
      if (!enabled) store.clearQueue();
      for (const app of apps)
        for (const page of pages(app.id, store.all))
          for (const row of page) {
            if (isStale(app, row.sub, time)) store.remove(row.id);
            else if (!enabled && row.sub.retry)
              store.rewrite(app.id, { ...row, sub: { ...row.sub, retry: false } });
          }
    });
  }
  try {
    sweep();
  } catch (error) {
    store.close();
    throw error;
  }
  const server = createServer(
    { requestTimeout: 10000, maxHeaderSize: 4096 },
    (request, response) => {
      response.setHeader("cache-control", "no-store");
      const end = (status: number) =>
        void response.writeHead(status, { connection: "close" }).end();
      async function handle() {
        if (!healthy) return end(503);
        if (request.method === "GET" && request.url === "/healthz") return void response.end("ok");
        if (request.method === "GET" && request.url === "/metrics") {
          response.setHeader("content-type", "application/json");
          return void response.end(JSON.stringify(metrics));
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
        if (received !== length) return end(400);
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
          end(
            guard(() => {
              const result = mutate(action, body, credential, app, store, now(), maxSubscriptions);
              // Refused requests leave no trace.
              if (result >= 300) throw new Refused(result);
              return result;
            }),
          );
        } catch (error) {
          if (!(error instanceof Refused)) throw error;
          end(error.status);
        }
      }
      void handle().catch(() => end(503));
    },
  );
  server.once("close", () => store.close());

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
    guard(() => {
      // An in-flight response has no authority over a refreshed or revoked registration.
      const row = store.byId(app.id, id);
      if (!row || row.sub.revision !== sub.revision) return;
      if (result === "invalid") store.remove(id);
      else {
        store.rewrite(app.id, { ...row, sub: { ...row.sub, retry: true } });
        store.enqueue(id);
      }
    });
  }
  async function drain(app: App) {
    if (!enabled) return;
    const time = now();
    // One wake per token per window, however many of its buckets changed. A retry waits 15 minutes.
    const queued = pages(app.id, store.queued);
    while (healthy) {
      // Advancing the iterator reads the high-water ID and decrypts a page.
      const { value: page, done } = guard(() => queued.next());
      if (done) return;
      const due = page.filter((row) => row.sub.last + (row.sub.retry ? 15 : 30) * minute <= time);
      for (let i = 0; i < due.length && healthy; i += 16) {
        // Consume the attempt before network I/O. A crash can lose a generic wake,
        // but cannot replay it or let a concurrent refresh inherit an in-flight send.
        const batch = guard(() =>
          due.slice(i, i + 16).flatMap(({ id }) => {
            const row = store.byId(app.id, id);
            if (!row) return [];
            store.dequeue(id);
            const retry = !!row.sub.retry;
            const sub = { ...row.sub, last: now(), retry: false };
            store.rewrite(app.id, { ...row, sub });
            return [{ id, sub, retry }];
          }),
        );
        await Promise.all(batch.map(({ id, sub, retry }) => deliver(app, id, sub, retry)));
      }
    }
  }
  let busy = false;
  async function tick() {
    if (busy || !healthy) return;
    busy = true;
    try {
      if (now() - swept >= 60 * minute) sweep();
      await Promise.all(apps.map(drain));
    } finally {
      busy = false;
    }
  }
  return { server, tick };
}
