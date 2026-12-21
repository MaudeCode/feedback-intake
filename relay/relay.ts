import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { openStore, type State, type Subscription } from "./store.ts";

export type Route = {
  environment: "sandbox" | "production";
  topic: string;
  send: (token: string, expiration: number) => Promise<"sent" | "invalid" | "retry" | "failed">;
};

export type App = { id: string; signalKey: Buffer; routes: Route[] };

const minute = 60_000;
const lifetime = 30 * 24 * 60 * minute;
const secret = /^[a-f0-9]{64}$/;
const validSecret = (value: unknown): value is string =>
  typeof value === "string" && secret.test(value);
const digest = (value: string) => createHash("sha256").update(value).digest("hex");

function mutate(
  action: string,
  body: Record<string, unknown>,
  credential: string,
  app: App,
  state: State,
  now: number,
) {
  const { environment, token, nextCapability, generation } = body;
  const exact = (...keys: string[]) =>
    Object.keys(body).length === keys.length && keys.every((key) => Object.hasOwn(body, key));
  if (action === "signal") {
    if (
      !exact("app", "generation") ||
      typeof generation !== "number" ||
      !Number.isSafeInteger(generation) ||
      generation < 1
    )
      return 400;
    const signature = createHmac("sha256", app.signalKey)
      .update(`v1\n${app.id}\n${generation}`)
      .digest();
    if (!timingSafeEqual(signature, Buffer.from(credential, "hex"))) return 401;
    if (generation <= state.generation) return 409;
    state.generation = generation;
    state.pending = true;
    return 202;
  }
  if (
    !app.routes.some((route) => route.environment === environment) ||
    typeof environment !== "string"
  )
    return 400;
  const owner = digest(credential);
  const scoped = state.devices.filter((device) => device.environment === environment);
  const current = scoped.find((device) => device.owner === owner);
  if (action === "unsubscribe") {
    if (!exact("app", "environment")) return 400;
    if (!current) return 403;
    state.devices.splice(state.devices.indexOf(current), 1);
    return 204;
  }
  if (
    !exact(
      "app",
      "environment",
      "token",
      ...(action === "refresh" && nextCapability !== undefined ? ["nextCapability"] : []),
    ) ||
    typeof token !== "string" ||
    token === credential ||
    token === nextCapability ||
    (current && current.token === nextCapability) ||
    !/^(?:[0-9a-f]{2}){16,256}$/.test(token) ||
    (nextCapability !== undefined && !validSecret(nextCapability))
  )
    return 400;
  if (action === "refresh" && !current) return 403;
  if (action === "register" && current && current.token !== token) return 403;
  const next = nextCapability === undefined ? owner : digest(nextCapability);
  if (
    scoped.some((device) => device !== current && (device.token === token || device.owner === next))
  )
    return 403;
  const updated = { ...current, owner: next, token, environment, expires: now + lifetime };
  if (current) state.devices[state.devices.indexOf(current)] = updated;
  else {
    if (state.devices.length >= 4096) return 429;
    state.devices.push(updated);
  }
  return 204;
}

export function createRelay(options: {
  apps: App[];
  key: Buffer;
  path: string;
  enabled: boolean;
  now: () => number;
}) {
  const { apps, key, path, enabled, now } = options;
  const store = openStore(
    path,
    key,
    apps.map((app) => app.id),
  );
  const metrics = { sent: 0, invalid: 0, retry: 0, failed: 0 };
  let healthy = true;
  const save = (app: App) => {
    try {
      store.save(app.id);
    } catch {
      healthy = false;
      throw new Error("storage unavailable");
    }
  };
  function active(app: App) {
    const state = store.states.get(app.id)!;
    const time = now();
    const kept = state.devices.filter(
      (d) => d.expires > time && app.routes.some((r) => r.environment === d.environment),
    );
    if (kept.length !== state.devices.length) {
      state.devices = kept;
      save(app);
    }
    return state;
  }
  for (const app of apps) {
    const state = active(app);
    if (!enabled) {
      state.pending = false;
      for (const device of state.devices) {
        delete device.due;
        delete device.retry;
      }
      save(app);
    }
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
        const credential = /^Bearer ([a-f0-9]{64})$/.exec(request.headers.authorization ?? "")?.[1];
        if (!credential) return end(401);
        if (request.headers["content-type"] !== "application/json") return end(415);
        const length = Number(request.headers["content-length"]);
        if (!Number.isSafeInteger(length) || length < 1 || length > 1024) return end(413);
        const chunks: Buffer[] = [];
        for await (const chunk of request) chunks.push(chunk);
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString());
        } catch {
          return end(400);
        }
        const app = apps.find((a) => a.id === body?.app);
        if (!app) return end(400);
        if (!healthy) return end(503);
        const result = mutate(action, body, credential, app, active(app), now());
        if (result < 300) save(app);
        end(result);
      }
      void handle().catch(() => end(503));
    },
  );
  server.once("close", () => store.close());

  async function deliver(app: App, state: State, device: Subscription, retry: boolean) {
    if (device.expires <= now()) return;
    const route = app.routes.find((r) => r.environment === device.environment)!;
    const expiration = Math.floor(Math.min(now() + 5 * minute, device.expires) / 1000);
    let result: Awaited<ReturnType<Route["send"]>>;
    try {
      result = await route.send(device.token, expiration);
    } catch {
      result = "retry";
    }
    if (result === "retry" && retry) result = "failed";
    metrics[result]++;
    // An in-flight response has no authority over a refreshed or revoked registration.
    const index = state.devices.indexOf(device);
    if (index < 0) return;
    if (result === "invalid") state.devices.splice(index, 1);
    else if (result === "retry") {
      device.due = now() + 15 * minute;
      device.retry = true;
    }
  }
  async function drain(app: App) {
    const state = active(app);
    const time = now();
    if (!enabled) return;
    if (state.pending && state.next <= time) {
      state.pending = false;
      state.next = time + 30 * minute;
      for (const device of state.devices) {
        device.due = time;
        delete device.retry;
      }
      save(app);
    }
    const due = state.devices.filter((d) => d.due !== undefined && d.due <= time);
    for (let i = 0; i < due.length && healthy; i += 16) {
      // Consume the attempt before network I/O. A crash can lose a generic wake,
      // but cannot replay it or let a concurrent refresh inherit an in-flight send.
      const batch = due
        .slice(i, i + 16)
        .filter((device) => state.devices.includes(device))
        .map((device) => {
          const retry = !!device.retry;
          delete device.due;
          delete device.retry;
          return { device, retry };
        });
      save(app);
      await Promise.all(batch.map(({ device, retry }) => deliver(app, state, device, retry)));
      save(app);
    }
  }
  let busy = false;
  async function tick() {
    if (busy || !healthy) return;
    busy = true;
    try {
      await Promise.all(apps.map(drain));
    } finally {
      busy = false;
    }
  }
  return { server, tick };
}
