import { createHmac, timingSafeEqual } from "node:crypto";

// One reconcile at a time. Triggers during a run share one queued rerun that
// starts after it, so every event is covered by a run that began after it arrived.
export function coalesce(task: () => Promise<void>) {
  let running: Promise<void> | null = null;
  let queued: Promise<void> | null = null;
  const start = () => {
    const run: Promise<void> = task().finally(() => {
      if (running === run) running = null;
    });
    running = run;
    return run;
  };
  return (): Promise<void> => {
    if (!running) return start();
    queued ??= running
      .catch(() => {})
      .then(() => {
        queued = null;
        return start();
      });
    return queued;
  };
}

const same = (a: string, b: string) =>
  Buffer.byteLength(a) === Buffer.byteLength(b) && timingSafeEqual(Buffer.from(a), Buffer.from(b));
const mac = (secret: string, body: string | Buffer) =>
  createHmac("sha256", secret).update(body).digest("hex");

export const triggerPaths = { github: "/v1/triggers/github", kanvil: "/v1/triggers/kanvil" };
export type Secrets = { github: string; kanvil: string };
type Headers = Record<string, string | string[] | undefined>;
const header = (h: Headers, name: string) => {
  const value = h[name];
  return typeof value === "string" ? value : "";
};

// Which verified deliveries start a reconcile. Payloads are never read: the
// reconcile rebuilds every input, so a replayed or reordered event cannot move
// the feed backwards.
export function authorize(
  path: string,
  headers: Headers,
  body: Buffer,
  secrets: Secrets,
  now = Date.now(),
): "run" | "ignore" | "deny" {
  if (path === triggerPaths.github) {
    if (!same(header(headers, "x-hub-signature-256"), "sha256=" + mac(secrets.github, body)))
      return "deny";
    return header(headers, "x-github-event") === "ping" ? "ignore" : "run";
  }
  if (path === triggerPaths.kanvil) {
    const timestamp = header(headers, "kanvil-timestamp");
    if (!/^\d{1,12}$/u.test(timestamp) || Math.abs(now / 1000 - Number(timestamp)) > 300)
      return "deny";
    const signed = Buffer.concat([Buffer.from(timestamp + "."), body]);
    return same(header(headers, "kanvil-signature"), "v1=" + mac(secrets.kanvil, signed))
      ? "run"
      : "deny";
  }
  return "deny";
}
