import type { ConvexClient } from "convex/browser";
import { makeFunctionReference } from "convex/server";
import type { SourceConfig } from "./config.ts";

const retryMs = 120_000;

type Subscribe = (onIds: (ids: string[]) => void, onError: () => void) => () => void;

const pendingSignal = makeFunctionReference<"query", { token: string; appId?: string }, string[]>(
  "feedback:pendingSignal",
);

export function pendingSubscription(
  client: ConvexClient | undefined,
  source: SourceConfig,
  onSubscribed: () => void,
): Subscribe {
  if (!client) {
    return (onIds) => {
      onIds(["poll"]);
      return () => {};
    };
  }
  const args = source.appId
    ? { token: source.operatorToken, appId: source.appId }
    : { token: source.operatorToken };
  return (onIds, onError) =>
    client.onUpdate(
      pendingSignal,
      args,
      (ids) => {
        onSubscribed();
        onIds(ids);
      },
      onError,
    );
}

export function watch(
  subscribe: Subscribe,
  run: () => Promise<unknown>,
  stop: AbortSignal,
): Promise<number> {
  return new Promise((resolve) => {
    let running = false;
    let again = false;
    let exit: number | undefined;
    let unsubscribe: (() => void) | undefined;
    let done = false;
    const settle = () => {
      if (exit === undefined || running || done || !unsubscribe) return;
      done = true;
      clearInterval(timer);
      unsubscribe();
      resolve(exit);
    };
    const finish = (code: number) => {
      exit ??= code;
      settle();
    };
    const kick = async () => {
      if (exit !== undefined) return;
      if (running) {
        again = true;
        return;
      }
      running = true;
      do {
        again = false;
        await run().catch(() => undefined);
      } while (again && exit === undefined);
      running = false;
      settle();
    };
    const timer = setInterval(() => void kick(), retryMs);
    stop.addEventListener("abort", () => finish(0), { once: true });
    if (stop.aborted) finish(0);
    unsubscribe = subscribe(
      (ids) => {
        if (ids.length) void kick();
      },
      () => {
        console.error("Feedback bridge: pending subscription failed");
        finish(1);
      },
    );
    settle();
  });
}
