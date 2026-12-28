import { randomUUID } from "node:crypto";
import type { Duplex } from "node:stream";
import { decodeBody } from "./changelog.ts";

const deadlineMs = 10000;
export const messageLimit = 2 * 1024 * 1024;

export function operation(method: string | undefined, route: string) {
  const read =
    /^\/api\/builds\/v1\/(preview(?:\?sha=([a-f0-9]{40}))?|snapshot|notes|notes\/history)$/.exec(
      route,
    );
  if (method === "GET" && read) return read[2] ? { op: "preview", sha: read[2] } : { op: read[1] };
  const write = /^\/api\/builds\/v1\/(reserve|receipt|notes)$/.exec(route);
  if (method === "POST" && write) return { op: write[1] === "notes" ? "writeNotes" : write[1] };
}

function response(cmd: Record<string, unknown>) {
  const { status, headers } = cmd;
  if (
    Object.keys(cmd).length !== 6 ||
    typeof status !== "number" ||
    !Number.isInteger(status) ||
    status < 200 ||
    status > 599 ||
    (status >= 300 && status < 400) ||
    !headers ||
    typeof headers !== "object" ||
    Array.isArray(headers) ||
    Buffer.byteLength(JSON.stringify(headers)) > 16384
  )
    throw new Error();
  const outgoing: Record<string, string> = { "cache-control": "no-store" };
  for (const [name, value] of Object.entries(headers)) {
    if (typeof value !== "string" || !/^[ -~]+$/.test(value)) throw new Error();
    if (name === "content-type" && /^application\/json(?:; *charset=utf-8)?$/i.test(value))
      outgoing[name] = value;
    else if (name !== "cache-control" || value.toLowerCase() !== "no-store") throw new Error();
  }
  return { status, headers: outgoing, body: decodeBody(cmd.body) };
}

type Reply = ReturnType<typeof response>;
type Flight = { deadline: number; finish: (reply?: Reply) => void };

export function livePool() {
  const peers = new Map<Duplex, { send: (cmd: object) => void; pending: Map<string, Flight> }>();
  const available = (socket: Duplex) =>
    socket.writable &&
    !socket.destroyed &&
    !socket.writableNeedDrain &&
    peers.get(socket)!.pending.size < 8;
  return {
    healthy: () => [...peers.keys()].some(available),
    attach(socket: Duplex, send: (cmd: object) => void) {
      const pending = new Map<string, Flight>();
      peers.set(socket, { send, pending });
      socket.once("close", () => {
        peers.delete(socket);
        for (const flight of pending.values()) flight.finish();
      });
      return (cmd: Record<string, unknown>) => {
        if (typeof cmd.id !== "string") throw new Error();
        const flight = pending.get(cmd.id);
        if (!flight) return;
        const result = response(cmd);
        if (Date.now() >= flight.deadline) socket.destroy();
        else flight.finish(result);
      };
    },
    request(input: object, signal: AbortSignal) {
      if (signal.aborted) return;
      const id = randomUUID();
      for (const [socket, peer] of peers) {
        if (!available(socket)) continue;
        // Rotate only after selection. Once write starts the result is ambiguous,
        // including a false return (backpressure). Never replay it here.
        peers.delete(socket);
        peers.set(socket, peer);
        return new Promise<Reply | undefined>((resolve) => {
          const finish = (result?: Reply) => {
            clearTimeout(timer);
            signal.removeEventListener("abort", cancel);
            peer.pending.delete(id);
            resolve(result);
          };
          const cancel = () => finish();
          const timer = setTimeout(() => {
            socket.destroy();
            finish();
          }, deadlineMs);
          signal.addEventListener("abort", cancel, { once: true });
          peer.pending.set(id, { deadline: Date.now() + deadlineMs, finish });
          try {
            peer.send({ type: "request", id, ...input });
          } catch {
            socket.destroy();
            finish();
          }
        });
      }
    },
  };
}
