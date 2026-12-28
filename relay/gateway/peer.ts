import { createHash, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { isUtf8 } from "node:buffer";
import type { Duplex } from "node:stream";
import { app } from "./changelog.ts";
import { livePool, messageLimit } from "./live.ts";
import type { openQueue } from "./queue.ts";

type Queue = ReturnType<typeof openQueue>;
const maxControl = 1024;

// RFC 6455 without extensions. Bound fragmented messages across interleaved ping/pong.
function frame(op: number, body: Buffer) {
  const prefix = Buffer.alloc(body.length < 126 ? 2 : body.length <= 65535 ? 4 : 10);
  prefix[0] = 0x80 | op;
  if (prefix.length === 2) prefix[1] = body.length;
  else if (prefix.length === 4) {
    prefix[1] = 126;
    prefix.writeUInt16BE(body.length, 2);
  } else {
    prefix[1] = 127;
    prefix.writeBigUInt64BE(BigInt(body.length), 2);
  }
  return Buffer.concat([prefix, body]);
}

function serve(
  socket: Duplex,
  head: Buffer,
  queue: Queue,
  live: ReturnType<typeof livePool>,
  workers: Map<Duplex, string>,
  identity: string,
) {
  let input: Buffer = Buffer.alloc(0);
  let incomplete: Buffer | undefined;
  let partial: Buffer[] = [];
  let length = 0;
  let monitor = false;
  let worker = false;
  let respond: ReturnType<typeof live.attach> | undefined;
  function send(cmd: object) {
    const data = Buffer.from(JSON.stringify({ v: 1, ...cmd }));
    if (data.length > messageLimit || socket.writableLength + data.length > messageLimit)
      throw new Error();
    socket.write(frame(1, data));
  }
  let work: { id: string; lease: string } | undefined;
  function message(body: Buffer) {
    if (!isUtf8(body)) throw new Error();
    const cmd = JSON.parse(body.toString());
    if (cmd?.v !== 1) throw new Error();
    if (respond) {
      if (cmd.type === "response") return respond(cmd);
      if (cmd.type === "publish") return queue.publish(cmd);
      throw new Error();
    }
    if (!worker && (cmd.type === "health" || cmd.type === "replay")) {
      monitor = true;
      const { scope, id, generation, after } = cmd;
      if (
        scope !== null &&
        (!scope ||
          Object.keys(scope).length !== 2 ||
          typeof scope.repository !== "string" ||
          !/^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/.test(scope.repository) ||
          (scope.appId !== null &&
            (typeof scope.appId !== "string" || !/^[0-9]{1,32}$/.test(scope.appId))))
      )
        throw new Error();
      const validId = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
      if (
        cmd.type === "health" &&
        Object.keys(cmd).length === 4 &&
        (after === null || validId(after))
      ) {
        return {
          type: "health",
          peers: [...new Set(workers.values())].sort(),
          ...queue.health(scope, after),
        };
      }
      if (
        cmd.type === "replay" &&
        Object.keys(cmd).length === 5 &&
        validId(id) &&
        Number.isSafeInteger(generation) &&
        generation >= 0
      )
        return { type: queue.replay(id, generation, scope) ? "queued" : "stale", id };
      throw new Error();
    }
    if (monitor) throw new Error();
    if (!worker && cmd.type === "live" && Object.keys(cmd).length === 2) {
      const current = queue.changelog();
      respond = live.attach(socket, send);
      return {
        type: "ready",
        app,
        revision: current?.revision ?? 0,
        etag: current?.etag ?? null,
      };
    }
    worker = true;
    if (cmd.type === "next" && !work && Object.keys(cmd).length === 2) {
      const item = queue.claim();
      workers.set(socket, identity);
      if (item.type === "delivery") work = { id: item.id, lease: item.lease };
      return item;
    }
    if (
      work &&
      (cmd.type === "ack" || cmd.type === "retry") &&
      Object.keys(cmd).length === 4 &&
      cmd.id === work.id &&
      cmd.lease === work.lease
    ) {
      const ok = queue.finish(work.id, work.lease, cmd.type === "ack");
      work = undefined;
      return { type: ok ? "ok" : "stale", id: cmd.id };
    }
    throw new Error();
  }

  function receive(data: Buffer) {
    try {
      // Once the frame length is known, fill it in place. Recopying a large
      // accumulated response on each network read makes small chunks expensive.
      if (incomplete) {
        const size = input.length + data.copy(incomplete, input.length);
        data = data.subarray(size - input.length);
        input = incomplete.subarray(0, size);
        if (size < incomplete.length) return;
        incomplete = undefined;
      }
      if (data.length) input = input.length ? Buffer.concat([input, data]) : data;
      while (input.length >= 2) {
        const op = input[0] & 15;
        const fin = !!(input[0] & 128);
        if (input[0] & 112 || !(input[1] & 128)) throw new Error();
        let size = input[1] & 127,
          start = 2;
        if (op >= 8 && (!fin || size > 125)) throw new Error();
        if (size === 127) {
          if (input.length < 10) return;
          size = Number(input.readBigUInt64BE(2));
          if (size <= 65535) throw new Error();
          start = 10;
        }
        if (size === 126) {
          if (input.length < 4) return;
          size = input.readUInt16BE(2);
          if (size < 126) throw new Error();
          start = 4;
        }
        if (op < 8 && size + length > (respond ? messageLimit : maxControl)) throw new Error();
        if (input.length < start + 4 + size) {
          incomplete = Buffer.allocUnsafe(start + 4 + size);
          input.copy(incomplete);
          return;
        }
        const body = input.subarray(start + 4, start + 4 + size);
        for (let i = 0; i < size; i++) body[i] ^= input[start + (i % 4)];
        input = input.subarray(start + 4 + size);
        if (op === 8) {
          socket.off("data", receive);
          socket.end(frame(8, Buffer.alloc(0)));
          return;
        }
        if (op === 9) socket.write(frame(10, body));
        else if (op !== 10) {
          if (op !== (partial.length ? 0 : 1) || partial.length >= 1024) throw new Error();
          partial.push(body);
          length += size;
          if (fin) {
            const reply = message(partial.length === 1 ? body : Buffer.concat(partial, length));
            partial = [];
            length = 0;
            if (reply) send(reply);
          }
        }
        if (socket.writableLength > messageLimit) throw new Error();
      }
      if (!input.length) input = Buffer.alloc(0);
    } catch {
      // Refuse malformed messages and leave any uncommitted lease to expire.
      socket.destroy();
    }
  }
  socket.on("data", receive);
  receive(head);
}

export function peerServer(keys: Buffer[], queue: Queue) {
  const live = livePool();
  const workers = new Map<Duplex, string>();
  const peers = new Set<Duplex>();
  const server = createServer({ maxHeaderSize: 4096 }, (_, res) => res.writeHead(404).end());
  server.maxConnections = 16;
  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    req.socket.setTimeout(45_000, () => socket.destroy());
    socket.on("end", () => socket.end());
    const auth = Buffer.from(req.headers.authorization ?? "");
    const key = req.headers["sec-websocket-key"];
    const index = keys.findIndex((k) => k.length === auth.length && timingSafeEqual(k, auth));
    if (
      req.method !== "GET" ||
      req.headersDistinct.authorization?.length !== 1 ||
      req.url !== "/v1/pipeline" ||
      req.headers.upgrade?.toLowerCase() !== "websocket" ||
      req.headers["sec-websocket-version"] !== "13" ||
      !key ||
      !/^[A-Za-z0-9+/]{22}==$/.test(key) ||
      index < 0
    )
      return void socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
    const accept = createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
        accept +
        "\r\n\r\n",
    );
    peers.add(socket);
    socket.on("close", () => peers.delete(socket));
    socket.on("close", () => workers.delete(socket));
    serve(socket, head, queue, live, workers, index === 0 ? "peer-a" : "peer-b");
  });
  return {
    server,
    live,
    disconnect: () => {
      for (const peer of peers) peer.destroy();
    },
  };
}
