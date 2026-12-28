import { createHash, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { isUtf8 } from "node:buffer";
import type { Duplex } from "node:stream";
import type { openQueue } from "./queue.ts";

type Queue = ReturnType<typeof openQueue>;
const maxControl = 1024;

// RFC 6455, no extensions. Pipeline sends only small JSON control messages. Support
// fragmentation and interleaved ping/pong, and cap both the reassembled input and output.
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

function serve(socket: Duplex, head: Buffer, queue: Queue) {
  let input = Buffer.alloc(0);
  let partial: Buffer | undefined;
  let work: { id: string; lease: string } | undefined;
  function message(body: Buffer) {
    if (!isUtf8(body)) throw new Error();
    const cmd = JSON.parse(body.toString());
    if (cmd?.v !== 1) throw new Error();
    if (cmd.type === "next" && !work && Object.keys(cmd).length === 2) {
      const item = queue.claim();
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
      input = Buffer.concat([input, data]);
      while (input.length >= 2) {
        const op = input[0] & 15;
        const fin = !!(input[0] & 128);
        if (input[0] & 112 || !(input[1] & 128)) throw new Error();
        let size = input[1] & 127,
          start = 2;
        if (size === 127 || (op >= 8 && (!fin || size > 125))) throw new Error();
        if (size === 126) {
          if (input.length < 4) return;
          size = input.readUInt16BE(2);
          if (size < 126 || size > maxControl) throw new Error();
          start = 4;
        }
        if (input.length < start + 4 + size) return;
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
          if (op !== (partial ? 0 : 1)) throw new Error();
          const full: Buffer = partial ? Buffer.concat([partial, body]) : body;
          if (full.length > maxControl) throw new Error();
          partial = fin ? undefined : full;
          if (fin) socket.write(frame(1, Buffer.from(JSON.stringify({ v: 1, ...message(full) }))));
        }
        if (socket.writableLength > 2 * 1024 * 1024) throw new Error();
      }
    } catch {
      // Refuse malformed messages and leave any uncommitted lease to expire.
      socket.destroy();
    }
  }
  socket.on("data", receive);
  receive(head);
}

export function peerServer(keys: Buffer[], queue: Queue) {
  const peers = new Set<Duplex>();
  const server = createServer({ maxHeaderSize: 4096 }, (_, res) => res.writeHead(404).end());
  server.maxConnections = 16;
  server.on("upgrade", (req, socket, head) => {
    socket.on("error", () => socket.destroy());
    req.socket.setTimeout(45_000, () => socket.destroy());
    socket.on("end", () => socket.end());
    const auth = Buffer.from(req.headers.authorization ?? "");
    const key = req.headers["sec-websocket-key"];
    if (
      req.method !== "GET" ||
      req.url !== "/v1/pipeline" ||
      req.headers.upgrade?.toLowerCase() !== "websocket" ||
      req.headers["sec-websocket-version"] !== "13" ||
      !key ||
      !/^[A-Za-z0-9+/]{22}==$/.test(key) ||
      !keys.some((k) => k.length === auth.length && timingSafeEqual(k, auth))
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
    serve(socket, head, queue);
  });
  return {
    server,
    disconnect: () => {
      for (const peer of peers) peer.destroy();
    },
  };
}
