import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { get } from "node:https";
import { readFileSync } from "node:fs";

async function connect(i: number) {
  const token = readFileSync("/config/peer-" + (i ? "b" : "a"), "utf8").trim();
  const peer = new WebSocket("wss://localhost:" + (i ? 12443 : 11443) + "/v1/pipeline", {
    headers: { authorization: "Bearer " + token },
  });
  await once(peer, "open");
  const ask = async (cmd: object) => {
    const response = once(peer, "message", { signal: AbortSignal.timeout(10000) });
    peer.send(JSON.stringify({ v: 1, ...cmd }));
    return JSON.parse((await response)[0].data);
  };
  return { peer, ask };
}

const fixtures = JSON.parse(readFileSync("/v1.json", "utf8"));
for (const [i, { delivery }] of fixtures.entries()) {
  const post = async (path: string, body: Buffer) => {
    const response = await fetch("https://localhost" + path, {
      method: "POST",
      headers: { "content-type": "application/json", ...delivery.headers },
      body,
    });
    await response.arrayBuffer();
    return response.status;
  };
  const body = Buffer.from(delivery.body, "base64");
  for (const path of [
    delivery.route + "?x",
    delivery.route + "/",
    "/v1/pipeline",
    "/webhooks/apple/43",
    "/metrics",
    "/v1/signal",
  ])
    assert.equal(await post(path, body), 404);
  assert.equal(await post(delivery.route, Buffer.from("{}")), 401);
  if (delivery.provider === "apple")
    assert.equal(await post(delivery.route, Buffer.alloc(65537)), 413);
  assert.equal(await post(delivery.route, body), 202);
  const { peer, ask } = await connect(i);
  const { lease, ...event } = await ask({ type: "next" });
  assert.deepEqual(event, delivery);
  assert.equal((await ask({ type: "ack", id: event.id, lease })).type, "ok");
  peer.close();
}

const endpoint = "https://localhost/api/builds/v1/";
const feed = "https://localhost/changelog/v1/xenon";
assert.equal((await fetch(feed)).status, 503);
for (const url of [
  feed + "/events",
  feed + "?x",
  endpoint + "notes/history/",
  endpoint + "snapshot?x",
  endpoint + "preview?sha=bad",
  endpoint + "%73napshot",
  "https://localhost/livez",
]) {
  assert.equal((await fetch(url)).status, 404, url);
}
const upgrade = await new Promise((resolve, reject) => {
  const request = get(
    endpoint + "snapshot",
    {
      headers: { connection: "Upgrade", upgrade: "websocket" },
      signal: AbortSignal.timeout(10000),
    },
    (res) => {
      res.resume();
      resolve(res.statusCode);
    },
  );
  request.on("error", reject);
  request.on("upgrade", (_, socket) => {
    socket.destroy();
    resolve(101);
  });
});
assert.equal(upgrade, 404);
const bytes = Buffer.from(JSON.stringify(JSON.parse(readFileSync("/public.json", "utf8"))));
const etag = '"' + createHash("sha256").update(bytes).digest("hex").slice(0, 32) + '"';
const first = await connect(0);
assert.equal((await first.ask({ type: "live" })).revision, 0);
assert.equal(
  (
    await first.ask({
      type: "publish",
      app: "xenon",
      revision: 1,
      etag,
      body: bytes.toString("base64"),
    })
  ).type,
  "published",
);
const second = await connect(1);
assert.equal((await second.ask({ type: "live" })).etag, etag);
const publicRead = await fetch(feed);
assert.equal(publicRead.headers.get("etag"), etag);
assert.equal(await publicRead.text(), bytes.toString());
const sha = "a".repeat(40);
const authorization = "Bearer synthetic";
for (const { peer } of [first, second]) {
  peer.addEventListener("message", (event) => {
    const cmd = JSON.parse(event.data);
    assert.equal(cmd.headers.authorization, authorization);
    assert.equal(cmd.type, "request");
    peer.send(
      JSON.stringify({
        v: 1,
        type: "response",
        id: cmd.id,
        status: 200,
        headers: { "content-type": "application/json" },
        body: Buffer.from(JSON.stringify([cmd.op, cmd.sha])).toString("base64"),
      }),
    );
  });
}
const signal = AbortSignal.timeout(10000);
for (const [method, path, op] of [
  ["GET", "preview?sha=" + sha, "preview"],
  ["GET", "snapshot", "snapshot"],
  ["GET", "notes", "notes"],
  ["GET", "notes/history", "notes/history"],
  ["POST", "notes", "writeNotes"],
  ["POST", "reserve", "reserve"],
  ["POST", "receipt", "receipt"],
]) {
  let result;
  do {
    result = await fetch(endpoint + path, { method, headers: { authorization }, signal });
    // The first active health probe after both connections may still be pending.
    if (result.status === 503) await result.arrayBuffer();
  } while (op === "preview" && result.status === 503);
  assert.equal(result.status, 200, path);
  assert.deepEqual(await result.json(), [op, op === "preview" ? sha : null]);
}
first.peer.close();
second.peer.close();
