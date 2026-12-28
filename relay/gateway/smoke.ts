import { strict as assert } from "node:assert";
import { once } from "node:events";
import { readFileSync } from "node:fs";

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
  const { lease, ...event } = await ask({ type: "next" });
  assert.deepEqual(event, delivery);
  assert.equal((await ask({ type: "ack", id: event.id, lease })).type, "ok");
  peer.close();
}
