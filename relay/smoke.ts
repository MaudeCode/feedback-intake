import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";

const app = "example.test";
const environment = "sandbox";
if (process.argv[2] === "verify") {
  const headers = {
    "content-type": "application/json",
    authorization: "Bearer " + randomBytes(32).toString("hex"),
  };
  for (const [route, fields] of [
    ["register", { token: randomBytes(32).toString("hex"), prefixes: [""] }],
    ["unsubscribe", {}],
  ] as const) {
    const response = await fetch("http://127.0.0.1:8080/v1/" + route, {
      method: "POST",
      headers,
      body: JSON.stringify({ app, environment, ...fields }),
    });
    assert.equal(response.status, 204);
  }
} else {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const signingKey = privateKey.export({ type: "pkcs8", format: "pem" });
  writeFileSync("/tmp/key", randomBytes(32).toString("hex"));
  writeFileSync(
    "/tmp/apps",
    JSON.stringify([
      {
        topic: app,
        signalKey: randomBytes(32).toString("hex"),
        providers: [{ environment, team: "AAAAAAAAAA", keyId: "BBBBBBBBBB", signingKey }],
      },
    ]),
  );
}
