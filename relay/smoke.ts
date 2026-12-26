import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { openStore } from "./store.ts";

const app = "example.test";
const environment = "sandbox";
// `fill` stores 40,000 devices, enough for SQLite to need temporary space. Without arguments, write a throwaway
// configuration. Otherwise send these requests as one device, so relays on the same volume can each check what the
// other stored.
const routes = process.argv.slice(2);
if (routes[0] === "fill") {
  const store = openStore("/data/db", randomBytes(32), [app]);
  const random = () => randomBytes(32).toString("hex");
  for (let i = 0; i < 40_000; i++)
    store.transaction(() =>
      store.put(app, random(), {
        environment,
        token: random(),
        expires: 1,
        prefixes: [""],
        last: 0,
      }),
    );
  store.close();
} else if (routes.length) {
  const headers = {
    "content-type": "application/json",
    authorization: "Bearer " + "12".repeat(32),
  };
  for (const route of routes) {
    const fields = route === "unsubscribe" ? {} : { token: "ab".repeat(32), prefixes: [""] };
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
