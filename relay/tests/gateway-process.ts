// Real gateway on disposable ports, with a controlled clock and SQLite faults local to this connection.
import { mock } from "node:test";
import { once } from "node:events";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { gateway } from "../gateway/main.ts";
import { openQueue } from "../gateway/queue.ts";

const dir = process.argv[2];
const db = new DatabaseSync(join(dir, "queue"), { timeout: 3000 });
let now = 0;
const queue = openQueue(db, () => now, 2);
const { server, peer } = gateway(join(dir, "config"), queue);
const listen = async (http: typeof server) => {
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  return (http.address() as { port: number }).port;
};
process.on("message", (command: string | number) => {
  if (typeof command === "number") now = command;
  else if (command === "clock") mock.timers.enable({ apis: ["Date", "setTimeout"], now: 0 });
  else if (command === "expire") mock.timers.tick(10000);
  else if (command === "crash") {
    db.function("crash", () => process.exit(86));
    db.exec("CREATE TEMP TRIGGER crash AFTER INSERT ON deliveries BEGIN SELECT crash(); END");
  } else if (command === "full") {
    db.exec("PRAGMA max_page_count=1");
  } else if (command === "failed") return process.send!(queue.failures());
  else return process.send!(queue.replay(command));
  process.send!("ready");
});
process.send!({ port: await listen(server), ws: await listen(peer.server) });
