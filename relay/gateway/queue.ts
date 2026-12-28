import { randomUUID } from "node:crypto";
import { statfsSync } from "node:fs";
import { app, publication } from "./changelog.ts";
import type { DatabaseSync } from "node:sqlite";

export type Delivery = {
  id: string;
  route: string;
  provider: "apple" | "github";
  headers: Record<string, string>;
  body: string;
};

const attempts = 8;
const leaseMs = 30_000;

// Only this queue's two processes open the local file. Never hold the writer lock across I/O to a peer.
export function openQueue(db: DatabaseSync, now: () => number, capacity: number) {
  if (!Number.isSafeInteger(capacity) || capacity < 1) throw new Error("invalid capacity");
  const path = db.location();
  if (!path || db.prepare("PRAGMA journal_mode=WAL").get()?.journal_mode !== "wal")
    throw new Error("local WAL storage required");
  db.exec(`
    PRAGMA synchronous=FULL;
    PRAGMA temp_store=MEMORY;
    PRAGMA secure_delete=ON;
    CREATE TABLE IF NOT EXISTS changelogs (
      app TEXT PRIMARY KEY, revision INTEGER NOT NULL, etag TEXT NOT NULL, body TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS deliveries (
      id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT,
      due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      lease TEXT, expires INTEGER
    ) STRICT;
    CREATE INDEX IF NOT EXISTS ready ON deliveries(due) WHERE payload IS NOT NULL;
  `);
  function transaction<T>(fn: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec("ROLLBACK");
      throw error;
    }
  }

  function changelog() {
    return db.prepare("SELECT revision,etag,body FROM changelogs WHERE app=?").get(app) as
      | { revision: number; etag: string; body: string }
      | undefined;
  }

  const pending = "payload IS NOT NULL";
  const available = `${pending} AND attempts < ${attempts} AND due <= ?`;
  const failed = `${pending} AND attempts >= ${attempts} AND (lease IS NULL OR expires <= ?)`;
  return {
    changelog,
    publish(cmd: Record<string, unknown>) {
      const next = publication(cmd);
      if (!next) return { type: "invalid" };
      return transaction(() => {
        const current = changelog();
        if (current && next.revision <= current.revision) {
          const same = next.revision === current.revision && next.body === current.body;
          return {
            type: same ? "published" : "stale",
            revision: current.revision,
            etag: current.etag,
          };
        }
        if (current && !next.retains(current.body)) return { type: "invalid" };
        db.prepare("INSERT OR REPLACE INTO changelogs(app,revision,etag,body) VALUES(?,?,?,?)").run(
          app,
          next.revision,
          next.etag,
          next.body,
        );
        return { type: "published", revision: next.revision, etag: next.etag };
      });
    },
    accept(delivery: Delivery, digest: string) {
      return transaction(() => {
        const prior = db.prepare("SELECT digest FROM deliveries WHERE id=?").get(delivery.id);
        if (prior) return prior.digest === digest ? 202 : 409;
        const { bavail, bsize } = statfsSync(path);
        // Leave space for WAL growth, checkpoints and draining the existing backlog.
        if (
          bavail * bsize < 64 * 1024 * 1024 ||
          Number(db.prepare(`SELECT count(*) AS n FROM deliveries WHERE ${pending}`).get()!.n) >=
            capacity
        )
          return 503;
        db.prepare("INSERT INTO deliveries(id,digest,payload,due) VALUES(?,?,?,?)").run(
          delivery.id,
          digest,
          JSON.stringify(delivery),
          now(),
        );
        return 202;
      });
    },
    claim() {
      return transaction(() => {
        const time = now();
        const row = db
          .prepare(
            `SELECT id,payload,attempts FROM deliveries WHERE ${available} ORDER BY due LIMIT 1`,
          )
          .get(time);
        if (!row) return { type: "empty" };
        const lease = randomUUID();
        const expires = time + leaseMs;
        // Schedule the retry before sending, so a crash consumes an attempt too.
        const backoff = 1000 * 2 ** Number(row.attempts);
        db.prepare(
          "UPDATE deliveries SET attempts=attempts+1,lease=?,expires=?,due=? WHERE id=?",
        ).run(lease, expires, expires + backoff, row.id);
        return { type: "delivery", lease, ...JSON.parse(String(row.payload)) };
      });
    },
    finish(id: string, lease: string, ack: boolean) {
      // An expired receipt must never clear another worker's claim, including after manual replay.
      const update = ack ? "payload=NULL" : "due=due-expires+?";
      const time = now();
      const result = db
        .prepare(`UPDATE deliveries SET ${update},lease=NULL,expires=NULL
        WHERE id=? AND lease=? AND expires>?`)
        .run(...(ack ? [] : [time]), id, lease, time);
      return result.changes === 1;
    },
    failures() {
      return db.prepare(`SELECT id FROM deliveries WHERE ${failed}`).all(now());
    },
    replay(id: string) {
      const time = now();
      return (
        db
          .prepare(
            `UPDATE deliveries SET attempts=0,lease=NULL,expires=NULL,due=? WHERE id=? AND ${failed}`,
          )
          .run(time, id, time).changes === 1
      );
    },
    probe() {
      db.prepare("SELECT 1 FROM deliveries LIMIT 1").get();
    },
  };
}
