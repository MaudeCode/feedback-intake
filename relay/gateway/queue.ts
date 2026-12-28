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

type Scope = { repository: string; appId: string | null } | null;

function sourceOf(delivery: Delivery) {
  if (delivery.provider === "apple") return "apple:" + delivery.route.split("/").pop();
  try {
    const name = JSON.parse(Buffer.from(delivery.body, "base64").toString("utf8"))?.repository
      ?.full_name;
    if (typeof name === "string" && /^[a-zA-Z0-9_.-]{1,100}\/[a-zA-Z0-9_.-]{1,100}$/.test(name))
      return name.toLowerCase();
  } catch {
    // A signed but unreadable event remains visible to the operator alone.
  }
  return null;
}

const attempts = 8;
const retention = 7 * 86400_000;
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
  function transaction<T>(fn: () => T, readOnly = false): T {
    db.exec(readOnly ? "BEGIN" : "BEGIN IMMEDIATE");
    try {
      const result = fn();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      if (db.isTransaction) db.exec("ROLLBACK");
      throw error;
    }
  }

  // A rolling update can still receive rows written by the previous copy.
  transaction(() => {
    const columns = db.prepare("PRAGMA table_info(deliveries)").all();
    if (!columns.some((c) => c.name === "received"))
      db.exec(`
      ALTER TABLE deliveries ADD COLUMN received INTEGER;
      ALTER TABLE deliveries ADD COLUMN source TEXT;
      ALTER TABLE deliveries ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
    `);
    db.exec(`CREATE TABLE IF NOT EXISTS successes(source TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT;
      CREATE INDEX IF NOT EXISTS successes_time ON successes(at);
      CREATE TRIGGER IF NOT EXISTS clear_metadata AFTER UPDATE OF payload ON deliveries
        WHEN NEW.payload IS NULL BEGIN
          UPDATE deliveries SET source=NULL,received=NULL WHERE id=NEW.id;
        END;`);
  });
  const pressure = () => {
    const { bavail, bsize } = statfsSync(path);
    return (
      bavail * bsize < 64 * 1024 * 1024 ||
      Number(
        db.prepare("SELECT count(*) AS n FROM deliveries WHERE payload IS NOT NULL").get()!.n,
      ) >= capacity
    );
  };
  function sources(scope: Scope) {
    return scope
      ? [scope.repository.toLowerCase(), scope.appId ? "apple:" + scope.appId : null]
      : [];
  }
  const scoped = (scope: Scope) => (scope ? " AND source IN (?,?)" : "");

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
        if (pressure()) return 503;
        const time = now();
        db.prepare(
          "INSERT INTO deliveries(id,digest,payload,due,received,source) VALUES(?,?,?,?,?,?)",
        ).run(delivery.id, digest, JSON.stringify(delivery), time, time, sourceOf(delivery));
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
      return transaction(() => {
        const time = now();
        const source = ack
          ? db.prepare("SELECT source FROM deliveries WHERE id=?").get(id)?.source
          : null;
        const result = db
          .prepare(`UPDATE deliveries SET ${update},lease=NULL,expires=NULL
        WHERE id=? AND lease=? AND expires>?`)
          .run(...(ack ? [] : [time]), id, lease, time);
        if (ack && result.changes) {
          db.prepare("DELETE FROM successes WHERE at < ?").run(time - retention);
          db.prepare("INSERT OR REPLACE INTO successes(source,at) VALUES(?,?)").run(
            source ?? "",
            time,
          );
        }
        return result.changes === 1;
      });
    },
    failures() {
      return db.prepare(`SELECT id FROM deliveries WHERE ${failed}`).all(now());
    },
    replay(id: string, generation?: number, scope: Scope = null) {
      const time = now();
      return (
        db
          .prepare(`UPDATE deliveries SET attempts=0,lease=NULL,expires=NULL,due=?,generation=generation+1
        WHERE id=? AND ${failed}${scoped(scope)}${generation === undefined ? "" : " AND generation=?"}`)
          .run(time, id, time, ...sources(scope), ...(generation === undefined ? [] : [generation]))
          .changes === 1
      );
    },
    health(scope: Scope, after: string | null) {
      const time = now();
      return transaction(() => {
        const args = sources(scope);
        const filter = scoped(scope);
        const totals = db
          .prepare(`SELECT count(*) AS depth,min(received) AS oldest,
        count(*) FILTER (WHERE attempts BETWEEN 1 AND ${attempts - 1} AND (lease IS NULL OR expires<=?)) AS retrying,
        count(*) FILTER (WHERE ${failed}) AS failed FROM deliveries WHERE ${pending}${filter}`)
          .get(time, time, ...args);
        const failures = db
          .prepare(`SELECT id,generation,source,
         CASE WHEN lease IS NULL THEN 'refused' ELSE 'expired' END AS reason
         FROM deliveries WHERE ${failed}${filter} AND id>? ORDER BY id LIMIT 51`)
          .all(time, ...args, after ?? "");
        const lastSuccess = db
          .prepare(`SELECT max(at) AS at FROM successes WHERE at>=?${filter}`)
          .get(time - retention, ...args)!.at;
        return {
          ...totals,
          lastSuccess,
          pressure: !scope && pressure(),
          failures: failures.slice(0, 50),
          more: failures.length > 50,
        };
      }, true);
    },
    probe() {
      db.prepare("SELECT 1 FROM deliveries LIMIT 1").get();
    },
  };
}
