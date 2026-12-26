import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

export const pageSize = 512;

export type Subscription = {
  environment: string;
  token: string;
  expires: number;
  // Bucket prefixes as bit strings ("" follows every bucket). Only HMAC tags reach the index.
  prefixes: string[];
  // Start of the token's latest wake; the next one waits for its window.
  last: number;
  retry?: boolean;
  // Changes on every register or refresh, so an in-flight send cannot act on its successor.
  revision?: string;
};

// Several relays may share a volume on one host. Each reads and writes in immediate transactions, so nothing that
// decides a write is kept in memory. Each subscription is its own AES-256-GCM row. SQL sees only the public
// app name and keyed HMAC tags of the owner, token and bucket prefixes: equality, never values.
export function openStore(path: string, key: Buffer, ids: string[]) {
  const db = new DatabaseSync(path, { timeout: 5000 });
  const index = Buffer.from(hkdfSync("sha256", key, Buffer.alloc(0), "feedback-relay/index", 32));
  const tag = (...parts: string[]) => createHmac("sha256", index).update(parts.join("\n")).digest();
  function seal(aad: string, value: unknown) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from(aad));
    const body = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), body]);
  }
  function open<T>(aad: string, sealed: unknown): T {
    const data = Buffer.from(sealed as Uint8Array);
    const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
    decipher.setAAD(Buffer.from(aad));
    decipher.setAuthTag(data.subarray(12, 28));
    return JSON.parse(
      Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString(),
    );
  }
  const subAad = (app: string, handle: Buffer) => `sub\n${app}\n${handle.toString("hex")}`;
  const handleOf = (app: string, environment: string, owner: string) =>
    tag("owner", app, environment, owner);

  // Hints only. A cold start or a changed registration falls back to the sealed row.
  const notBefore = new Map<number, number>();
  let version: unknown;
  let statements;
  try {
    db.exec(`
      PRAGMA foreign_keys=ON;
      -- The container has no writable directory for temporary files, and a large insert can need one.
      PRAGMA temp_store=MEMORY;
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=NORMAL;
      PRAGMA auto_vacuum=INCREMENTAL;
    `);
    // Existing non-vacuum databases need a one-time rebuild for the pointer map.
    if (db.prepare("PRAGMA auto_vacuum").get()?.auto_vacuum === 0) db.exec("VACUUM");
    db.exec(`
      CREATE TABLE IF NOT EXISTS apps (id TEXT PRIMARY KEY, sealed BLOB NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS subs (id INTEGER PRIMARY KEY, app TEXT NOT NULL,
        handle BLOB NOT NULL UNIQUE, tag BLOB NOT NULL UNIQUE, sealed BLOB NOT NULL) STRICT;
      CREATE INDEX IF NOT EXISTS subs_app ON subs (app);
      CREATE TABLE IF NOT EXISTS prefixes (tag BLOB NOT NULL,
        sub INTEGER NOT NULL REFERENCES subs (id) ON DELETE CASCADE, PRIMARY KEY (tag, sub)) STRICT, WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS prefixes_sub ON prefixes (sub);
      CREATE TABLE IF NOT EXISTS wake (sub INTEGER PRIMARY KEY REFERENCES subs (id) ON DELETE CASCADE) STRICT;
      -- Avoid counting every row on every refused registration. Startup recounts below.
      CREATE TABLE IF NOT EXISTS totals (app TEXT PRIMARY KEY, n INTEGER NOT NULL) STRICT;
      CREATE TRIGGER IF NOT EXISTS added AFTER INSERT ON subs BEGIN
        INSERT INTO totals VALUES (new.app, 1) ON CONFLICT(app) DO UPDATE SET n=n+1;
      END;
      CREATE TRIGGER IF NOT EXISTS removed AFTER DELETE ON subs BEGIN
        UPDATE totals SET n=n-1 WHERE app=old.app;
      END;
    `);
    statements = {
      version: db.prepare("PRAGMA data_version"),
      app: db.prepare("INSERT OR REPLACE INTO apps VALUES (?,?)"),
      generation: db.prepare("SELECT sealed FROM apps WHERE id=?"),
      insert: db.prepare("INSERT INTO subs (app,handle,tag,sealed) VALUES (?,?,?,?) RETURNING id"),
      update: db.prepare("UPDATE subs SET handle=?,tag=?,sealed=? WHERE id=?"),
      rewrite: db.prepare("UPDATE subs SET sealed=? WHERE id=?"),
      byHandle: db.prepare("SELECT id,handle,sealed FROM subs WHERE handle=?"),
      byTag: db.prepare("SELECT id,handle,sealed FROM subs WHERE tag=?"),
      byId: db.prepare("SELECT app,handle,sealed FROM subs WHERE id=?"),
      remove: db.prepare("DELETE FROM subs WHERE id=?"),
      clearPrefixes: db.prepare("DELETE FROM prefixes WHERE sub=?"),
      addPrefix: db.prepare("INSERT OR IGNORE INTO prefixes VALUES (?,?)"),
      enqueue: db.prepare("INSERT OR IGNORE INTO wake VALUES (?)"),
      enqueuePrefix: db.prepare("INSERT OR IGNORE INTO wake SELECT sub FROM prefixes WHERE tag=?"),
      dequeue: db.prepare("DELETE FROM wake WHERE sub=?"),
      count: db.prepare("SELECT n FROM totals WHERE app=?"),
      lastId: db.prepare("SELECT max(id) AS id FROM subs WHERE app=?"),
      queued: db.prepare(
        "SELECT id FROM wake JOIN subs ON id=wake.sub WHERE app=? AND id>? AND id<=? ORDER BY id LIMIT ?",
      ),
      all: db.prepare(
        "SELECT id,handle,sealed FROM subs WHERE app=? AND id>? AND id<=? ORDER BY id LIMIT ?",
      ),
    };
  } catch (error) {
    db.close();
    throw error;
  }
  const s = statements;

  type Row = { id: number; handle: Buffer; sub: Subscription };
  const read = (app: string, row: Record<string, unknown> | undefined): Row | undefined => {
    if (!row) return undefined;
    const handle = Buffer.from(row.handle as Uint8Array);
    return { id: Number(row.id), handle, sub: open<Subscription>(subAad(app, handle), row.sealed) };
  };
  function rowValues(app: string, handle: Buffer, sub: Subscription) {
    return [
      handle,
      tag("token", app, sub.environment, sub.token),
      seal(subAad(app, handle), sub),
    ] as const;
  }
  function put(app: string, owner: string, sub: Subscription, id?: number) {
    sub = { ...sub, revision: randomBytes(8).toString("hex") };
    const handle = handleOf(app, sub.environment, owner);
    const values = rowValues(app, handle, sub);
    if (id === undefined) id = Number((s.insert.get(app, ...values) as { id: number }).id);
    else s.update.run(...values, id);
    notBefore.delete(id);
    s.clearPrefixes.run(id);
    for (const prefix of sub.prefixes) s.addPrefix.run(tag("prefix", app, prefix), id);
    return id;
  }
  // The owner digest lives only in the handle, so a rewrite that keeps the owner reuses the handle.
  function rewrite(app: string, row: Row) {
    s.rewrite.run(seal(subAad(app, row.handle), row.sub), row.id);
  }
  function transaction<T>(fn: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      // Changes only when another relay committed, which can make any hint wrong.
      const current = s.version.get()!.data_version;
      if (current !== version) notBefore.clear();
      version = current;
      const value = fn();
      db.exec("COMMIT");
      return value;
    } catch (error) {
      if (db.isTransaction) db.exec("ROLLBACK");
      throw error;
    }
  }
  const generationOf = (app: string, sealed: unknown) =>
    open<{ generation: number }>(app, sealed).generation;

  try {
    transaction(() => {
      let authenticated = false;
      for (const { id, sealed } of db.prepare("SELECT id,sealed FROM apps").all()) {
        const app = String(id);
        generationOf(app, sealed);
        if (ids.includes(app)) authenticated = true;
        else db.prepare("DELETE FROM apps WHERE id=?").run(app);
      }
      // Before the first signal there may be no sealed watermark. Authenticate
      // a subscription before purging the last evidence of the storage key.
      const removed = `app NOT IN (${ids.map(() => "?").join(",")})`;
      if (!authenticated) {
        const row = db
          .prepare(`SELECT id,app,handle,sealed FROM subs WHERE ${removed} LIMIT 1`)
          .get(...ids);
        if (row) read(String(row.app), row);
      }
      db.prepare(`DELETE FROM subs WHERE ${removed}`).run(...ids);
      db.exec("DELETE FROM totals; INSERT INTO totals SELECT app, count(*) FROM subs GROUP BY app");
    });
  } catch (error) {
    db.close();
    throw error;
  }

  return {
    transaction,
    generation(app: string) {
      const row = s.generation.get(app);
      return row ? generationOf(app, row.sealed) : 0;
    },
    setGeneration: (app: string, generation: number) =>
      void s.app.run(app, seal(app, { generation })),
    byOwner: (app: string, environment: string, owner: string) =>
      read(app, s.byHandle.get(handleOf(app, environment, owner))),
    byToken: (app: string, environment: string, token: string) =>
      read(app, s.byTag.get(tag("token", app, environment, token))),
    byId(app: string, id: number) {
      const row = s.byId.get(id);
      return row && row.app === app ? read(app, { id, ...row }) : undefined;
    },
    put,
    rewrite,
    notBefore,
    remove(id: number) {
      notBefore.delete(id);
      s.remove.run(id);
    },
    vacuum: () => db.exec("PRAGMA incremental_vacuum(64)"),
    enqueue: (id: number) => void s.enqueue.run(id),
    dequeue: (id: number) => s.dequeue.run(id).changes !== 0,
    // A stored prefix matches every bucket below it, so a coarser registration survives deeper splits.
    signal(app: string, buckets: string[]) {
      const prefixes = new Set<string>();
      for (const bucket of buckets)
        for (let depth = 0; depth <= bucket.length; depth++) prefixes.add(bucket.slice(0, depth));
      for (const prefix of prefixes) s.enqueuePrefix.run(tag("prefix", app, prefix));
    },
    count: (app: string) => Number(s.count.get(app)?.n ?? 0),
    lastId: (app: string) => Number(s.lastId.get(app)?.id ?? 0),
    // Page only IDs. Read the current sealed value once a send slot is available.
    queued: (app: string, after: number, through: number) =>
      s.queued.all(app, after, through, pageSize) as { id: number }[],
    all: (app: string, after: number, through: number) =>
      s.all.all(app, after, through, pageSize).map((row) => read(app, row)!),
    clearQueue: () => void db.exec("DELETE FROM wake"),
    close() {
      db.close();
    },
  };
}

export type Store = ReturnType<typeof openStore>;
