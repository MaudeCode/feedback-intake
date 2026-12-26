import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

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

// One writer per volume. Each subscription is its own AES-256-GCM row. SQL sees only the public
// app name and keyed HMAC tags of the owner, token and bucket prefixes: equality, never values.
export function openStore(path: string, key: Buffer, ids: string[]) {
  const db = new DatabaseSync(path);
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
  const generations = new Map<string, number>();

  let statements;
  try {
    db.exec("PRAGMA locking_mode=EXCLUSIVE; PRAGMA foreign_keys=ON; BEGIN EXCLUSIVE; COMMIT");
    db.exec(`
      CREATE TABLE IF NOT EXISTS apps (id TEXT PRIMARY KEY, sealed BLOB NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS subs (id INTEGER PRIMARY KEY, app TEXT NOT NULL,
        handle BLOB NOT NULL UNIQUE, tag BLOB NOT NULL UNIQUE, sealed BLOB NOT NULL) STRICT;
      CREATE INDEX IF NOT EXISTS subs_app ON subs (app);
      CREATE TABLE IF NOT EXISTS prefixes (tag BLOB NOT NULL,
        sub INTEGER NOT NULL REFERENCES subs (id) ON DELETE CASCADE, PRIMARY KEY (tag, sub)) STRICT, WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS prefixes_sub ON prefixes (sub);
      CREATE TABLE IF NOT EXISTS wake (sub INTEGER PRIMARY KEY REFERENCES subs (id) ON DELETE CASCADE) STRICT;
    `);
    statements = {
      app: db.prepare("INSERT OR REPLACE INTO apps VALUES (?,?)"),
      insert: db.prepare("INSERT INTO subs (app,handle,tag,sealed) VALUES (?,?,?,?) RETURNING id"),
      update: db.prepare("UPDATE subs SET handle=?,tag=?,sealed=? WHERE id=?"),
      byHandle: db.prepare("SELECT id,handle,sealed FROM subs WHERE handle=?"),
      byTag: db.prepare("SELECT id,handle,sealed FROM subs WHERE tag=?"),
      byId: db.prepare("SELECT app,handle,sealed FROM subs WHERE id=?"),
      remove: db.prepare("DELETE FROM subs WHERE id=?"),
      clearPrefixes: db.prepare("DELETE FROM prefixes WHERE sub=?"),
      addPrefix: db.prepare("INSERT OR IGNORE INTO prefixes VALUES (?,?)"),
      enqueue: db.prepare("INSERT OR IGNORE INTO wake VALUES (?)"),
      dequeue: db.prepare("DELETE FROM wake WHERE sub=?"),
      queued: db.prepare(
        "SELECT subs.id,handle,sealed FROM wake JOIN subs ON subs.id=wake.sub WHERE app=?",
      ),
      all: db.prepare("SELECT id,handle,sealed FROM subs WHERE app=?"),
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
    s.clearPrefixes.run(id);
    for (const prefix of sub.prefixes) s.addPrefix.run(tag("prefix", app, prefix), id);
    return id;
  }
  // The owner digest lives only in the handle, so a rewrite that keeps the owner reuses the handle.
  function rewrite(app: string, row: Row) {
    s.update.run(...rowValues(app, row.handle, row.sub), row.id);
  }
  function transaction<T>(fn: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const value = fn();
      db.exec("COMMIT");
      return value;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }
  const saveGeneration = (app: string, generation: number) => {
    generations.set(app, generation);
    s.app.run(app, seal(app, { generation }));
  };

  try {
    transaction(() => {
      for (const { id, sealed } of db.prepare("SELECT id,sealed FROM apps").all()) {
        const app = String(id);
        const { generation } = open<{ generation: number }>(app, sealed);
        if (!ids.includes(app)) {
          db.prepare("DELETE FROM apps WHERE id=?").run(app);
          continue;
        }
        saveGeneration(app, generation);
      }
      // Before the first signal there may be no sealed watermark. Authenticate
      // a subscription before purging the last evidence of the storage key.
      const removed = `app NOT IN (${ids.map(() => "?").join(",")})`;
      if (!generations.size) {
        const row = db
          .prepare(`SELECT id,app,handle,sealed FROM subs WHERE ${removed} LIMIT 1`)
          .get(...ids);
        if (row) read(String(row.app), row);
      }
      db.prepare(`DELETE FROM subs WHERE ${removed}`).run(...ids);
      // Before version 1 a registration without prefixes was stored as [""]; drop all of those
      // once. A device that registered [""] itself registers again on its next refresh.
      if (!(db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version) {
        for (const row of db.prepare("SELECT id,app,handle,sealed FROM subs").all()) {
          const { prefixes } = read(String(row.app), row)!.sub;
          if (prefixes.length === 1 && prefixes[0] === "") s.remove.run(row.id);
        }
        db.exec("PRAGMA user_version=1");
      }
    });
  } catch (error) {
    db.close();
    throw error;
  }

  return {
    transaction,
    generation: (app: string) => generations.get(app) ?? 0,
    setGeneration: saveGeneration,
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
    remove: (id: number) => void s.remove.run(id),
    enqueue: (id: number) => void s.enqueue.run(id),
    dequeue: (id: number) => void s.dequeue.run(id),
    // A stored prefix matches every bucket below it, so a coarser registration survives deeper splits.
    signal(app: string, buckets: string[]) {
      const tags = new Set<string>();
      for (const bucket of buckets)
        for (let depth = 0; depth <= bucket.length; depth++)
          tags.add(tag("prefix", app, bucket.slice(0, depth)).toString("hex"));
      const lookup = db.prepare("INSERT OR IGNORE INTO wake SELECT sub FROM prefixes WHERE tag=?");
      for (const value of tags) lookup.run(Buffer.from(value, "hex"));
    },
    queued: (app: string) => s.queued.all(app).map((row) => read(app, row)!),
    all: (app: string) => s.all.all(app).map((row) => read(app, row)!),
    clearQueue: () => void db.exec("DELETE FROM wake"),
    close() {
      db.close();
    },
  };
}

export type Store = ReturnType<typeof openStore>;
