import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

export type Subscription = {
  owner: string;
  environment: string;
  token: string;
  expires: number;
  due?: number;
  retry?: boolean;
};

export type State = {
  generation: number;
  pending: boolean;
  next: number;
  devices: Subscription[];
};

// One writer per volume. SQLite commits each app's bounded, authenticated snapshot atomically.
// The configured app name is public. No device or delivery data enters a SQL index or journal in clear.
export function openStore(path: string, key: Buffer, ids: string[]) {
  const db = new DatabaseSync(path);
  const states = new Map<string, State>();
  try {
    db.exec("PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT");
    db.exec("CREATE TABLE IF NOT EXISTS apps (id TEXT PRIMARY KEY, sealed BLOB NOT NULL) STRICT");

    for (const { id, sealed } of db.prepare("SELECT id,sealed FROM apps").all()) {
      const data = Buffer.from(sealed as Uint8Array);
      const decipher = createDecipheriv("aes-256-gcm", key, data.subarray(0, 12));
      decipher.setAAD(Buffer.from(String(id)));
      decipher.setAuthTag(data.subarray(12, 28));
      const value = Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]);
      if (ids.includes(String(id))) states.set(String(id), JSON.parse(value.toString()));
      else db.prepare("DELETE FROM apps WHERE id=?").run(id);
    }
  } catch (error) {
    db.close();
    throw error;
  }
  for (const id of ids)
    if (!states.has(id)) states.set(id, { generation: 0, pending: false, next: 0, devices: [] });
  const write = db.prepare("INSERT OR REPLACE INTO apps VALUES (?,?)");
  return {
    states,
    save(id: string) {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      cipher.setAAD(Buffer.from(id));
      const body = cipher.update(JSON.stringify(states.get(id)));
      const tail = cipher.final();
      write.run(id, Buffer.concat([iv, cipher.getAuthTag(), body, tail]));
    },
    close() {
      db.close();
    },
  };
}
