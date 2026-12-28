import { createHash } from "node:crypto";
import { isUtf8 } from "node:buffer";

export const app = "xenon";

export function decodeBody(encoded: unknown) {
  if (typeof encoded !== "string") throw new Error();
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.length > 1024 * 1024 || bytes.toString("base64") !== encoded) throw new Error();
  return bytes;
}

function fields(value: unknown, keys: string[]): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  );
}

function notes(rows: unknown) {
  return (
    Array.isArray(rows) &&
    rows.every(
      (row) =>
        fields(row, ["anchor", "text", "highlights"]) &&
        typeof row.anchor === "string" &&
        /^[0-9a-f]{32}$/.test(row.anchor) &&
        typeof row.text === "string" &&
        Array.isArray(row.highlights) &&
        row.highlights.every((item) => typeof item === "string"),
    )
  );
}

// Match Pipeline's anonymous projection down to the nested delta. Never retain
// arbitrary JSON from a peer, even when the outer response has a valid digest.
function history(body: string) {
  const feed = JSON.parse(body);
  if (
    !fields(feed, ["schema", "versions"]) ||
    feed.schema !== 1 ||
    !Array.isArray(feed.versions) ||
    !feed.versions.length ||
    JSON.stringify(feed) !== body
  )
    throw new Error();
  const versions = new Set<string>();
  const entries = new Map<string, string>();
  const selections = new Map<string, string>();
  const identity = ["number", "channel", "releasedAt"];
  for (const row of feed.versions) {
    if (
      !fields(row, ["version", ...identity, "notes", "active", "history"]) ||
      typeof row.version !== "string" ||
      !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(row.version) ||
      versions.has(row.version) ||
      !notes(row.notes) ||
      typeof row.active !== "boolean" ||
      !Array.isArray(row.history) ||
      !row.history.length
    )
      throw new Error();
    versions.add(row.version);
    for (const item of row.history) {
      if (
        !fields(item, [...identity, "delta"]) ||
        !notes(item.delta) ||
        typeof item.number !== "string" ||
        !/^[1-9]\d{0,14}$/.test(item.number) ||
        (item.channel !== "beta" && item.channel !== "store") ||
        typeof item.releasedAt !== "string" ||
        new Date(item.releasedAt).toISOString() !== item.releasedAt
      )
        throw new Error();
      const id = JSON.stringify([row.version, item.number, item.channel]);
      if (entries.has(id)) throw new Error();
      entries.set(id, JSON.stringify([item.releasedAt, item.delta]));
    }
    const selected = row.history.findLast((item) => item.channel === "store") ?? row.history.at(-1);
    if (
      identity.some((key) => row[key] !== selected[key]) ||
      (row.active && row.channel !== "beta")
    )
      throw new Error();
    selections.set(
      JSON.stringify([row.version, row.number, row.channel]),
      JSON.stringify(row.notes),
    );
  }
  return { entries, selections };
}

export function publication(cmd: Record<string, unknown>) {
  const { revision, etag } = cmd;
  if (
    Object.keys(cmd).length !== 6 ||
    cmd.app !== app ||
    typeof revision !== "number" ||
    !Number.isSafeInteger(revision) ||
    revision <= 0
  )
    return;
  try {
    const bytes = decodeBody(cmd.body);
    const digest = createHash("sha256").update(bytes).digest("hex").slice(0, 32);
    if (typeof etag !== "string" || etag !== '"' + digest + '"' || !isUtf8(bytes)) return;
    const body = bytes.toString();
    const { entries, selections } = history(body);
    return {
      revision,
      etag,
      body,
      retains(prior: string) {
        const old = history(prior);
        for (const [id, data] of old.entries) if (entries.get(id) !== data) return false;
        // A new selection can change the cumulative notes. An eligibility
        // change alone must preserve the selected publication byte for byte.
        for (const [id, data] of old.selections)
          if (selections.has(id) && selections.get(id) !== data) return false;
        return true;
      },
    };
  } catch {
    return;
  }
}
