import { neverExpires } from "./contract.ts";

// Input from the restricted feedback-outcome route and distribution.mjs fixes.
// The private target-to-merge binding never appears in the public release data.
type Build = {
  channel: "testflight" | "store";
  version: string;
  number: string;
  sha: string;
  available: boolean;
  publishedAt: string | null;
  anchors: string[];
  hostedAnchors: string[];
};
export type Evidence = {
  appSlug: string;
  observedAt: number;
  main: string;
  consistent: boolean;
  // `fragment` is the changelog fragment's file name, such as XEN-123.json. A link that names one
  // finds its own record by it, and has a null `anchor` when that fragment skipped its note.
  links: {
    targetId: string;
    pr: number;
    commit: string;
    fragment?: string;
    anchor: string | null;
  }[];
  // Targets whose tickets were done without an app change.
  finished?: string[];
  changes: {
    commit: string;
    pr: number | null;
    fragment?: string;
    state: string;
    anchors: string[];
    builds: Build[];
  }[];
};
export type Outcome = {
  reportId: string;
  revision: number;
  disposition: string;
  reason?: string;
  targetId?: string;
  progress?: string;
};
type Stage =
  | "accepted"
  | "ticketCreated"
  | "confirmedExisting"
  | "inProgress"
  | "fixReady"
  | "available"
  | "resolved"
  | "closedWithoutFix";
// Xenon alerts on these stages only; others reach devices on their next refresh.
// `fixReady` waits for `available`, so followers hear about a fix they can install.
const wakes = new Set<Stage>([
  "ticketCreated",
  "confirmedExisting",
  "inProgress",
  "closedWithoutFix",
  "available",
  "resolved",
]);
// A receipt expires this long after its report was settled, and never before.
const retention = 90 * 24 * 60 * 60 * 1000;
type Channel = Pick<Build, "channel" | "version"> & { build: string; note?: string };
type Event = { stage: Stage; reason?: string; channels: Channel[] };
// `outcome` is the lifecycle this history last reconciled, so a run reads only changed ones.
// `closedAt` is when the current stage settled the report, kept only while it does.
type History = { revision: number; events: Event[]; outcome?: Outcome; closedAt?: number };
const sha = /^[a-f0-9]{40}$/u;
const note = /^note-[a-f0-9]{32}$/u;
export const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/u;

function releases(e: Evidence, id: string, now: number): Channel[] | null {
  const links = e.links.filter((l) => l.targetId === id);
  if (links.length !== 1) return null;
  const { pr, commit, fragment, anchor } = links[0];
  if (!Number.isSafeInteger(pr) || pr <= 0 || !sha.test(commit) || !sha.test(e.main)) return null;
  // One merge has a record per changelog fragment; the link's fragment, or without one its note,
  // names the target's own.
  const merge = e.changes.filter((c) => c.commit === commit || c.pr === pr);
  const own = merge.filter((c) =>
    fragment === undefined
      ? anchor !== null && c.anchors.includes(anchor)
      : c.fragment === fragment,
  );
  const change = own[0];
  if (
    merge.some((c) => c.pr !== pr || c.commit !== commit) ||
    own.length !== 1 ||
    // Only a skipped note leaves a link without an anchor.
    (anchor === null
      ? change.state !== "skipped" || change.anchors.length > 0
      : change.state !== "present" || !change.anchors.includes(anchor))
  )
    return null;
  const channels: Channel[] = [];
  if (e.consistent !== true || (anchor !== null && !note.test(anchor))) return channels;
  for (const channel of ["testflight", "store"] as const) {
    const live = change.builds.filter((b) => b.channel === channel && b.available === true);
    if (live.length !== 1) continue;
    const b = live[0];
    if (
      typeof b.version !== "string" ||
      typeof b.number !== "string" ||
      !/^\d{1,8}\.\d{1,8}(?:\.\d{1,8})?$/u.test(b.version) ||
      !/^\d{1,12}(?:\.\d{1,8}){0,2}$/u.test(b.number) ||
      !sha.test(b.sha) ||
      !b.publishedAt ||
      !(Date.parse(b.publishedAt) <= now)
    )
      continue;
    const release: Channel = { channel, version: b.version, build: b.number };
    if (anchor !== null) {
      const named = [b.anchors, b.hostedAnchors].every(
        (list) => list.filter((a) => a === anchor).length === 1,
      );
      // A build that lists no notes at all was published before notes carried anchors.
      const unlisted = b.anchors.length + b.hostedAnchors.length === 0;
      if (named) release.note = anchor;
      else if (fragment === undefined || !unlisted) continue;
    }
    channels.push(release);
  }
  return channels;
}

function milestone(outcome: Outcome | null, e: Evidence): Event {
  const simple = (stage: Stage): Event => ({ stage, channels: [] });
  const accepted = simple("accepted");
  if (!outcome) return accepted;
  const { disposition, reason, targetId, progress } = outcome;
  if (
    disposition === "closed" &&
    reason &&
    ["cannot_reproduce", "out_of_scope", "no_action"].includes(reason)
  )
    return { ...simple("closedWithoutFix"), reason };
  if (
    !targetId ||
    !uuid.test(targetId) ||
    !["promoted", "confirmed_duplicate"].includes(disposition)
  )
    return accepted;
  if (progress === "cancelled") return { ...simple("closedWithoutFix"), reason: "no_action" };
  if (progress === "in_progress") return simple("inProgress");
  if (progress !== "open" && progress !== "done") return accepted;
  if (progress === "done") {
    const channels = releases(e, targetId, e.observedAt);
    if (channels) return { stage: channels.length ? "available" : "fixReady", channels };
    // A link means an app change, so its target waits for a release instead.
    if (e.finished?.includes(targetId) && !e.links.some((l) => l.targetId === targetId))
      return simple("resolved");
  }
  return simple(disposition === "promoted" ? "ticketCreated" : "confirmedExisting");
}

/** Whether a milestone settles its report for everyone, on whichever channel they installed from. */
function settled({ stage, channels }: Event, e: Evidence): boolean {
  if (stage !== "available") return stage === "closedWithoutFix" || stage === "resolved";
  const fixed = new Set(channels.map((c) => c.channel));
  // A channel is live once any change has an available build on it.
  return e.changes.every((c) => c.builds.every((b) => !b.available || fixed.has(b.channel)));
}

export function reconcile(previous: string | undefined, outcome: Outcome | null, e: Evidence) {
  const history: History = previous
    ? JSON.parse(previous)
    : { revision: 0, events: [milestone(null, e)] };
  if (outcome) {
    if (
      !Number.isSafeInteger(outcome.revision) ||
      outcome.revision < 1 ||
      outcome.revision < history.revision
    )
      throw new Error("Invalid lifecycle revision");
    history.revision = outcome.revision;
    history.outcome = outcome;
  } else delete history.outcome;
  const current = milestone(outcome, e);
  const last = history.events.at(-1);
  const reached = JSON.stringify(last) !== JSON.stringify(current);
  // A new build of the same fix keeps the time. A history from before `closedAt` starts now.
  if (!settled(current, e)) delete history.closedAt;
  else if (history.closedAt === undefined || last?.stage !== current.stage)
    history.closedAt = e.observedAt;
  if (reached) history.events.push(current);
  // Current state always wins. Keep the latest four observations to recover missed changes.
  history.events = history.events.slice(-4);
  let state = JSON.stringify(history);
  // Intake stores at most 2000 characters; an oversized outcome is read again each run.
  if (state.length > 1800) {
    delete history.outcome;
    state = JSON.stringify(history);
  }
  const alert = reached && wakes.has(current.stage);
  // Intake stores the same value for a receipt whose report has not been published yet.
  const validUntil = history.closedAt === undefined ? neverExpires : history.closedAt + retention;
  return { state, events: history.events, alert, validUntil };
}

/** The outcome a receipt's state was last reconciled with, if it kept one. */
export const cachedOutcome = (state?: string): Outcome | undefined =>
  state ? (JSON.parse(state) as History).outcome : undefined;
