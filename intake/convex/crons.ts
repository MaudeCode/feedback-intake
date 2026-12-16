import { cronJobs } from "convex/server";

import { internal } from "./_generated/api";

const crons = cronJobs();
crons.interval("prune expired intake state", { minutes: 5 }, internal.cleanup.prune, {});
crons.interval(
  "sweep pending testflight jobs",
  { minutes: 5 },
  internal.testflight.sweepPending,
  {},
);

export default crons;
