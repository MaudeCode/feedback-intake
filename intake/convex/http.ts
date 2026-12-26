import { httpRouter } from "convex/server";

import { readFeed } from "./http/feed";
import {
  listPending,
  queueStatus,
  testFlightStatus,
  downloadEvidence,
  updateDelivery,
} from "./http/operator";
import { preflight, postToApp, uploadAttachment } from "./http/public";
import { publish } from "./http/publisher";

const http = httpRouter();

http.route({
  pathPrefix: "/v1/apps/",
  method: "OPTIONS",
  handler: preflight,
});
http.route({
  pathPrefix: "/v1/apps/",
  method: "POST",
  handler: postToApp,
});
http.route({
  pathPrefix: "/v1/apps/",
  method: "PUT",
  handler: uploadAttachment,
});

http.route({
  path: "/v1/feedback/pending",
  method: "GET",
  handler: listPending,
});
http.route({
  path: "/v1/feedback/queue-status",
  method: "GET",
  handler: queueStatus,
});
http.route({
  path: "/v1/testflight/status",
  method: "GET",
  handler: testFlightStatus,
});
http.route({
  pathPrefix: "/v1/feedback/",
  method: "GET",
  handler: downloadEvidence,
});
http.route({
  pathPrefix: "/v1/feedback/",
  method: "POST",
  handler: updateDelivery,
});

http.route({
  pathPrefix: "/v1/apps/",
  method: "GET",
  handler: readFeed,
});
http.route({
  pathPrefix: "/v1/publisher/",
  method: "POST",
  handler: publish,
});

export default http;
