import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { onTestFinished } from "vitest";

export function localOrigin(http: Server) {
  onTestFinished(
    () =>
      new Promise<void>((resolve, reject) => {
        http.close((error) => (error ? reject(error) : resolve()));
        http.closeAllConnections();
      }),
  );
  const address = http.address();
  if (!address || typeof address === "string") throw new Error("Expected a TCP address");
  return `http://127.0.0.1:${address.port}`;
}

export async function server(
  handler: (request: IncomingMessage, response: ServerResponse) => Promise<void>,
) {
  const errors: unknown[] = [];
  const http = createServer((request, response) => {
    void handler(request, response).catch((error) => {
      errors.push(error);
      if (!response.headersSent) response.writeHead(500);
      response.end();
    });
  });
  onTestFinished(() => {
    if (errors.length) throw new AggregateError(errors, "Local HTTP handler failed");
  });
  return listen(http);
}

export async function listen(http: Server) {
  await new Promise<void>((resolve, reject) => {
    http.once("error", reject);
    http.listen(0, "127.0.0.1", resolve);
  });
  return localOrigin(http);
}

export async function readJson(request: IncomingMessage) {
  let text = "";
  for await (const chunk of request) text += chunk;
  return JSON.parse(text) as Record<string, unknown>;
}
