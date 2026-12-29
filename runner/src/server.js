#!/usr/bin/env node
// Entry point. Fails closed: refuses to start without a strong secret.
import { createApp } from "./app.js";

const secret = process.env.RUNNER_AUTH_SECRET;
if (!secret || secret.length < 32) {
  console.error("RUNNER_AUTH_SECRET must be set to at least 32 characters. Refusing to start.");
  process.exit(1);
}

const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || "0.0.0.0"; // compose binds this to 127.0.0.1 on the host
const server = createApp({
  secret,
  workspaceRoot: process.env.RUNNER_WORKSPACE_ROOT || "/tmp/runner-jobs",
  maxConcurrent: Number(process.env.RUNNER_MAX_CONCURRENT || 2),
  keepWorkspaces: process.env.RUNNER_KEEP_WORKSPACES === "1",
});

server.listen(port, host, () => {
  console.log(JSON.stringify({ event: "listening", host, port, ts: new Date().toISOString() }));
});

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10000).unref();
  });
}
