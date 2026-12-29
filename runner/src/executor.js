// Process execution: spawn WITHOUT a shell, scrubbed environment, hard timeout
// (process-group kill), capped output. Never rejects for tool failures.
import { spawn } from "node:child_process";
import path from "node:path";

const HARD_OUTPUT_KILL_BYTES = 16 * 1024 * 1024; // kill runaway producers

export function scrubEnv(workspace, extraEnv = {}) {
  // Deliberately NOT inheriting process.env: RUNNER_AUTH_SECRET and any other
  // host secrets must never reach tool/code child processes.
  return {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: workspace,
    TMPDIR: path.join(workspace, ".tmp"),
    LANG: "C.UTF-8",
    TZ: "UTC",
    ...extraEnv,
  };
}

export function runProcess(cmd, args, opts = {}) {
  const {
    cwd,
    timeoutMs = 60000,
    maxOutputBytes = 256 * 1024,
    env,
  } = opts;
  const started = Date.now();
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(cmd, args, {
        cwd,
        env,
        shell: false, // no arbitrary shell, ever
        detached: true, // own process group so timeout kills grandchildren too
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (err) {
      resolve({
        exitCode: null, signal: null, stdout: "", stderr: String(err?.message || err),
        truncated: false, timedOut: false, durationMs: Date.now() - started, spawnError: true,
      });
      return;
    }

    const outChunks = [];
    const errChunks = [];
    let outBytes = 0;
    let errBytes = 0;
    let totalBytes = 0;
    let truncated = false;
    let timedOut = false;
    let settled = false;

    const killGroup = (signal) => {
      try {
        if (child.pid) process.kill(-child.pid, signal);
      } catch {
        try { child.kill(signal); } catch { /* already gone */ }
      }
    };

    const collect = (chunks, isOut) => (data) => {
      totalBytes += data.length;
      const kept = isOut ? outBytes : errBytes;
      if (kept < maxOutputBytes) {
        const slice = data.subarray(0, maxOutputBytes - kept);
        chunks.push(slice);
        if (isOut) outBytes += slice.length; else errBytes += slice.length;
        if (slice.length < data.length) truncated = true;
      } else {
        truncated = true; // keep draining so the child never blocks on a full pipe
      }
      if (totalBytes > HARD_OUTPUT_KILL_BYTES) killGroup("SIGKILL");
    };
    child.stdout.on("data", collect(outChunks, true));
    child.stderr.on("data", collect(errChunks, false));

    const timer = setTimeout(() => {
      timedOut = true;
      killGroup("SIGTERM");
      setTimeout(() => killGroup("SIGKILL"), 2000).unref?.();
    }, timeoutMs);

    const finish = (exitCode, signal, spawnError = false) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        exitCode,
        signal,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
        truncated,
        timedOut,
        durationMs: Date.now() - started,
        spawnError,
      });
    };

    child.on("error", (err) => {
      errChunks.push(Buffer.from(String(err?.message || err)));
      finish(null, null, true);
    });
    child.on("close", (code, signal) => finish(code, signal));
  });
}
