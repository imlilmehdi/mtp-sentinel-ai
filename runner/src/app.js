// Authenticated HTTP API for the isolated runner.
// Auth: Authorization: Bearer <RUNNER_AUTH_SECRET>, compared timing-safely
// over SHA-256 digests. Fails closed when no secret is configured.
import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TOOL_DEFS, buildCommand, listTools } from "./tools.js";
import { runProcess, scrubEnv } from "./executor.js";
import {
  ValidationError, assertPublicHost, assertPublicUrl, rejectCidrOrRange,
  validatePorts, validateRelativePath, resolveInsideWorkspace, validateTimeoutSec,
} from "./validate.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_SCREENSHOT_SCRIPT = path.join(HERE, "..", "scripts", "screenshot.mjs");

const MAX_FILES = 100;
const MAX_CODE_BYTES = 256 * 1024;
const MAX_ARTIFACT_BYTES = 2 * 1024 * 1024;
const MAX_ARTIFACT_LISTING = 200;

export function timingSafeSecretEqual(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !expected) return false;
  const a = crypto.createHash("sha256").update(provided).digest();
  const b = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

function defaultAudit(record) {
  // One JSON line per event to stdout; the platform/compose log driver rotates it.
  // Records never contain the secret, code content, file contents, or URL queries.
  console.log(JSON.stringify({ audit: true, ...record }));
}

async function writeFiles(workspace, files, maxTotalBytes) {
  if (files === undefined) return { count: 0, totalBytes: 0, paths: [] };
  if (!Array.isArray(files) || files.length > MAX_FILES) {
    throw new ValidationError(`files must be an array of at most ${MAX_FILES} entries`);
  }
  let total = 0;
  const paths = [];
  for (const f of files) {
    if (!f || typeof f !== "object" || typeof f.contentBase64 !== "string") {
      throw new ValidationError("each file needs {path, contentBase64}");
    }
    const rel = validateRelativePath(f.path);
    if (!/^[A-Za-z0-9+/=\s]*$/.test(f.contentBase64)) throw new ValidationError("contentBase64 is not valid base64");
    const buf = Buffer.from(f.contentBase64, "base64");
    total += buf.length;
    if (total > maxTotalBytes) throw new ValidationError("uploaded files exceed size limit");
    const abs = resolveInsideWorkspace(workspace, rel);
    await fs.mkdir(path.dirname(abs), { recursive: true });
    // O_EXCL-ish safety: never follow a pre-planted symlink (workspace is fresh,
    // but parents we just created are the only dirs; still verify realpath).
    const realParent = await fs.realpath(path.dirname(abs));
    const realRoot = await fs.realpath(workspace);
    if (realParent !== realRoot && !realParent.startsWith(realRoot + path.sep)) {
      throw new ValidationError("file path escapes workspace");
    }
    await fs.writeFile(abs, buf, { flag: "wx" }).catch((e) => {
      if (e.code === "EEXIST") throw new ValidationError(`duplicate file path: ${rel}`);
      throw e;
    });
    paths.push(rel);
  }
  return { count: files.length, totalBytes: total, paths };
}

async function collectArtifactFile(file) {
  try {
    const stat = await fs.stat(file);
    if (!stat.isFile()) return null;
    if (stat.size > MAX_ARTIFACT_BYTES) return { tooLarge: true, sizeBytes: stat.size };
    const buf = await fs.readFile(file);
    return { sizeBytes: stat.size, contentBase64: buf.toString("base64") };
  } catch {
    return null;
  }
}

async function collectArtifactDir(dir) {
  const out = [];
  async function walk(current, prefix) {
    if (out.length >= MAX_ARTIFACT_LISTING) return;
    let entries;
    try { entries = await fs.readdir(current, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (out.length >= MAX_ARTIFACT_LISTING) return;
      const rel = prefix ? `${prefix}/${e.name}` : e.name;
      if (e.isDirectory()) await walk(path.join(current, e.name), rel);
      else if (e.isFile()) out.push(rel);
    }
  }
  await walk(dir, "");
  return { files: out, truncated: out.length >= MAX_ARTIFACT_LISTING };
}

export function createApp(opts = {}) {
  const secret = opts.secret ?? process.env.RUNNER_AUTH_SECRET;
  const exec = opts.exec ?? runProcess;
  const resolver = opts.resolver; // undefined -> real DNS in validate.js
  const workspaceRoot = opts.workspaceRoot ?? path.join(process.env.TMPDIR || "/tmp", "runner-jobs");
  const maxConcurrent = opts.maxConcurrent ?? 2;
  const maxBodyBytes = opts.maxBodyBytes ?? 64 * 1024 * 1024;
  const maxFileBytes = opts.maxFileBytes ?? 50 * 1024 * 1024;
  const maxOutputBytes = opts.maxOutputBytes ?? 256 * 1024;
  const audit = opts.audit ?? defaultAudit;
  const screenshotScript = opts.screenshotScript ?? DEFAULT_SCREENSHOT_SCRIPT;
  const keepWorkspaces = opts.keepWorkspaces ?? false;
  let active = 0;

  function send(res, status, obj) {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
      "x-content-type-options": "nosniff",
      "cache-control": "no-store",
    });
    res.end(body);
  }

  function authorized(req) {
    const header = req.headers.authorization || "";
    const m = header.match(/^Bearer\s+(.+)$/);
    return Boolean(m) && timingSafeSecretEqual(m[1], secret);
  }

  async function readJsonBody(req) {
    const chunks = [];
    let total = 0;
    for await (const chunk of req) {
      total += chunk.length;
      if (total > maxBodyBytes) {
        const err = new ValidationError("request body too large");
        err.status = 413;
        throw err;
      }
      chunks.push(chunk);
    }
    try {
      return JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch {
      throw new ValidationError("body must be valid JSON");
    }
  }

  async function runJob(input) {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new ValidationError("body must be a JSON object");
    }
    const tool = input.tool;
    const def = TOOL_DEFS[tool];
    if (!def) throw new ValidationError(`unknown tool: ${String(tool)}`);
    const allowed = new Set(["tool", ...def.fields]);
    for (const key of Object.keys(input)) {
      if (!allowed.has(key)) throw new ValidationError(`field not allowed for ${tool}: ${key}`);
    }
    const timeoutSec = validateTimeoutSec(input.timeoutSec, def.defaultTimeoutSec, def.maxTimeoutSec);
    const jobId = crypto.randomUUID();
    const workspace = path.join(workspaceRoot, jobId);
    const normalized = {};
    let auditTarget = null;
    let fileInfo = { count: 0, totalBytes: 0, paths: [] };

    await fs.mkdir(path.join(workspace, ".tmp"), { recursive: true });
    try {
      // --- network target validation (SSRF) before anything runs ---
      if (tool === "nmap") {
        rejectCidrOrRange(input.target);
        const { host } = await assertPublicHost(input.target, resolver);
        normalized.host = host;
        normalized.ports = validatePorts(input.ports);
        auditTarget = host;
      }
      if (["nikto", "nuclei", "playwright-screenshot"].includes(tool)) {
        const { url, host } = await assertPublicUrl(input.url, resolver);
        normalized.url = url;
        auditTarget = host; // host only: never log path/query (may carry tokens)
      }

      // --- files / code ---
      fileInfo = await writeFiles(workspace, input.files, maxFileBytes);

      if (tool === "semgrep" || tool === "trivy") {
        if (fileInfo.count === 0) throw new ValidationError(`${tool} requires uploaded files`);
      }
      if (tool === "jadx" || tool === "apktool") {
        const apks = fileInfo.paths.filter((p) => p.toLowerCase().endsWith(".apk"));
        const apkPath = input.apkPath ?? (apks.length === 1 ? apks[0] : undefined);
        if (!apkPath || !fileInfo.paths.includes(validateRelativePath(apkPath))) {
          throw new ValidationError("provide exactly one uploaded .apk file (or apkPath naming it)");
        }
        if (!apkPath.toLowerCase().endsWith(".apk")) throw new ValidationError("apkPath must end with .apk");
        normalized.apkPath = apkPath;
      }
      if (tool === "python" || tool === "node") {
        const ext = tool === "python" ? ".py" : ".mjs";
        const hasCode = typeof input.code === "string" && input.code.length > 0;
        if (hasCode && input.entrypoint !== undefined) {
          throw new ValidationError("pass either code or entrypoint, not both");
        }
        if (hasCode) {
          if (Buffer.byteLength(input.code) > MAX_CODE_BYTES) throw new ValidationError("code too large");
          const entry = `main${ext}`;
          await fs.writeFile(path.join(workspace, entry), input.code, { flag: "wx" }).catch((e) => {
            if (e.code === "EEXIST") throw new ValidationError(`files must not contain ${entry} when code is given`);
            throw e;
          });
          normalized.entrypoint = entry;
        } else if (input.entrypoint !== undefined) {
          const entry = validateRelativePath(input.entrypoint);
          const okExt = tool === "python" ? entry.endsWith(".py") : /\.(mjs|cjs|js)$/.test(entry);
          if (!okExt) throw new ValidationError(`entrypoint must be a ${tool} source file`);
          if (!fileInfo.paths.includes(entry)) throw new ValidationError("entrypoint must be one of the uploaded files");
          normalized.entrypoint = entry;
        } else {
          throw new ValidationError(`${tool} requires code or entrypoint+files`);
        }
      }

      const built = buildCommand(tool, input, { workspace, timeoutSec, screenshotScript, normalized });
      const result = await exec(built.cmd, built.args, {
        cwd: workspace,
        timeoutMs: timeoutSec * 1000,
        maxOutputBytes,
        env: scrubEnv(workspace, {
          ...(built.extraEnv || {}),
          ...(tool === "playwright-screenshot"
            ? { PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH || "/ms-playwright" }
            : {}),
        }),
      });

      const response = {
        jobId,
        tool,
        status: result.timedOut ? "timeout" : result.spawnError ? "spawn_error" : "completed",
        exitCode: result.exitCode,
        signal: result.signal ?? null,
        stdout: result.stdout,
        stderr: result.stderr,
        truncated: Boolean(result.truncated),
        durationMs: result.durationMs,
      };
      if (built.artifactFile) {
        const artifact = await collectArtifactFile(built.artifactFile);
        if (artifact) response.artifact = { contentType: built.artifactContentType, ...artifact };
      }
      if (built.artifactDir) {
        response.artifact = await collectArtifactDir(built.artifactDir);
      }
      audit({
        event: "job", jobId, tool, target: auditTarget, status: response.status,
        exitCode: response.exitCode, durationMs: response.durationMs,
        fileCount: fileInfo.count, fileBytes: fileInfo.totalBytes, ts: new Date().toISOString(),
      });
      return response;
    } catch (err) {
      audit({
        event: "job_error", jobId, tool, target: auditTarget,
        error: String(err?.message || err).slice(0, 300), ts: new Date().toISOString(),
      });
      throw err;
    } finally {
      if (!keepWorkspaces) {
        await fs.rm(workspace, { recursive: true, force: true }).catch(() => {});
      }
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://runner.local");
      if (req.method === "GET" && url.pathname === "/health") {
        return send(res, 200, { ok: true, service: "mtp-runner" });
      }
      if (!secret) return send(res, 503, { error: "runner secret is not configured" });
      if (!authorized(req)) {
        audit({ event: "auth_failure", path: url.pathname, ts: new Date().toISOString() });
        return send(res, 401, { error: "unauthorized" });
      }
      if (req.method === "GET" && url.pathname === "/tools") {
        return send(res, 200, { tools: listTools() });
      }
      if (req.method === "POST" && url.pathname === "/run") {
        const ct = req.headers["content-type"] || "";
        if (!ct.includes("application/json")) return send(res, 415, { error: "content-type must be application/json" });
        if (active >= maxConcurrent) return send(res, 429, { error: "runner busy, retry later" });
        active += 1;
        try {
          const input = await readJsonBody(req);
          const result = await runJob(input);
          return send(res, 200, result);
        } finally {
          active -= 1;
        }
      }
      return send(res, 404, { error: "not found" });
    } catch (err) {
      const status = err instanceof ValidationError ? err.status : 500;
      if (status === 500) console.error("runner error:", err);
      return send(res, status, { error: status === 500 ? "internal error" : err.message });
    }
  });

  return server;
}
