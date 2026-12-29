// Allowlisted tool registry + pure argument builders.
// The client NEVER supplies raw flags or a shell command. Every argv is built
// here from validated, enumerated inputs. Unknown tools/fields are rejected.
import path from "node:path";
import { ValidationError, validateBool, validateEnum, resolveInsideWorkspace } from "./validate.js";

export const NUCLEI_TEMPLATES = {
  technologies: "http/technologies/",
  exposures: "http/exposures/",
  misconfiguration: "http/misconfiguration/",
  cves: "http/cves/",
  ssl: "ssl/",
};

export const SEMGREP_CONFIGS = ["p/default", "p/security-audit", "p/owasp-top-ten", "p/secrets"];

export const TOOL_DEFS = {
  nmap: {
    description: "TCP connect port scan of a single public host (limited flags, no scripts, no ranges)",
    defaultTimeoutSec: 120, maxTimeoutSec: 300, network: true,
    fields: ["target", "ports", "profile", "timeoutSec"],
  },
  nikto: {
    description: "Nikto web-server scan of a public URL (limited tuning set)",
    defaultTimeoutSec: 180, maxTimeoutSec: 600, network: true,
    fields: ["url", "tuning", "timeoutSec"],
  },
  nuclei: {
    description: "Nuclei scan with an allowlisted template category, rate-limited, no code templates/interactsh",
    defaultTimeoutSec: 300, maxTimeoutSec: 900, network: true,
    fields: ["url", "template", "severity", "timeoutSec"],
  },
  semgrep: {
    description: "Semgrep static analysis over uploaded files (allowlisted registry config or uploaded rules file)",
    defaultTimeoutSec: 180, maxTimeoutSec: 600, network: false,
    fields: ["files", "config", "rulesPath", "timeoutSec"],
  },
  trivy: {
    description: "Trivy filesystem scan (vuln/secret/misconfig) over uploaded files",
    defaultTimeoutSec: 180, maxTimeoutSec: 600, network: false,
    fields: ["files", "timeoutSec"],
  },
  jadx: {
    description: "Decompile an uploaded APK with jadx (output file listing returned)",
    defaultTimeoutSec: 300, maxTimeoutSec: 900, network: false,
    fields: ["files", "apkPath", "deobf", "noRes", "timeoutSec"],
  },
  apktool: {
    description: "Decode an uploaded APK with apktool (output file listing returned)",
    defaultTimeoutSec: 300, maxTimeoutSec: 900, network: false,
    fields: ["files", "apkPath", "noSrc", "timeoutSec"],
  },
  "playwright-screenshot": {
    description: "Headless Chromium screenshot of a public URL (PNG artifact, base64)",
    defaultTimeoutSec: 60, maxTimeoutSec: 180, network: true,
    fields: ["url", "width", "height", "fullPage", "waitMs", "timeoutSec"],
  },
  python: {
    description: "Run uploaded Python code/entrypoint in the job workspace (no pip installs)",
    defaultTimeoutSec: 60, maxTimeoutSec: 300, network: false,
    fields: ["code", "entrypoint", "files", "timeoutSec"],
  },
  node: {
    description: "Run uploaded Node.js code/entrypoint in the job workspace (no npm installs)",
    defaultTimeoutSec: 60, maxTimeoutSec: 300, network: false,
    fields: ["code", "entrypoint", "files", "timeoutSec"],
  },
};

export function listTools() {
  return Object.entries(TOOL_DEFS).map(([name, d]) => ({
    name,
    description: d.description,
    defaultTimeoutSec: d.defaultTimeoutSec,
    maxTimeoutSec: d.maxTimeoutSec,
    network: d.network,
    fields: d.fields,
  }));
}

function intInRange(input, name, min, max, def) {
  if (input === undefined || input === null) return def;
  if (!Number.isInteger(input) || input < min || input > max) {
    throw new ValidationError(`${name} must be an integer between ${min} and ${max}`);
  }
  return input;
}

/**
 * Build {cmd, args, artifactFile?, artifactDir?, extraEnv?} for a validated job.
 * ctx: { workspace, timeoutSec, screenshotScript, normalized: {url?, host?, ports?} }
 * input is the raw client object (already field-allowlisted by the app layer).
 */
export function buildCommand(tool, input, ctx) {
  const { workspace, timeoutSec } = ctx;
  const n = ctx.normalized || {};
  switch (tool) {
    case "nmap": {
      const profile = validateEnum(input.profile, ["ports", "service"], "profile", "ports");
      const args = ["-sT", "-Pn", "--open", "-T3", "--max-retries", "2",
        "--host-timeout", `${timeoutSec}s`, "-p", n.ports];
      if (profile === "service") args.push("-sV", "--version-light");
      args.push(n.host);
      return { cmd: "nmap", args };
    }
    case "nikto": {
      const tuning = input.tuning === undefined ? "123b" : input.tuning;
      if (typeof tuning !== "string" || !/^[0-9a-e]{1,6}$/.test(tuning)) {
        throw new ValidationError("tuning must be 1-6 chars from 0-9a-e");
      }
      return {
        cmd: "nikto",
        args: ["-h", n.url, "-nointeractive", "-maxtime", `${timeoutSec}s`,
          "-Tuning", tuning, "-Format", "txt"],
      };
    }
    case "nuclei": {
      const template = validateEnum(input.template, Object.keys(NUCLEI_TEMPLATES), "template", "technologies");
      const severity = input.severity === undefined ? "critical,high,medium" : input.severity;
      const allowedSev = ["info", "low", "medium", "high", "critical"];
      if (typeof severity !== "string" || !severity.split(",").every((s) => allowedSev.includes(s.trim()))) {
        throw new ValidationError(`severity must be a comma list of: ${allowedSev.join(", ")}`);
      }
      return {
        cmd: "nuclei",
        args: ["-u", n.url, "-t", NUCLEI_TEMPLATES[template],
          "-severity", severity.split(",").map((s) => s.trim()).join(","),
          "-rate-limit", "20", "-concurrency", "10", "-timeout", "10", "-retries", "1",
          "-disable-update-check", "-no-color", "-jsonl", "-silent",
          "-disable-redirects", "-no-interactsh"],
      };
    }
    case "semgrep": {
      let config;
      if (input.rulesPath !== undefined) {
        if (input.config !== undefined) throw new ValidationError("pass either config or rulesPath, not both");
        config = resolveInsideWorkspace(workspace, input.rulesPath);
      } else {
        config = validateEnum(input.config, SEMGREP_CONFIGS, "config", "p/default");
      }
      return {
        cmd: "semgrep",
        args: ["--config", config, "--json", "--metrics=off",
          "--timeout", String(Math.min(timeoutSec, 120)),
          "--max-target-bytes", "1000000", "--jobs", "2", workspace],
      };
    }
    case "trivy": {
      return {
        cmd: "trivy",
        args: ["fs", "--scanners", "vuln,secret,misconfig", "--format", "json",
          "--exit-code", "0", "--no-progress", "--timeout", `${timeoutSec}s`, workspace],
        extraEnv: { TRIVY_CACHE_DIR: path.join(workspace, ".trivy-cache") },
      };
    }
    case "jadx": {
      const apk = resolveInsideWorkspace(workspace, n.apkPath);
      const out = path.join(workspace, "jadx-out");
      const args = ["-d", out, "--threads-count", "2"];
      if (validateBool(input.deobf, "deobf")) args.push("--deobf");
      if (validateBool(input.noRes, "noRes")) args.push("--no-res");
      args.push(apk);
      return { cmd: "jadx", args, artifactDir: out };
    }
    case "apktool": {
      const apk = resolveInsideWorkspace(workspace, n.apkPath);
      const out = path.join(workspace, "apktool-out");
      const args = ["d", apk, "-o", out, "-f"];
      if (validateBool(input.noSrc, "noSrc")) args.push("--no-src");
      return { cmd: "apktool", args, artifactDir: out };
    }
    case "playwright-screenshot": {
      const width = intInRange(input.width, "width", 320, 1920, 1280);
      const height = intInRange(input.height, "height", 320, 1920, 800);
      const waitMs = intInRange(input.waitMs, "waitMs", 0, 10000, 0);
      const fullPage = validateBool(input.fullPage, "fullPage");
      const out = path.join(workspace, "screenshot.png");
      return {
        cmd: process.execPath,
        args: [ctx.screenshotScript, n.url, out, String(width), String(height),
          fullPage ? "1" : "0", String(waitMs)],
        artifactFile: out,
        artifactContentType: "image/png",
      };
    }
    case "python": {
      const entry = resolveInsideWorkspace(workspace, n.entrypoint);
      return { cmd: "python3", args: ["-I", entry] };
    }
    case "node": {
      const entry = resolveInsideWorkspace(workspace, n.entrypoint);
      return { cmd: process.execPath, args: ["--max-old-space-size=512", entry] };
    }
    default:
      throw new ValidationError(`unknown tool: ${tool}`);
  }
}
