// Input validation + SSRF / private-address protection for network tools.
// No dependencies: node stdlib only.
import dns from "node:dns/promises";
import net from "node:net";
import path from "node:path";

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = "ValidationError";
    this.status = 400;
  }
}

function parseIpv4(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  // Reject non-canonical forms (leading zeros) that some resolvers read as octal.
  if (parts.some((p) => p.length > 1 && p.startsWith("0"))) return null;
  return nums;
}

/** Expand an IPv6 literal to 8 groups, or null if invalid. Handles :: and embedded IPv4. */
function parseIpv6(ip) {
  let s = ip.toLowerCase();
  const zone = s.indexOf("%");
  if (zone !== -1) s = s.slice(0, zone);
  if (s.includes(".")) {
    const idx = s.lastIndexOf(":");
    if (idx === -1) return null;
    const v4 = parseIpv4(s.slice(idx + 1));
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    s = `${s.slice(0, idx)}:${hi}:${lo}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parsePart = (part) =>
    part === "" ? [] : part.split(":").map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  let groups;
  if (halves.length === 2) {
    const left = parsePart(halves[0]);
    const right = parsePart(halves[1]);
    if (left.length + right.length > 7) return null;
    groups = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
  } else {
    groups = parsePart(s);
  }
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g))) return null;
  return groups;
}

/** True for loopback/private/link-local/reserved/documentation/multicast/etc. */
export function isPrivateOrReservedIp(ip) {
  if (typeof ip !== "string") return true;
  const v4 = parseIpv4(ip);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0 || a === 10 || a === 127) return true; // "this host", RFC1918, loopback
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64/10
    if (a === 169 && b === 254) return true; // link-local incl. cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0/24, TEST-NET-1
    if (a === 192 && b === 88 && c === 99) return true; // deprecated 6to4 relay anycast
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking 198.18/15
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // multicast + reserved + broadcast
    return false;
  }
  const g = parseIpv6(ip);
  if (g) {
    if (g.every((x) => x === 0)) return true; // :: unspecified
    if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return true; // ::1 loopback
    // IPv4-mapped ::ffff:a.b.c.d and IPv4-compatible ::a.b.c.d -> check embedded v4.
    if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) {
      return isPrivateOrReservedIp(`${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`);
    }
    if (g[0] === 0x64 && g[1] === 0xff9b) return true; // NAT64 well-known prefix
    if (g[0] === 0x100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // discard-only 100::/64
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
    if (g[0] === 0x2001 && g[1] === 0x0000) return true; // Teredo (embeds IPv4)
    if ((g[0] & 0xfe00) === 0xfc00) return true; // unique-local fc00::/7
    if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
    if ((g[0] & 0xff00) === 0xff00) return true; // multicast ff00::/8
    if ((g[0] & 0xe000) !== 0x2000) return true; // not global unicast 2000::/3
    return false;
  }
  return true; // unparsable -> treat as unsafe
}

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home", ".corp", ".intranet"];

export function normalizeHostname(raw) {
  if (typeof raw !== "string") throw new ValidationError("hostname must be a string");
  let host = raw.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (!host || host.length > 253) throw new ValidationError("invalid hostname");
  if (host === "localhost" || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new ValidationError("local/internal hostnames are blocked");
  }
  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) throw new ValidationError("private/reserved IP addresses are blocked");
    return host;
  }
  // Reject integer/hex IP encodings (e.g. 2130706433, 0x7f000001) some tools resolve.
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/.test(host)) throw new ValidationError("numeric IP encodings are blocked");
  if (!host.includes(".")) throw new ValidationError("hostname must be a fully-qualified domain name");
  for (const label of host.split(".")) {
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) throw new ValidationError("invalid hostname label");
  }
  return host;
}

export async function defaultResolver(hostname) {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => r.address);
}

/**
 * Resolve a hostname and require EVERY returned address to be public.
 * NOTE: residual TOCTOU/DNS-rebinding risk remains because the tool re-resolves;
 * enforce egress firewall rules blocking RFC1918/metadata at the host/network
 * layer as the real backstop (see README "Network policy").
 */
export async function assertPublicHost(raw, resolver = defaultResolver) {
  const host = normalizeHostname(raw);
  if (net.isIP(host)) return { host, addresses: [host] };
  let addresses;
  try {
    addresses = await resolver(host);
  } catch {
    throw new ValidationError(`cannot resolve hostname: ${host}`);
  }
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new ValidationError(`cannot resolve hostname: ${host}`);
  }
  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr)) {
      throw new ValidationError("hostname resolves to a private/reserved address (SSRF protection)");
    }
  }
  return { host, addresses };
}

export async function assertPublicUrl(raw, resolver = defaultResolver) {
  if (typeof raw !== "string" || raw.length > 2048) throw new ValidationError("url must be a string <= 2048 chars");
  let url;
  try {
    url = new URL(raw.trim());
  } catch {
    throw new ValidationError("invalid url");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new ValidationError("only http/https urls are allowed");
  if (url.username || url.password) throw new ValidationError("urls with embedded credentials are blocked");
  if (url.port && (Number(url.port) < 1 || Number(url.port) > 65535)) throw new ValidationError("invalid port");
  const { host, addresses } = await assertPublicHost(url.hostname, resolver);
  url.hostname = host;
  url.hash = "";
  return { url: url.toString(), host, addresses };
}

/** Single host only — CIDR ranges and nmap target expressions are rejected. */
export function rejectCidrOrRange(raw) {
  if (typeof raw === "string" && /[/,*]/.test(raw)) {
    throw new ValidationError("only a single host is allowed (no CIDR ranges or target lists)");
  }
}

/** Validate a port list ("80,443,8000-8010" or [80,443]); max 100 ports expanded. */
export function validatePorts(input, maxPorts = 100) {
  if (input === undefined || input === null) return "80,443";
  const items = Array.isArray(input) ? input.map(String) : String(input).split(",");
  const out = [];
  let count = 0;
  for (const rawItem of items) {
    const item = rawItem.trim();
    const m = item.match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
    if (!m) throw new ValidationError(`invalid port spec: ${item}`);
    const lo = Number(m[1]);
    const hi = m[2] ? Number(m[2]) : lo;
    if (lo < 1 || hi > 65535 || hi < lo) throw new ValidationError(`port out of range: ${item}`);
    count += hi - lo + 1;
    if (count > maxPorts) throw new ValidationError(`too many ports (max ${maxPorts})`);
    out.push(hi === lo ? String(lo) : `${lo}-${hi}`);
  }
  if (out.length === 0) throw new ValidationError("ports must not be empty");
  return out.join(",");
}

/** Relative workspace path: no absolute, no traversal, no backslash/NUL, bounded depth/length. */
export function validateRelativePath(p) {
  if (typeof p !== "string" || !p || p.length > 512) throw new ValidationError("invalid file path");
  if (p.includes("\0") || p.includes("\\")) throw new ValidationError("invalid file path");
  if (path.posix.isAbsolute(p)) throw new ValidationError("absolute paths are blocked");
  const normalized = path.posix.normalize(p);
  if (normalized === "." || normalized.startsWith("../") || normalized === "..") {
    throw new ValidationError("path traversal is blocked");
  }
  if (normalized.split("/").length > 12) throw new ValidationError("file path too deep");
  if (normalized.split("/").some((seg) => seg === "" || seg === "." || seg === "..")) {
    throw new ValidationError("invalid file path");
  }
  return normalized;
}

export function resolveInsideWorkspace(workspace, relPath) {
  const rel = validateRelativePath(relPath);
  const abs = path.resolve(workspace, rel);
  const root = path.resolve(workspace);
  if (abs !== root && !abs.startsWith(root + path.sep)) throw new ValidationError("path escapes workspace");
  return abs;
}

export function validateTimeoutSec(input, def, max) {
  if (input === undefined || input === null) return def;
  if (!Number.isInteger(input) || input < 1 || input > max) {
    throw new ValidationError(`timeoutSec must be an integer between 1 and ${max}`);
  }
  return input;
}

export function validateBool(input, name) {
  if (input === undefined || input === null) return false;
  if (typeof input !== "boolean") throw new ValidationError(`${name} must be a boolean`);
  return input;
}

export function validateEnum(input, allowed, name, def) {
  if (input === undefined || input === null) return def;
  if (!allowed.includes(input)) throw new ValidationError(`${name} must be one of: ${allowed.join(", ")}`);
  return input;
}
