import type { Env } from "../config/env.ts";
import type { JobState } from "../jobs.ts";
import { canTransition, isTerminal, progressFor } from "../jobs.ts";

/**
 * Document store for projects / files / jobs / reports / audit / usage /
 * scan authorizations / users.
 *
 * Backend priority (first binding that exists wins):
 *   1. D1   — `sentinel_docs(key, value, updated_at)` table, created lazily so
 *             it also works before migrations are applied. (The relational
 *             tables in migrations/ stay available for reporting SQL.)
 *   2. KV   — `doc:<collection>:<id>` + `idx:<collection>` index keys.
 *   3. DO   — same keys through the SessionDO /kv surface.
 *   4. memory — in-process only; `persistent=false` and status says so.
 *
 * File bytes: R2 when the FILES binding exists, else KV (<= 8 MiB), else the
 * bytes are NOT stored — only metadata + the Telegram file_id, and the bot
 * says exactly that. Nothing is ever faked.
 */

export function newId(prefix = "MTP"): string {
  return `${prefix}-${Date.now().toString(36)}-${crypto.randomUUID().slice(0, 8)}`;
}
const now = () => new Date().toISOString();

export interface Project {
  id: string; ownerId: number; name: string; description?: string;
  createdAt: string; updatedAt: string;
}
export interface ProjectFile {
  id: string; ownerId: number; projectId: string | null; name: string; kind: string;
  size: number; telegramFileId?: string;
  storage: "r2" | "kv" | "telegram-only" | "none"; storageKey?: string;
  createdAt: string;
}
export interface Job {
  id: string; ownerId: number; chatId?: number; projectId?: string | null;
  kind: string; status: JobState; progress: number;
  input: string; result?: string; error?: string; reportId?: string;
  createdAt: string; updatedAt: string;
}
export interface Report {
  id: string; ownerId: number; jobId?: string; projectId?: string | null;
  kind: string; title: string; markdown: string; r2Key?: string;
  createdAt: string;
}
export interface AuditEntry { id: string; userId: number; action: string; detail: string; at: string; }
export interface UsageEntry {
  id: string; userId: number; kind: string; provider?: string;
  estTokens?: number; detail?: string; at: string;
}
export interface ScanAuth {
  id: string; ownerId: number; chatId: number; tool: string; target: string; scope: string;
  status: "pending" | "confirmed" | "rejected" | "expired" | "executed" | "failed";
  jobId?: string; createdAt: string; expiresAt: string; decidedAt?: string;
}
export interface UserRec { id: string; telegramId: number; username?: string; firstSeen: string; lastSeen: string; }

type Collection = "projects" | "files" | "jobs" | "reports" | "audit" | "usage" | "authz" | "users";
const CAPS: Partial<Record<Collection, number>> = { audit: 500, usage: 1000, jobs: 300, reports: 300 };

interface KvLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
  del(key: string): Promise<void>;
}

const memDocs = new Map<string, string>();

function kvBackend(env: Env): KvLike | null {
  const kv = env.CACHE;
  if (!kv) return null;
  return {
    get: async (k) => (await kv.get(k)) as string | null,
    put: async (k, v) => { await kv.put(k, v); },
    del: async (k) => { if (kv.delete) await kv.delete(k); else await kv.put(k, ""); },
  };
}

function doBackend(env: Env): KvLike | null {
  if (!env.SESSION) return null;
  const stub = env.SESSION.get(env.SESSION.idFromName("owner-session"));
  const call = async (path: string, init?: RequestInit): Promise<any> => {
    const res = await stub.fetch(new Request(`https://session${path}`, {
      ...init, headers: { "content-type": "application/json" },
    }));
    return res.json().catch(() => ({}));
  };
  return {
    get: async (k) => (await call(`/kv?key=${encodeURIComponent(k)}`)).value ?? null,
    put: async (k, v) => { await call("/kv", { method: "PUT", body: JSON.stringify({ key: k, value: v }) }); },
    del: async (k) => { await call(`/kv?key=${encodeURIComponent(k)}`, { method: "DELETE" }); },
  };
}

let d1Ready: Promise<void> | null = null;
function d1Backend(env: Env): KvLike | null {
  const db = env.DB;
  if (!db) return null;
  const ensure = () => {
    d1Ready ??= db.prepare(
      "CREATE TABLE IF NOT EXISTS sentinel_docs (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT DEFAULT (datetime('now')))",
    ).run().then(() => undefined);
    return d1Ready;
  };
  return {
    get: async (k) => {
      await ensure();
      const row = await db.prepare("SELECT value FROM sentinel_docs WHERE key=?1").bind(k).first<{ value: string }>();
      return row?.value ?? null;
    },
    put: async (k, v) => {
      await ensure();
      await db.prepare(
        "INSERT INTO sentinel_docs (key, value, updated_at) VALUES (?1, ?2, datetime('now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=datetime('now')",
      ).bind(k, v).run();
    },
    del: async (k) => {
      await ensure();
      await db.prepare("DELETE FROM sentinel_docs WHERE key=?1").bind(k).run();
    },
  };
}

export class Store {
  readonly backend: "d1" | "kv" | "durable-object" | "memory";
  readonly persistent: boolean;
  private kv: KvLike;
  private env: Env;

  constructor(env: Env) {
    this.env = env;
    const d1 = d1Backend(env);
    const kv = kvBackend(env);
    const dob = doBackend(env);
    if (d1) { this.kv = d1; this.backend = "d1"; this.persistent = true; }
    else if (kv) { this.kv = kv; this.backend = "kv"; this.persistent = true; }
    else if (dob) { this.kv = dob; this.backend = "durable-object"; this.persistent = true; }
    else {
      this.backend = "memory"; this.persistent = false;
      this.kv = {
        get: async (k) => memDocs.get(k) ?? null,
        put: async (k, v) => { memDocs.set(k, v); },
        del: async (k) => { memDocs.delete(k); },
      };
    }
  }

  private async index(coll: Collection): Promise<string[]> {
    try { return JSON.parse((await this.kv.get(`idx:${coll}`)) || "[]") as string[]; } catch { return []; }
  }
  private async saveIndex(coll: Collection, ids: string[]): Promise<void> {
    await this.kv.put(`idx:${coll}`, JSON.stringify(ids));
  }
  async put<T extends { id: string }>(coll: Collection, doc: T): Promise<T> {
    await this.kv.put(`doc:${coll}:${doc.id}`, JSON.stringify(doc));
    const ids = await this.index(coll);
    if (!ids.includes(doc.id)) {
      ids.push(doc.id);
      const cap = CAPS[coll];
      if (cap && ids.length > cap) {
        const drop = ids.splice(0, ids.length - cap);
        for (const d of drop) await this.kv.del(`doc:${coll}:${d}`);
      }
      await this.saveIndex(coll, ids);
    }
    return doc;
  }
  async get<T>(coll: Collection, id: string): Promise<T | null> {
    const raw = await this.kv.get(`doc:${coll}:${id}`);
    if (!raw) return null;
    try { return JSON.parse(raw) as T; } catch { return null; }
  }
  async list<T extends { id: string }>(coll: Collection, limit = 50): Promise<T[]> {
    const ids = (await this.index(coll)).slice(-limit).reverse();
    const docs = await Promise.all(ids.map((id) => this.get<T>(coll, id)));
    return docs.filter((d) => d !== null) as T[];
  }
  async remove(coll: Collection, id: string): Promise<boolean> {
    const existed = (await this.get(coll, id)) !== null;
    await this.kv.del(`doc:${coll}:${id}`);
    const ids = await this.index(coll);
    await this.saveIndex(coll, ids.filter((x) => x !== id));
    return existed;
  }
  async count(coll: Collection): Promise<number> {
    return (await this.index(coll)).length;
  }

  // ---- users -------------------------------------------------------------
  async ensureUser(telegramId: number, username?: string): Promise<UserRec> {
    const id = `USR-${telegramId}`;
    const existing = await this.get<UserRec>("users", id);
    const rec: UserRec = existing
      ? { ...existing, username: username || existing.username, lastSeen: now() }
      : { id, telegramId, username, firstSeen: now(), lastSeen: now() };
    return this.put("users", rec);
  }

  // ---- projects ----------------------------------------------------------
  async createProject(ownerId: number, name: string, description?: string): Promise<Project> {
    return this.put("projects", {
      id: newId("PRJ"), ownerId, name: name.slice(0, 120), description,
      createdAt: now(), updatedAt: now(),
    });
  }
  async listProjects(ownerId: number): Promise<Project[]> {
    return (await this.list<Project>("projects", 100)).filter((p) => p.ownerId === ownerId);
  }
  async findProject(ownerId: number, idOrName: string): Promise<Project | null> {
    const projects = await this.listProjects(ownerId);
    const q = idOrName.trim().toLowerCase();
    return projects.find((p) => p.id.toLowerCase() === q)
      || projects.find((p) => p.name.toLowerCase() === q)
      || projects.find((p) => p.name.toLowerCase().includes(q))
      || null;
  }
  async deleteProject(ownerId: number, id: string): Promise<boolean> {
    const p = await this.get<Project>("projects", id);
    if (!p || p.ownerId !== ownerId) return false;
    for (const f of await this.listFiles(ownerId, id)) await this.deleteFile(ownerId, f.id);
    return this.remove("projects", id);
  }

  // ---- files -------------------------------------------------------------
  /** Stores bytes in R2 if present, else KV (<=8MiB), else metadata only. Honest `storage` field. */
  async saveFile(meta: Omit<ProjectFile, "id" | "createdAt" | "storage" | "storageKey">, bytes?: Uint8Array): Promise<ProjectFile> {
    const id = newId("FIL");
    let storage: ProjectFile["storage"] = meta.telegramFileId ? "telegram-only" : "none";
    let storageKey: string | undefined;
    if (bytes && this.env.FILES) {
      storageKey = `projects/${meta.projectId || "inbox"}/files/${id}-${meta.name.replace(/[^\w.\-]+/g, "_")}`;
      await this.env.FILES.put(storageKey, bytes);
      storage = "r2";
    } else if (bytes && this.env.CACHE && bytes.length <= 8 * 1024 * 1024) {
      storageKey = `blob:${id}`;
      await this.env.CACHE.put(storageKey, bytes);
      storage = "kv";
    }
    return this.put("files", { ...meta, id, storage, storageKey, createdAt: now() });
  }
  async listFiles(ownerId: number, projectId?: string | null): Promise<ProjectFile[]> {
    const all = (await this.list<ProjectFile>("files", 200)).filter((f) => f.ownerId === ownerId);
    return projectId === undefined ? all : all.filter((f) => (f.projectId || null) === projectId);
  }
  async getFile(ownerId: number, id: string): Promise<ProjectFile | null> {
    const f = await this.get<ProjectFile>("files", id);
    return f && f.ownerId === ownerId ? f : null;
  }
  async readFileBytes(file: ProjectFile): Promise<Uint8Array | null> {
    if (!file.storageKey) return null;
    if (file.storage === "r2" && this.env.FILES) {
      const obj = await this.env.FILES.get(file.storageKey);
      return obj ? new Uint8Array(await obj.arrayBuffer()) : null;
    }
    if (file.storage === "kv" && this.env.CACHE) {
      const buf = await this.env.CACHE.get(file.storageKey, "arrayBuffer");
      return buf ? new Uint8Array(buf as ArrayBuffer) : null;
    }
    return null;
  }
  async deleteFile(ownerId: number, id: string): Promise<boolean> {
    const f = await this.getFile(ownerId, id);
    if (!f) return false;
    if (f.storageKey && f.storage === "r2" && this.env.FILES) await this.env.FILES.delete(f.storageKey);
    if (f.storageKey && f.storage === "kv" && this.env.CACHE?.delete) await this.env.CACHE.delete(f.storageKey);
    return this.remove("files", id);
  }

  // ---- jobs --------------------------------------------------------------
  async createJob(ownerId: number, kind: string, input: string, opts: { chatId?: number; projectId?: string | null; status?: JobState } = {}): Promise<Job> {
    const status = opts.status || "PENDING";
    return this.put("jobs", {
      id: newId("MTP"), ownerId, chatId: opts.chatId, projectId: opts.projectId ?? null,
      kind, status, progress: progressFor(status), input: input.slice(0, 4000),
      createdAt: now(), updatedAt: now(),
    });
  }
  async getJob(id: string): Promise<Job | null> { return this.get<Job>("jobs", id); }
  async listJobs(ownerId: number, limit = 20): Promise<Job[]> {
    return (await this.list<Job>("jobs", 300)).filter((j) => j.ownerId === ownerId).slice(0, limit);
  }
  /** Transition with state-machine guard. Returns null if missing/illegal (e.g. already cancelled). */
  async setJobStatus(id: string, status: JobState, patch: { result?: string; error?: string; reportId?: string } = {}): Promise<Job | null> {
    const job = await this.getJob(id);
    if (!job) return null;
    if (!canTransition(job.status, status)) return null;
    const updated: Job = {
      ...job, status, progress: progressFor(status), updatedAt: now(),
      result: patch.result !== undefined ? patch.result.slice(0, 20000) : job.result,
      error: patch.error !== undefined ? patch.error.slice(0, 2000) : job.error,
      reportId: patch.reportId ?? job.reportId,
    };
    return this.put("jobs", updated);
  }
  async cancelJob(ownerId: number, id: string): Promise<{ ok: boolean; reason?: string; job?: Job }> {
    const job = await this.getJob(id);
    if (!job || job.ownerId !== ownerId) return { ok: false, reason: "کاری با این آی‌دی پیدا نشد." };
    if (isTerminal(job.status)) return { ok: false, reason: `این کار قبلاً تمام شده (${job.status}) و لغو نمی‌شود.`, job };
    const updated = await this.setJobStatus(id, "CANCELLED");
    return updated ? { ok: true, job: updated } : { ok: false, reason: "لغو از این وضعیت ممکن نیست.", job };
  }

  /** Cancel every non-terminal job of the owner (clear queue). */
  async clearQueue(ownerId: number): Promise<number> {
    const jobs = await this.listJobs(ownerId, 300);
    let n = 0;
    for (const j of jobs) {
      if (!isTerminal(j.status) && await this.setJobStatus(j.id, "CANCELLED")) n++;
    }
    return n;
  }

  // ---- reports -----------------------------------------------------------
  async saveReport(ownerId: number, kind: string, title: string, markdown: string, opts: { jobId?: string; projectId?: string | null } = {}): Promise<Report> {
    const id = newId("RPT");
    let r2Key: string | undefined;
    if (this.env.FILES) {
      r2Key = `reports/${id}.md`;
      await this.env.FILES.put(r2Key, markdown);
    }
    return this.put("reports", {
      id, ownerId, kind, title: title.slice(0, 200), markdown: markdown.slice(0, 60000),
      jobId: opts.jobId, projectId: opts.projectId ?? null, r2Key, createdAt: now(),
    });
  }
  async listReports(ownerId: number, limit = 20): Promise<Report[]> {
    return (await this.list<Report>("reports", 300)).filter((r) => r.ownerId === ownerId).slice(0, limit);
  }
  async getReport(ownerId: number, id: string): Promise<Report | null> {
    const r = await this.get<Report>("reports", id);
    return r && r.ownerId === ownerId ? r : null;
  }

  // ---- audit / usage -----------------------------------------------------
  async audit(userId: number, action: string, detail: string): Promise<void> {
    await this.put("audit", { id: newId("AUD"), userId, action, detail: detail.slice(0, 1000), at: now() });
  }
  async listAudit(limit = 20): Promise<AuditEntry[]> { return this.list<AuditEntry>("audit", limit); }
  async recordUsage(userId: number, kind: string, opts: { provider?: string; estTokens?: number; detail?: string } = {}): Promise<void> {
    await this.put("usage", { id: newId("USG"), userId, kind, ...opts, at: now() });
  }
  async usageSummary(userId: number): Promise<{ total: number; byKind: Record<string, number>; estTokens: number }> {
    const rows = (await this.list<UsageEntry>("usage", 1000)).filter((u) => u.userId === userId);
    const byKind: Record<string, number> = {};
    let estTokens = 0;
    for (const r of rows) { byKind[r.kind] = (byKind[r.kind] || 0) + 1; estTokens += r.estTokens || 0; }
    return { total: rows.length, byKind, estTokens };
  }

  // ---- scan authorizations ----------------------------------------------
  async createAuthz(ownerId: number, chatId: number, tool: string, target: string, scope: string, ttlMs = 30 * 60 * 1000): Promise<ScanAuth> {
    return this.put("authz", {
      id: newId("AZ"), ownerId, chatId, tool, target, scope, status: "pending",
      createdAt: now(), expiresAt: new Date(Date.now() + ttlMs).toISOString(),
    });
  }
  async getAuthz(id: string): Promise<ScanAuth | null> {
    const a = await this.get<ScanAuth>("authz", id);
    if (a && a.status === "pending" && Date.parse(a.expiresAt) < Date.now()) {
      a.status = "expired";
      await this.put("authz", a);
    }
    return a;
  }
  async updateAuthz(id: string, patch: Partial<ScanAuth>): Promise<ScanAuth | null> {
    const a = await this.get<ScanAuth>("authz", id);
    if (!a) return null;
    return this.put("authz", { ...a, ...patch, id: a.id });
  }
  async listAuthz(ownerId: number, limit = 20): Promise<ScanAuth[]> {
    return (await this.list<ScanAuth>("authz", 100)).filter((a) => a.ownerId === ownerId).slice(0, limit);
  }
}

export function getStore(env: Env): Store { return new Store(env); }
