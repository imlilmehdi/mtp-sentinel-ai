import type { DurableObjectState, Env } from "../config/env.ts";

/**
 * Conversation + project memory.
 * Primary: SessionDO (one instance per owner) with real DO storage.
 * Fallback: KV keys `sess:*`. Last resort: in-process memory (not persistent,
 * and status reporting says so honestly).
 */

export interface ChatTurn { role: "user" | "assistant"; content: string; at: number; }
export interface ProjectNote { note: string; at: number; }

const MAX_TURNS = 40;
const MAX_NOTES = 100;

/** The Durable Object class. Exported from src/index.ts as `SessionDO`. */
export class SessionDO {
  private state: DurableObjectState;
  constructor(state: DurableObjectState, env: Env) { this.state = state; void env; }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const st = this.state.storage;
    const body = req.method === "POST" || req.method === "PUT"
      ? (await req.json().catch(() => ({}))) as Record<string, unknown> : {};
    const scope = `${body.userId ?? url.searchParams.get("userId") ?? ""}:${body.projectId ?? url.searchParams.get("projectId") ?? "general"}`;

    switch (`${req.method} ${url.pathname}`) {
      case "GET /health":
        return Response.json({ ok: true, service: "mtp-sentinel-session" });
      case "GET /history":
        return Response.json({ turns: (await st.get<ChatTurn[]>(`hist:${scope}`)) || [] });
      case "POST /history/append": {
        const turns = (await st.get<ChatTurn[]>(`hist:${scope}`)) || [];
        turns.push({ role: body.role === "assistant" ? "assistant" : "user", content: String(body.content || "").slice(0, 2000), at: Date.now() });
        await st.put(`hist:${scope}`, turns.slice(-MAX_TURNS));
        return Response.json({ ok: true, count: Math.min(turns.length, MAX_TURNS) });
      }
      case "POST /history/clear":
        await st.delete(`hist:${scope}`);
        return Response.json({ ok: true });
      case "GET /memory":
        return Response.json({ notes: (await st.get<ProjectNote[]>(`mem:${scope}`)) || [] });
      case "POST /memory": {
        const notes = (await st.get<ProjectNote[]>(`mem:${scope}`)) || [];
        notes.push({ note: String(body.note || "").slice(0, 1000), at: Date.now() });
        await st.put(`mem:${scope}`, notes.slice(-MAX_NOTES));
        return Response.json({ ok: true, count: notes.length });
      }
      case "GET /active-project":
        return Response.json({ projectId: (await st.get<string>(`active:${body.userId ?? url.searchParams.get("userId")}`)) || null });
      case "POST /active-project":
        if (body.projectId) await st.put(`active:${body.userId}`, String(body.projectId));
        else await st.delete(`active:${body.userId}`);
        return Response.json({ ok: true });
      // Generic KV surface used by the document store when neither D1 nor KV exists.
      case "GET /kv": {
        const v = await st.get<string>(`kv:${url.searchParams.get("key") || ""}`);
        return Response.json({ value: v ?? null });
      }
      case "PUT /kv":
        await st.put(`kv:${String(body.key || "")}`, String(body.value ?? ""));
        return Response.json({ ok: true });
      case "DELETE /kv":
        await st.delete(`kv:${url.searchParams.get("key") || ""}`);
        return Response.json({ ok: true });
      default:
        return Response.json({ ok: false, error: "not found" }, { status: 404 });
    }
  }
}

export interface SessionClient {
  backend: "durable-object" | "kv" | "memory";
  persistent: boolean;
  history(userId: number, projectId?: string | null): Promise<ChatTurn[]>;
  appendTurn(userId: number, projectId: string | null, role: "user" | "assistant", content: string): Promise<void>;
  clearHistory(userId: number, projectId?: string | null): Promise<void>;
  notes(userId: number, projectId?: string | null): Promise<ProjectNote[]>;
  addNote(userId: number, projectId: string | null, note: string): Promise<void>;
  activeProject(userId: number): Promise<string | null>;
  setActiveProject(userId: number, projectId: string | null): Promise<void>;
}

const memFallback = new Map<string, string>();

export function sessionClient(env: Env): SessionClient {
  if (env.SESSION) {
    const stub = env.SESSION.get(env.SESSION.idFromName("owner-session"));
    const call = async (path: string, init?: RequestInit): Promise<any> => {
      const res = await stub.fetch(new Request(`https://session${path}`, {
        ...init, headers: { "content-type": "application/json" },
      }));
      return res.json().catch(() => ({}));
    };
    const post = (path: string, data: unknown) => call(path, { method: "POST", body: JSON.stringify(data) });
    return {
      backend: "durable-object", persistent: true,
      history: async (u, p) => (await call(`/history?userId=${u}&projectId=${p || "general"}`)).turns || [],
      appendTurn: async (u, p, role, content) => { await post("/history/append", { userId: u, projectId: p || "general", role, content }); },
      clearHistory: async (u, p) => { await post("/history/clear", { userId: u, projectId: p || "general" }); },
      notes: async (u, p) => (await call(`/memory?userId=${u}&projectId=${p || "general"}`)).notes || [],
      addNote: async (u, p, note) => { await post("/memory", { userId: u, projectId: p || "general", note }); },
      activeProject: async (u) => (await call(`/active-project?userId=${u}`)).projectId || null,
      setActiveProject: async (u, p) => { await post("/active-project", { userId: u, projectId: p }); },
    };
  }
  // KV or in-process memory share the same JSON-blob logic.
  const kv = env.CACHE;
  const get = async (k: string): Promise<string | null> =>
    kv ? (await kv.get(k)) as string | null : memFallback.get(k) ?? null;
  const put = async (k: string, v: string): Promise<void> => {
    if (kv) await kv.put(k, v); else memFallback.set(k, v);
  };
  const del = async (k: string): Promise<void> => {
    if (kv?.delete) await kv.delete(k); else if (!kv) memFallback.delete(k); else await kv.put(k, "");
  };
  const readArr = async <T>(k: string): Promise<T[]> => {
    try { return JSON.parse((await get(k)) || "[]") as T[]; } catch { return []; }
  };
  return {
    backend: kv ? "kv" : "memory", persistent: Boolean(kv),
    history: (u, p) => readArr<ChatTurn>(`sess:hist:${u}:${p || "general"}`),
    appendTurn: async (u, p, role, content) => {
      const k = `sess:hist:${u}:${p || "general"}`;
      const turns = await readArr<ChatTurn>(k);
      turns.push({ role, content: content.slice(0, 2000), at: Date.now() });
      await put(k, JSON.stringify(turns.slice(-MAX_TURNS)));
    },
    clearHistory: async (u, p) => { await del(`sess:hist:${u}:${p || "general"}`); },
    notes: (u, p) => readArr<ProjectNote>(`sess:mem:${u}:${p || "general"}`),
    addNote: async (u, p, note) => {
      const k = `sess:mem:${u}:${p || "general"}`;
      const notes = await readArr<ProjectNote>(k);
      notes.push({ note: note.slice(0, 1000), at: Date.now() });
      await put(k, JSON.stringify(notes.slice(-MAX_NOTES)));
    },
    activeProject: async (u) => (await get(`sess:active:${u}`)) || null,
    setActiveProject: async (u, p) => { if (p) await put(`sess:active:${u}`, p); else await del(`sess:active:${u}`); },
  };
}
