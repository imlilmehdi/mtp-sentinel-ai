export interface Env {
  DB?: D1Database;
  FILES?: R2Bucket;
  CACHE?: KVNamespace;
  AI?: Ai;
  JOBS?: Queue;
  SESSION?: DurableObjectNamespace;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_WEBHOOK_SECRET?: string;
  ADMIN_TELEGRAM_IDS?: string;
  AI_API_KEY?: string;
  AI_BASE_URL?: string;
  AI_MODEL?: string;
  WORKERS_AI_MODEL?: string;
  /** Isolated runner. Both URL + secret must be set or the bot says honestly that no runner exists. */
  RUNNER_API_URL?: string;
  RUNNER_API_SECRET?: string;
  /** Legacy alias for RUNNER_API_SECRET. */
  RUNNER_AUTH_SECRET?: string;
  GITHUB_REPO?: string; GITHUB_TOKEN?: string;
}
// Minimal structural types so the project type-checks without @cloudflare/workers-types installed.
export interface D1Database { prepare(sql: string): D1Statement; }
export interface D1Statement {
  bind(...values: unknown[]): D1Statement;
  run(): Promise<unknown>;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
}
export interface R2ObjectBody { arrayBuffer(): Promise<ArrayBuffer>; text(): Promise<string>; }
export interface R2Bucket {
  put(key: string, value: ArrayBuffer | Uint8Array | string, opts?: unknown): Promise<unknown>;
  get(key: string): Promise<R2ObjectBody | null>;
  delete(key: string): Promise<void>;
  list?(opts?: { prefix?: string }): Promise<{ objects: Array<{ key: string; size: number }> }>;
}
export interface KVNamespace {
  get(key: string, type?: string): Promise<string | ArrayBuffer | null>;
  put(key: string, value: string | ArrayBuffer | Uint8Array, opts?: unknown): Promise<void>;
  delete?(key: string): Promise<void>;
  list?(opts?: { prefix?: string }): Promise<{ keys: Array<{ name: string }> }>;
}
export interface Ai { run(model: string, input: unknown): Promise<unknown>; }
export interface Queue { send(message: unknown): Promise<void>; }
export interface DurableObjectStub { fetch(req: Request): Promise<Response>; }
export interface DurableObjectNamespace { idFromName(name: string): unknown; get(id: unknown): DurableObjectStub; }
export interface DurableObjectStorage {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
  list<T = unknown>(opts?: { prefix?: string }): Promise<Map<string, T>>;
}
export interface DurableObjectState { storage: DurableObjectStorage; }

export function runnerSecret(env: Env): string | undefined {
  return env.RUNNER_API_SECRET || env.RUNNER_AUTH_SECRET || undefined;
}
export function runnerConfigured(env: Env): boolean {
  return Boolean(env.RUNNER_API_URL && runnerSecret(env));
}
