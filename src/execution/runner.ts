import type { Env } from "../config/env.ts";
import { runnerConfigured, runnerSecret } from "../config/env.ts";
import { findTool } from "./runner-interface.ts";

/**
 * Client for the isolated runner service.
 *
 * Contract expected from the runner:
 *   GET  {RUNNER_API_URL}/health            -> 200 { ok: true, tools?: string[] }
 *   POST {RUNNER_API_URL}/run               -> { ok, output?, error?, exitCode?, durationMs? }
 *        headers: authorization: Bearer <secret>, x-runner-secret: <secret>
 *        body:    { tool, target?, input?, jobId?, timeoutSec, callbackUrl? }
 *   The runner may instead answer 202 and later POST the result to
 *   {worker}/runner/callback with header x-runner-secret.
 *
 * If RUNNER_API_URL / RUNNER_API_SECRET are missing, every call throws
 * RunnerNotConfigured — the bot reports that honestly, never fakes output.
 */

export class RunnerNotConfigured extends Error {
  constructor() { super("Runner ایزوله پیکربندی نشده است: RUNNER_API_URL و RUNNER_API_SECRET تنظیم نشده‌اند؛ اجرای واقعی ابزار ممکن نیست."); }
}
export class RunnerError extends Error {
  status?: number;
  constructor(message: string, status?: number) { super(message); this.status = status; }
  /** 5xx / network failures are worth a queue retry; 4xx are not. */
  get transient(): boolean { return this.status === undefined || this.status >= 500; }
}

export interface RunnerResult {
  ok: boolean; output: string; error?: string;
  exitCode?: number; durationMs?: number; accepted?: boolean;
}

export class RunnerClient {
  private base: string;
  private secret: string;
  private fetchFn: typeof fetch;
  readonly configured: boolean;

  constructor(env: Env, fetchFn: typeof fetch = (...args: Parameters<typeof fetch>) => fetch(...args)) {
    this.configured = runnerConfigured(env);
    this.base = (env.RUNNER_API_URL || "").replace(/\/+$/, "");
    this.secret = runnerSecret(env) || "";
    this.fetchFn = fetchFn;
  }

  private headers(): Record<string, string> {
    return {
      "content-type": "application/json",
      authorization: `Bearer ${this.secret}`,
      "x-runner-secret": this.secret,
    };
  }

  async health(timeoutMs = 5000): Promise<{ ok: boolean; detail: string; tools?: string[] }> {
    if (!this.configured) return { ok: false, detail: "پیکربندی نشده (RUNNER_API_URL/RUNNER_API_SECRET نیست)" };
    try {
      const res = await this.fetchFn(`${this.base}/health`, {
        headers: this.headers(), signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) return { ok: false, detail: `runner پاسخ HTTP ${res.status} داد` };
      const data = (await res.json().catch(() => ({}))) as { ok?: boolean; tools?: string[] };
      return { ok: data.ok !== false, detail: "در دسترس است", tools: data.tools };
    } catch (e) {
      return { ok: false, detail: `در دسترس نیست (${e instanceof Error ? e.message : "خطای شبکه"})` };
    }
  }

  async runTool(
    env: Env, tool: string,
    payload: { target?: string; input?: string; jobId?: string; callbackUrl?: string; jobToken?: string },
  ): Promise<RunnerResult> {
    if (!this.configured) throw new RunnerNotConfigured();
    const spec = findTool(env, tool);
    if (!spec) throw new RunnerError(`ابزار ناشناخته: ${tool}`, 400);
    if (!spec.runnerBacked) throw new RunnerError(`ابزار ${tool} داخل Worker اجرا می‌شود، نه runner.`, 400);
    let res: Response;
    try {
      res = await this.fetchFn(`${this.base}/run`, {
        method: "POST", headers: this.headers(),
        body: JSON.stringify({ tool: spec.name, timeoutSec: spec.timeoutSec, ...payload }),
        signal: AbortSignal.timeout((spec.timeoutSec + 30) * 1000),
      });
    } catch (e) {
      throw new RunnerError(`ارتباط با runner قطع شد: ${e instanceof Error ? e.message : "خطای شبکه"}`);
    }
    if (res.status === 202) {
      return { ok: true, accepted: true, output: "runner کار را پذیرفت و نتیجه را با callback می‌فرستد." };
    }
    const data = (await res.json().catch(() => null)) as
      { ok?: boolean; output?: string; error?: string; exitCode?: number; durationMs?: number } | null;
    if (!res.ok) throw new RunnerError(data?.error || `runner پاسخ HTTP ${res.status} داد`, res.status);
    if (!data) throw new RunnerError("پاسخ runner قابل خواندن نبود (JSON نیست).", 502);
    return {
      ok: data.ok !== false,
      output: String(data.output || "").slice(0, 30000),
      error: data.error, exitCode: data.exitCode, durationMs: data.durationMs,
    };
  }
}

export function getRunner(env: Env, fetchFn?: typeof fetch): RunnerClient {
  return new RunnerClient(env, fetchFn);
}
