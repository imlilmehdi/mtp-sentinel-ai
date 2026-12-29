import type { Env } from "../config/env.ts";
import { runnerConfigured } from "../config/env.ts";

/**
 * Tool registry. Workers never execute untrusted code directly.
 * `available` is computed from the live env: runner-backed tools are only
 * available when RUNNER_API_URL + RUNNER_API_SECRET are configured.
 * The bot must say so honestly instead of faking tool output.
 */
export type ToolEnv = "worker" | "github-actions" | "runner";
export interface ToolSpec {
  name: string; description: string; timeoutSec: number;
  needsApproval: boolean; runnerBacked: boolean;
  environment: ToolEnv; inputSchema: string; maxInputBytes: number;
}
export const TOOL_SPECS: ToolSpec[] = [
  { name: "passive-web-scan", description: "چک پسیو هدرها/تکنولوژی داخل Worker", timeoutSec: 30, needsApproval: false, runnerBacked: false, environment: "worker", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "python", description: "اجرای تست/اسکریپت پایتون در sandbox", timeoutSec: 120, needsApproval: true, runnerBacked: true, environment: "runner", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "node", description: "build/test پروژه Node در sandbox", timeoutSec: 180, needsApproval: true, runnerBacked: true, environment: "runner", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "semgrep", description: "تحلیل استاتیک امنیتی", timeoutSec: 300, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "nuclei", description: "اسکن آسیب‌پذیری در محدوده مجاز", timeoutSec: 600, needsApproval: true, runnerBacked: true, environment: "runner", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "nmap", description: "کشف پورت در محدوده مجاز", timeoutSec: 300, needsApproval: true, runnerBacked: true, environment: "runner", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "jadx", description: "تحلیل APK", timeoutSec: 300, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "trivy", description: "اسکن وابستگی‌ها و کانتینر", timeoutSec: 300, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "target:string", maxInputBytes: 1048576 },
  { name: "apk-static", description: "تحلیل استاتیک APK داخل Worker", timeoutSec: 60, needsApproval: false, runnerBacked: false, environment: "worker", inputSchema: "file:apk<=20MiB", maxInputBytes: 20971520 },
  { name: "code-static", description: "تحلیل کد/ZIP و راز هاردکد داخل Worker", timeoutSec: 60, needsApproval: false, runnerBacked: false, environment: "worker", inputSchema: "file:zip|code<=20MiB", maxInputBytes: 20971520 },
  { name: "dependency-osv", description: "چک آسیب‌پذیری وابستگی با OSV", timeoutSec: 60, needsApproval: false, runnerBacked: false, environment: "worker", inputSchema: "packages[]", maxInputBytes: 1048576 },
  { name: "ctf-solver", description: "حل‌کننده چالش تمرینی CTF", timeoutSec: 30, needsApproval: false, runnerBacked: false, environment: "worker", inputSchema: "text", maxInputBytes: 65536 },
  { name: "gitleaks", description: "پیدا کردن راز در ریپو (GitHub Actions)", timeoutSec: 600, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "repo", maxInputBytes: 1048576 },
  { name: "bandit", description: "تحلیل امنیتی پایتون (GitHub Actions)", timeoutSec: 600, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "repo", maxInputBytes: 1048576 },
  { name: "eslint", description: "تحلیل کد JS/TS (GitHub Actions)", timeoutSec: 600, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "repo", maxInputBytes: 1048576 },
  { name: "apktool", description: "باز کردن APK (GitHub Actions)", timeoutSec: 900, needsApproval: false, runnerBacked: true, environment: "github-actions", inputSchema: "file:apk", maxInputBytes: 52428800 },
  { name: "mobsf", description: "تحلیل سنگین موبایل — اختیاری، نیازمند محیط جدا", timeoutSec: 1800, needsApproval: true, runnerBacked: true, environment: "runner", inputSchema: "file:apk", maxInputBytes: 52428800 },
];

export interface ToolAvailability extends ToolSpec { available: boolean; }
export function toolRegistry(env: Env): ToolAvailability[] {
  const runner = runnerConfigured(env);
  const gh = Boolean(env.GITHUB_REPO && env.GITHUB_TOKEN);
  return TOOL_SPECS.map((t) => ({ ...t,
    available: t.environment === "worker" ? true : t.environment === "github-actions" ? gh : runner }));
}
export function findTool(env: Env, name: string): ToolAvailability | null {
  return toolRegistry(env).find((t) => t.name === name.toLowerCase()) || null;
}

/** Back-compat static view (runner tools unavailable until configured). */
export const TOOL_REGISTRY: ToolAvailability[] = toolRegistry({});

export interface Runner { available: boolean; run(tool: string, input: unknown): Promise<unknown>; }
export class UnconfiguredRunner implements Runner {
  available = false;
  async run(): Promise<never> { throw new Error("Runner ایزوله هنوز پیکربندی نشده است (RUNNER_API_URL/RUNNER_API_SECRET نیست)."); }
}
