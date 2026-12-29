import type { Env } from "./config/env.ts";
export const GITHUB_REPO_DEFAULT = "imlilmehdi/mtp-sentinel-ai";
export function githubRepo(env: Env): string { return env.GITHUB_REPO || GITHUB_REPO_DEFAULT; }
export async function dispatchWorkflow(env: Env, workflow: string, inputs: Record<string,string> = {}): Promise<{ok:boolean;status:number;repo:string;url:string}> {
  const repo = githubRepo(env);
  const url = `https://github.com/${repo}/actions/workflows/${workflow}`;
  if (!env.GITHUB_TOKEN) return { ok:false, status:0, repo, url };
  const res = await fetch(`https://api.github.com/repos/${repo}/actions/workflows/${workflow}/dispatches`, {
    method:"POST",
    headers:{ Authorization:`Bearer ${env.GITHUB_TOKEN}`, Accept:"application/vnd.github+json", "X-GitHub-Api-Version":"2022-11-28", "Content-Type":"application/json", "User-Agent":"mtp-sentinel-ai" },
    body: JSON.stringify({ ref:"main", inputs }),
  });
  return { ok: res.status===204, status: res.status, repo, url };
}
export async function dispatchCodeAnalysis(env: Env) { return dispatchWorkflow(env, "code-analysis.yml", {}); }
export async function dispatchApkAnalysis(env: Env, sourceRunId: string) { return dispatchWorkflow(env, "apk-analysis.yml", { source_run_id: sourceRunId }); }
