/**
 * Back-compat wrappers over the document store (src/storage/store.ts).
 * New code should use getStore(env) directly.
 */
import type { Env } from "../config/env.ts";
import type { JobState } from "../jobs.ts";
import { getStore, newId } from "./store.ts";

export { newId };

export async function ensureUser(env: Env, telegramId: number, username?: string): Promise<void> {
  await getStore(env).ensureUser(telegramId, username);
}
export async function createJob(env: Env, telegramId: number, kind: string, input: string): Promise<string> {
  return (await getStore(env).createJob(telegramId, kind, input)).id;
}
export async function setJobStatus(env: Env, id: string, status: JobState, result?: string): Promise<void> {
  await getStore(env).setJobStatus(id, status, { result });
}
export async function audit(env: Env, telegramId: number, action: string, detail: string): Promise<void> {
  await getStore(env).audit(telegramId, action, detail);
}
