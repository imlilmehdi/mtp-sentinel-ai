import type { Env } from "../config/env.ts";

export interface ChatMessage { role: "system" | "user" | "assistant"; content: string; }
export interface LLMProvider { name: string; complete(messages: ChatMessage[], opts?: { maxTokens?: number }): Promise<string>; }

export const WORKERS_AI_PRIMARY = "@cf/google/gemma-4-26b-a4b-it";
export const WORKERS_AI_BACKUP = "@cf/qwen/qwen3.8-27b";
const DEPRECATED_MODELS = new Set(["@cf/meta/llama-3.1-8b-instruct"]);

export class WorkersAIProvider implements LLMProvider {
  name = "cloudflare-workers-ai";
  private ai: NonNullable<Env["AI"]>; private models: string[];
  constructor(ai: NonNullable<Env["AI"]>, model?: string) {
    this.ai = ai;
    const preferred = model && !DEPRECATED_MODELS.has(model) ? model : WORKERS_AI_PRIMARY;
    this.models = [...new Set([preferred, WORKERS_AI_PRIMARY, WORKERS_AI_BACKUP])];
  }
  async complete(messages: ChatMessage[], opts?: { maxTokens?: number }): Promise<string> {
    let lastError: unknown;
    for (const model of this.models) {
      try {
        // Keep the binding as receiver: extracting ai.run loses `this` in Workers.
        const out = (await this.ai.run(model, { messages, max_tokens: opts?.maxTokens ?? 640, temperature: 0.4 })) as {
          response?: string;
          choices?: Array<{ message?: { content?: string } }>;
        };
        const text = out?.response || out?.choices?.[0]?.message?.content;
        if (text) return text;
        lastError = new Error("Workers AI empty response");
      } catch (e) { lastError = e; }
    }
    throw lastError instanceof Error ? lastError : new Error("Workers AI unavailable");
  }
}

export class OpenAICompatibleProvider implements LLMProvider {
  name = "openai-compatible";
  private baseUrl: string; private apiKey: string; private model: string; private fetchFn: typeof fetch;
  constructor(baseUrl: string, apiKey: string, model: string, fetchFn: typeof fetch = (...args: Parameters<typeof fetch>) => fetch(...args)) { this.baseUrl = baseUrl; this.apiKey = apiKey; this.model = model; this.fetchFn = fetchFn; }
  async complete(messages: ChatMessage[], opts?: { maxTokens?: number }): Promise<string> {
    const res = await this.fetchFn(`${this.baseUrl.replace(/\/$/, "")}/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${this.apiKey}` },
      body: JSON.stringify({ model: this.model, messages, max_tokens: opts?.maxTokens ?? 640, temperature: 0.4 }),
    });
    if (!res.ok) throw new Error(`LLM provider HTTP ${res.status}`);
    const data = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const text = data.choices?.[0]?.message?.content;
    if (!text) throw new Error("LLM provider empty response");
    return text;
  }
}

/** Returns null when no provider is configured — caller must say so honestly, never fake an answer. */
export function selectProvider(env: Env): LLMProvider | null {
  if (env.AI_API_KEY && env.AI_BASE_URL && env.AI_MODEL) {
    return new OpenAICompatibleProvider(env.AI_BASE_URL, env.AI_API_KEY, env.AI_MODEL);
  }
  if (env.AI) return new WorkersAIProvider(env.AI, env.WORKERS_AI_MODEL);
  return null;
}
