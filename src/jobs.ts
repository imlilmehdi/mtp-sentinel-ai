export type JobState = "PENDING" | "VALIDATING" | "QUEUED" | "RUNNING" | "WAITING_FOR_APPROVAL" | "COMPLETED" | "FAILED" | "CANCELLED";
const TRANSITIONS: Record<JobState, JobState[]> = {
  PENDING: ["VALIDATING", "QUEUED", "RUNNING", "WAITING_FOR_APPROVAL", "CANCELLED", "FAILED"],
  VALIDATING: ["QUEUED", "RUNNING", "WAITING_FOR_APPROVAL", "FAILED", "CANCELLED"],
  QUEUED: ["RUNNING", "CANCELLED", "FAILED"],
  RUNNING: ["COMPLETED", "FAILED", "CANCELLED", "WAITING_FOR_APPROVAL", "QUEUED"], // QUEUED = transient-failure retry
  WAITING_FOR_APPROVAL: ["QUEUED", "RUNNING", "CANCELLED", "FAILED"],
  COMPLETED: [], FAILED: ["QUEUED"], CANCELLED: [],
};
export function canTransition(from: JobState, to: JobState): boolean {
  return from === to || TRANSITIONS[from].includes(to);
}
export function isTerminal(s: JobState): boolean {
  return s === "COMPLETED" || s === "FAILED" || s === "CANCELLED";
}
export function progressBar(pct: number): string {
  const filled = Math.round(Math.max(0, Math.min(100, pct)) / 10);
  return `[${"█".repeat(filled)}${"░".repeat(10 - filled)}] ${pct}%`;
}
export function jobStateFa(s: JobState): string {
  return {
    PENDING: "در انتظار", VALIDATING: "در حال بررسی", QUEUED: "در صف", RUNNING: "در حال اجرا",
    WAITING_FOR_APPROVAL: "منتظر تأیید تو", COMPLETED: "تمام شد ✅", FAILED: "ناموفق ❌", CANCELLED: "لغو شد 🚫",
  }[s];
}
export function progressFor(s: JobState): number {
  return { PENDING: 5, VALIDATING: 15, QUEUED: 25, WAITING_FOR_APPROVAL: 30, RUNNING: 60, COMPLETED: 100, FAILED: 100, CANCELLED: 100 }[s];
}
