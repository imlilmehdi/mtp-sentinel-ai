export type FileKind = "archive" | "apk" | "code" | "config" | "log" | "unknown";
export function classifyFile(name: string): FileKind {
  const n = name.toLowerCase();
  if (/\.(zip|tar|gz|tgz|7z|rar)$/.test(n)) return "archive";
  if (/\.apk$/.test(n)) return "apk";
  if (/\.(py|js|ts|tsx|jsx|php|java|kt|go|rs|c|cpp|cs|rb)$/.test(n)) return "code";
  if (/\.(json|ya?ml|toml|ini|conf|env\.example)$/.test(n) || n === "dockerfile") return "config";
  if (/\.log$/.test(n)) return "log";
  return "unknown";
}
export const MAX_UPLOAD_BYTES = 20 * 1024 * 1024; // Telegram Bot API getFile limit
export function fileKindFa(kind: FileKind): string {
  return { archive: "آرشیو پروژه", apk: "APK اندروید", code: "فایل کد", config: "فایل کانفیگ", log: "لاگ", unknown: "نامشخص" }[kind];
}
