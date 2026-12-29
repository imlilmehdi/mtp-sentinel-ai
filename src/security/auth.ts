export function parseAdminIds(raw: string | undefined): Set<number> {
  const out = new Set<number>();
  if (!raw) return out;
  for (const part of raw.split(/[,\s]+/)) {
    const n = Number(part.trim());
    if (Number.isSafeInteger(n) && n > 0) out.add(n);
  }
  return out;
}
export function isAuthorized(userId: number | undefined, rawAdminIds: string | undefined): boolean {
  if (!userId) return false;
  return parseAdminIds(rawAdminIds).has(userId);
}
export function verifyWebhookSecret(headerValue: string | null, expected: string | undefined): boolean {
  if (!expected) return false; // fail closed: secret must be configured
  if (!headerValue || headerValue.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) diff |= headerValue.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}
