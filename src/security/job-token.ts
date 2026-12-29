/** Short-lived HMAC-signed job credentials + replay nonce (WebCrypto, Workers-safe). */
const enc = new TextEncoder();
const b64u = (buf: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(buf as ArrayBuffer))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
async function key(secret: string) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign","verify"]);
}
export async function signJobToken(secret: string, jobId: string, ttlSec = 600): Promise<string> {
  const payload = { jobId, exp: Math.floor(Date.now()/1000) + ttlSec, nonce: crypto.randomUUID() };
  const body = b64u(enc.encode(JSON.stringify(payload)));
  const sig = await crypto.subtle.sign("HMAC", await key(secret), enc.encode(body));
  return `${body}.${b64u(sig)}`;
}
export async function verifyJobToken(secret: string, token: string, jobId: string): Promise<boolean> {
  const [body, sig] = token.split(".");
  if (!body || !sig) return false;
  try {
    const payload = JSON.parse(atob(body.replace(/-/g,"+").replace(/_/g,"/")));
    if (payload.jobId !== jobId || payload.exp < Math.floor(Date.now()/1000)) return false;
    const sigBytes = Uint8Array.from(atob(sig.replace(/-/g,"+").replace(/_/g,"/")), c => c.charCodeAt(0));
    return crypto.subtle.verify("HMAC", await key(secret), sigBytes, enc.encode(body));
  } catch { return false; }
}
