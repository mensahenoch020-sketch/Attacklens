const TIMEOUT_MS = 10_000;
const MAX_BYTES = 500_000;

export function validateTarget(raw: unknown) {
  if (typeof raw !== "string" || raw.length > 2048) throw new Error("Enter a valid website address.");
  const url = new URL(raw);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Only HTTP and HTTPS websites can be tested.");
  if (url.username || url.password) throw new Error("Website addresses cannot include credentials.");
  if (url.port && !["80", "443"].includes(url.port)) throw new Error("Custom network ports are blocked in the hosted tester.");
  const host = url.hostname.toLowerCase();
  if (["localhost", "0.0.0.0", "127.0.0.1", "::1", "metadata.google.internal"].includes(host) || host.endsWith(".local") || host.endsWith(".internal") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) throw new Error("Private-network and IP-address targets are blocked in the hosted tester.");
  url.hash = "";
  return url;
}

export async function boundedFetch(start: URL, init: RequestInit = {}) {
  let current = start;
  for (let redirects = 0; redirects < 4; redirects += 1) {
    const response = await fetch(current, { ...init, redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS), headers: { "user-agent": "AttackLens-Verified-Tester/1.0", accept: "*/*", ...(init.headers ?? {}) } });
    if (![301, 302, 303, 307, 308].includes(response.status)) return { response, finalUrl: current };
    const location = response.headers.get("location"); if (!location) return { response, finalUrl: current };
    current = validateTarget(new URL(location, current).toString());
  }
  throw new Error("The website redirected too many times.");
}

export async function limitedText(response: Response, maxBytes = MAX_BYTES) {
  const reader = response.body?.getReader(); if (!reader) return "";
  const chunks: Uint8Array[] = []; let total = 0;
  while (true) { const { done, value } = await reader.read(); if (done) break; if (value) { total += value.byteLength; if (total > maxBytes) { await reader.cancel(); break; } chunks.push(value); } }
  const merged = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0)); let offset = 0;
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.length; }
  return new TextDecoder().decode(merged);
}

export function sameOrigin(base: URL, candidate: string) {
  try { const url = new URL(candidate, base); return url.origin === base.origin && ["http:", "https:"].includes(url.protocol) ? url : null; } catch { return null; }
}
