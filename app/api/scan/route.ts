import { NextRequest, NextResponse } from "next/server";

type Severity = "high" | "medium" | "low" | "info" | "pass";
type Finding = { id: string; title: string; severity: Severity; category: string; summary: string; evidence: string; fix: string };
const MAX_HTML_BYTES = 1_000_000;
const REQUEST_TIMEOUT_MS = 12_000;

function validatePublicUrl(raw: unknown) {
  if (typeof raw !== "string" || raw.length > 2048) throw new Error("Enter a valid website address.");
  const url = new URL(raw);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("Only HTTP and HTTPS websites can be scanned.");
  if (url.username || url.password) throw new Error("Website addresses cannot include credentials.");
  if (url.port && !["80", "443"].includes(url.port)) throw new Error("Custom network ports are not available in production-safe mode.");
  const host = url.hostname.toLowerCase();
  const forbidden = ["localhost", "0.0.0.0", "127.0.0.1", "::1", "metadata.google.internal"];
  if (forbidden.includes(host) || host.endsWith(".local") || host.endsWith(".internal") || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) throw new Error("Private-network and IP-address targets are blocked in this hosted scanner.");
  url.hash = "";
  return url;
}

async function safeFetch(start: URL, init: RequestInit = {}) {
  let current = start;
  for (let redirects = 0; redirects < 5; redirects += 1) {
    const response = await fetch(current, {
      ...init, redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      headers: { "user-agent": "AttackLens-Safe-Scanner/1.0", accept: "text/html,application/xhtml+xml", ...(init.headers ?? {}) },
    });
    if (![301, 302, 303, 307, 308].includes(response.status)) return { response, finalUrl: current };
    const location = response.headers.get("location");
    if (!location) return { response, finalUrl: current };
    current = validatePublicUrl(new URL(location, current).toString());
  }
  throw new Error("The website redirected too many times.");
}

async function readLimitedText(response: Response) {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = []; let total = 0;
  while (true) {
    const { done, value } = await reader.read(); if (done) break;
    if (value) { total += value.byteLength; if (total > MAX_HTML_BYTES) { await reader.cancel(); break; } chunks.push(value); }
  }
  const merged = new Uint8Array(chunks.reduce((sum, chunk) => sum + chunk.length, 0)); let offset = 0;
  for (const chunk of chunks) { merged.set(chunk, offset); offset += chunk.length; }
  return new TextDecoder().decode(merged);
}

function add(findings: Finding[], id: string, title: string, severity: Severity, category: string, summary: string, evidence: string, fix: string) {
  findings.push({ id, title, severity, category, summary, evidence, fix });
}
function headerCheck(findings: Finding[], headers: Headers, name: string, title: string, severity: Severity, summary: string, fix: string) {
  const value = headers.get(name);
  add(findings, `header-${name}`, value ? `${title} is enabled` : `${title} is missing`, value ? "pass" : severity, "Browser protection", value ? `The response includes ${name}.` : summary, value ?? `${name}: not present`, value ? "No action required." : fix);
}
async function smallPublicFile(base: URL, path: string) {
  try { const url = validatePublicUrl(new URL(path, base).toString()); const { response } = await safeFetch(url); await response.body?.cancel(); return response.ok; }
  catch { return false; }
}

export async function POST(request: NextRequest) {
  const started = Date.now();
  try {
    const body = await request.json();
    const target = validatePublicUrl(body?.url);
    const { response, finalUrl } = await safeFetch(target, { headers: { origin: "https://security-check.invalid" } });
    const contentType = response.headers.get("content-type") ?? "";
    if (!contentType.includes("text/html") && !contentType.includes("application/xhtml+xml")) throw new Error("The target did not return a website page that AttackLens can inspect.");
    const html = await readLimitedText(response);
    const findings: Finding[] = [];

    add(findings, "https", "HTTPS transport", finalUrl.protocol === "https:" ? "pass" : "high", "Transport", finalUrl.protocol === "https:" ? "The final page is protected by HTTPS." : "The page is delivered without encryption, allowing traffic interception.", finalUrl.toString(), finalUrl.protocol === "https:" ? "No action required." : "Redirect all HTTP traffic to HTTPS and use a valid certificate.");
    headerCheck(findings, response.headers, "strict-transport-security", "Strict Transport Security", "medium", "Browsers are not instructed to always use HTTPS for this host.", "Add a carefully tested Strict-Transport-Security header.");
    headerCheck(findings, response.headers, "content-security-policy", "Content Security Policy", "medium", "The browser has no declared policy limiting where scripts and other resources may load from.", "Add a restrictive Content-Security-Policy and test it before enforcing.");
    headerCheck(findings, response.headers, "x-content-type-options", "MIME sniffing protection", "low", "Browsers may guess response types instead of respecting the declared content type.", "Send X-Content-Type-Options: nosniff.");
    headerCheck(findings, response.headers, "referrer-policy", "Referrer policy", "low", "Navigation may disclose more address information than necessary.", "Add a Referrer-Policy such as strict-origin-when-cross-origin.");
    headerCheck(findings, response.headers, "permissions-policy", "Permissions policy", "low", "Browser features such as camera or geolocation are not explicitly restricted.", "Add a Permissions-Policy that disables features the website does not use.");

    const csp = response.headers.get("content-security-policy") ?? "";
    const frame = response.headers.get("x-frame-options") ?? "";
    const framed = /frame-ancestors/i.test(csp) || /^(deny|sameorigin)$/i.test(frame);
    add(findings, "clickjacking", framed ? "Framing protection is enabled" : "Framing protection is missing", framed ? "pass" : "medium", "Browser protection", framed ? "The site limits which pages may embed it." : "Another website may be able to place this page in an invisible frame and trick users into clicking it.", framed ? (frame || csp.match(/frame-ancestors[^;]*/i)?.[0] || "frame protection present") : "No frame-ancestors directive or X-Frame-Options header", framed ? "No action required." : "Set CSP frame-ancestors 'none' or an appropriate allowlist.");

    const server = response.headers.get("server");
    add(findings, "server-banner", server ? "Server identity is exposed" : "Server identity is not exposed", server ? "low" : "pass", "Information exposure", server ? "The response advertises infrastructure information that can help targeted reconnaissance." : "No obvious server product banner was returned.", server ? `server: ${server}` : "server header not present", server ? "Remove or generalize the Server response header where possible." : "No action required.");

    const allowOrigin = response.headers.get("access-control-allow-origin"); const allowCredentials = response.headers.get("access-control-allow-credentials");
    if (allowOrigin === "*") add(findings, "cors", "Broad cross-origin access is allowed", allowCredentials === "true" ? "high" : "medium", "API exposure", "The response allows any website origin to read it. This may expose data if used on sensitive API responses.", `access-control-allow-origin: *${allowCredentials ? "; credentials: true" : ""}`, "Use a strict allowlist for trusted origins and never combine wildcard origins with credentials.");
    else add(findings, "cors", "Cross-origin policy is restricted", "pass", "API exposure", "The page did not return a wildcard cross-origin policy to an untrusted origin.", allowOrigin ? `access-control-allow-origin: ${allowOrigin}` : "No wildcard CORS header", "No action required.");

    const setCookie = response.headers.get("set-cookie");
    if (!setCookie) add(findings, "cookies", "No session cookie exposed on this page", "info", "Session security", "The scanned page did not set a cookie in its response.", "No Set-Cookie response header", "Authenticated routes should still be tested separately with disposable accounts.");
    else {
      const missingSecure = finalUrl.protocol === "https:" && !/;\s*secure\b/i.test(setCookie); const missingHttpOnly = !/;\s*httponly\b/i.test(setCookie); const missingSameSite = !/;\s*samesite=/i.test(setCookie);
      const weak = [missingSecure && "Secure", missingHttpOnly && "HttpOnly", missingSameSite && "SameSite"].filter(Boolean);
      add(findings, "cookies", weak.length ? "Cookie protections need attention" : "Cookie protections are present", missingSecure || missingHttpOnly ? "high" : missingSameSite ? "medium" : "pass", "Session security", weak.length ? "One or more cookies lack browser protections that help prevent theft or cross-site request abuse." : "The observed cookie includes Secure, HttpOnly and SameSite protections.", weak.length ? `Missing attributes: ${weak.join(", ")}` : "Secure; HttpOnly; SameSite present", weak.length ? `Add ${weak.join(", ")} to sensitive cookies.` : "No action required.");
    }

    const mixed = html.match(/(?:src|href)=["']http:\/\//gi)?.length ?? 0;
    add(findings, "mixed-content", mixed ? "Insecure resources referenced" : "No obvious mixed content", mixed ? "medium" : "pass", "Page content", mixed ? "The HTTPS page references resources over unencrypted HTTP." : "No direct HTTP resource references were found in the inspected HTML.", mixed ? `${mixed} HTTP resource reference(s)` : "No src/href HTTP references", mixed ? "Load every script, image and stylesheet over HTTPS." : "No action required.");
    const insecureForm = /<form[^>]+action=["']http:\/\//i.test(html);
    add(findings, "forms", insecureForm ? "A form submits without HTTPS" : "No insecure form action found", insecureForm ? "high" : "pass", "Input handling", insecureForm ? "Information entered into a form may be transmitted without encryption." : "No form action explicitly submitting to HTTP was found.", insecureForm ? "HTTP form action detected" : "No HTTP form action detected", insecureForm ? "Submit every form to an HTTPS endpoint." : "No action required.");
    const sourceMap = /sourceMappingURL\s*=|\.map(?:["'?\s<])/i.test(html);
    add(findings, "source-maps", sourceMap ? "Source-map reference detected" : "No source-map reference in page HTML", sourceMap ? "low" : "pass", "Information exposure", sourceMap ? "Published source maps can reveal original application structure and comments." : "The inspected HTML did not directly reference a source map.", sourceMap ? "sourceMappingURL or .map reference found" : "No direct source-map reference", sourceMap ? "Disable production source maps or ensure they contain no secrets." : "No action required.");
    const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)/i)?.[1];
    add(findings, "generator", generator ? "Framework generator is disclosed" : "No generator metadata disclosed", generator ? "info" : "pass", "Information exposure", generator ? "The page names a publishing framework. This is informational but may help reconnaissance." : "No generator metadata was found.", generator ?? "No generator meta tag", generator ? "Remove generator metadata if it is not needed." : "No action required.");

    const [securityTxt, robots] = await Promise.all([smallPublicFile(finalUrl, "/.well-known/security.txt"), smallPublicFile(finalUrl, "/robots.txt")]);
    add(findings, "security-txt", securityTxt ? "Security contact file is available" : "Security contact file is missing", securityTxt ? "pass" : "info", "Security operations", securityTxt ? "Researchers can find the responsible disclosure contact." : "No standard security.txt file was found.", securityTxt ? "/.well-known/security.txt returned successfully" : "/.well-known/security.txt not found", securityTxt ? "Keep the contact details current." : "Publish a security.txt file when you are ready to accept responsible reports.");
    add(findings, "robots", robots ? "Robots instructions are available" : "Robots file is missing", robots ? "pass" : "info", "Public files", robots ? "A robots.txt file is available." : "No robots.txt file was found. This is not a security vulnerability.", robots ? "/robots.txt returned successfully" : "/robots.txt not found", robots ? "Remember that robots.txt is public and must not contain secrets." : "Add robots.txt only if search crawler guidance is needed.");

    const weights: Record<Severity, number> = { high: 15, medium: 8, low: 3, info: 0, pass: 0 };
    const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + weights[f.severity], 0));
    const grade = score >= 90 ? "A" : score >= 80 ? "B" : score >= 70 ? "C" : score >= 60 ? "D" : "F";
    return NextResponse.json({ target: target.toString(), finalUrl: finalUrl.toString(), scannedAt: new Date().toISOString(), durationMs: Date.now() - started, statusCode: response.status, score, grade, findings, checksRun: findings.length, responseSize: new TextEncoder().encode(html).length });
  } catch (error) {
    return NextResponse.json({ error: error instanceof Error ? error.message : "The scan could not finish." }, { status: 400 });
  }
}
