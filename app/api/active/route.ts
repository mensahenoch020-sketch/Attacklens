import { NextRequest, NextResponse } from "next/server";
import { boundedFetch, limitedText, sameOrigin, validateTarget } from "@/lib/target-security";

type Severity = "high" | "medium" | "low" | "info" | "pass";
type Finding = { id: string; title: string; severity: Severity; category: string; summary: string; evidence: string; fix: string };
const exposurePaths = ["/.env", "/.git/HEAD", "/server-status", "/phpinfo.php", "/swagger.json", "/openapi.json", "/api-docs", "/debug", "/admin"];
const add = (list: Finding[], id: string, title: string, severity: Severity, category: string, summary: string, evidence: string, fix: string) => list.push({ id, title, severity, category, summary, evidence, fix });

export async function POST(request: NextRequest) {
  const started = Date.now(); let requestsMade = 0;
  try {
    const body = await request.json(); const target = validateTarget(body?.url);
    const findings: Finding[] = []; const endpoints = new Set<string>();
    const { response: rootResponse, finalUrl } = await boundedFetch(target); requestsMade += 1; const html = await limitedText(rootResponse);
    for (const match of html.matchAll(/(?:href|src|action)=["']([^"'#]+)["']/gi)) { const found = sameOrigin(finalUrl, match[1]); if (found && endpoints.size < 30) endpoints.add(found.pathname + found.search); }
    try {
      const { response } = await boundedFetch(new URL("/sitemap.xml", finalUrl)); requestsMade += 1; const xml = await limitedText(response);
      for (const match of xml.matchAll(/<loc>([^<]+)<\/loc>/gi)) { const found = sameOrigin(finalUrl, match[1]); if (found && endpoints.size < 30) endpoints.add(found.pathname + found.search); }
    } catch { /* Sitemap discovery is optional. */ }
    add(findings, "endpoint-discovery", `${endpoints.size} same-site endpoints discovered`, "info", "Attack surface", "Public links and sitemap entries were collected for review.", [...endpoints].slice(0, 8).join(", ") || "No additional endpoints found", "Review the inventory and remove unused public routes.");

    const exposures: string[] = [];
    for (const path of exposurePaths) {
      try {
        const { response } = await boundedFetch(new URL(path, finalUrl)); requestsMade += 1; const text = await limitedText(response, 80_000); const type = response.headers.get("content-type") ?? "";
        const confirmed = (path === "/.env" && /(?:^|\n)[A-Z][A-Z0-9_]{2,}\s*=/.test(text)) || (path === "/.git/HEAD" && /^ref:\s+refs\//.test(text.trim())) || (path === "/server-status" && /Apache Server Status/i.test(text)) || (path === "/phpinfo.php" && /phpinfo\(\)|PHP Version/i.test(text)) || (["/swagger.json", "/openapi.json"].includes(path) && (/openapi|swagger/i.test(text) || type.includes("application/json"))) || (path === "/debug" && /stack trace|debug toolbar|exception/i.test(text));
        if (response.ok && confirmed) exposures.push(path);
        if (path === "/admin" && response.ok && !/login|sign in|unauthorized|forbidden/i.test(text)) add(findings, "admin-surface", "Public admin route responds", "info", "Attack surface", "An admin-looking route returned a successful page. This alone is not a vulnerability.", `${path} returned HTTP ${response.status}`, "Confirm that every admin action enforces server-side authorization.");
      } catch { /* A failed probe is not a finding. */ }
    }
    add(findings, "sensitive-files", exposures.length ? "Sensitive development files are exposed" : "No confirmed sensitive development files", exposures.length ? "high" : "pass", "Accidental exposure", exposures.length ? "AttackLens confirmed content signatures from files that should never be public." : "Common high-risk files were checked without finding a confirmed content signature.", exposures.join(", ") || `${exposurePaths.length} paths checked`, exposures.length ? "Remove the files from public hosting immediately, rotate affected secrets and block dotfiles." : "No action required.");

    try {
      const { response } = await boundedFetch(finalUrl, { method: "TRACE", headers: { "x-attacklens-marker": "safe-trace-check" } }); requestsMade += 1; const text = await limitedText(response, 20_000); const enabled = response.ok && /safe-trace-check/i.test(text);
      add(findings, "trace", enabled ? "HTTP TRACE is enabled" : "HTTP TRACE is not exposed", enabled ? "medium" : "pass", "HTTP methods", enabled ? "The server echoed a TRACE request, which can increase cross-site tracing risk on legacy clients." : "The server did not echo the controlled TRACE marker.", `HTTP ${response.status}`, enabled ? "Disable the TRACE method at the edge or web server." : "No action required.");
    } catch { add(findings, "trace", "HTTP TRACE is not exposed", "pass", "HTTP methods", "The TRACE request was rejected or unavailable.", "TRACE rejected", "No action required."); }

    const probe = new URL(finalUrl); probe.searchParams.set("attacklens_probe", "AL_SAFE_MARKER_7f31");
    try {
      const { response } = await boundedFetch(probe); requestsMade += 1; const text = await limitedText(response); const reflected = text.includes("AL_SAFE_MARKER_7f31");
      add(findings, "reflection", reflected ? "Input marker is reflected" : "Input marker is not reflected", reflected ? "low" : "pass", "Input handling", reflected ? "A harmless query marker appeared in the response. Reflection is not automatically XSS, but this route needs output-encoding review." : "The controlled query marker was not reflected in the page.", reflected ? "AL_SAFE_MARKER_7f31 found in response" : `HTTP ${response.status}, marker absent`, reflected ? "Apply context-aware output encoding and a restrictive Content Security Policy." : "No action required.");
      if (response.status >= 500) add(findings, "error-handling", "Harmless input triggered a server error", "medium", "Error handling", "A benign query value caused a 5xx response.", `HTTP ${response.status}`, "Validate input without crashing and return a generic 4xx response.");
    } catch { add(findings, "probe-error", "Probe route could not be reached", "info", "Availability", "The controlled query request did not complete.", "Request failed", "Review staging logs if this is unexpected."); }

    try {
      const { response } = await boundedFetch(finalUrl, { headers: { origin: "https://untrusted.attacklens.invalid" } }); requestsMade += 1; const origin = response.headers.get("access-control-allow-origin"); const credentials = response.headers.get("access-control-allow-credentials"); const risky = origin === "*" || origin === "https://untrusted.attacklens.invalid";
      add(findings, "dynamic-cors", risky ? "Untrusted origin receives CORS access" : "Untrusted origin is rejected", risky ? (credentials === "true" ? "high" : "medium") : "pass", "API exposure", risky ? "The server granted cross-origin access to a controlled untrusted origin." : "The controlled untrusted origin was not granted access.", `allow-origin: ${origin ?? "not present"}; credentials: ${credentials ?? "not present"}`, risky ? "Allow only exact trusted origins and avoid credentialed wildcard behavior." : "No action required.");
    } catch { /* Covered by the passive scan if unavailable. */ }

    return NextResponse.json({ scannedAt: new Date().toISOString(), durationMs: Date.now() - started, requestsMade, endpoints: [...endpoints], findings });
  } catch (error) { return NextResponse.json({ error: error instanceof Error ? error.message : "Active testing failed." }, { status: 400 }); }
}
