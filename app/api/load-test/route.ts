import { NextRequest, NextResponse } from "next/server";
import { boundedFetch, validateTarget } from "@/lib/target-security";

export async function POST(request: NextRequest) {
  try {
    const body = await request.json(); const target = validateTarget(body?.url);
    const total = Math.max(10, Math.min(50, Number(body?.requests) || 20)); const concurrency = Math.max(1, Math.min(5, Number(body?.concurrency) || 3));
    const latencies: number[] = []; const statusCodes: Record<string, number> = {}; let successful = 0; let failed = 0; let cursor = 0; const started = Date.now();
    async function worker() {
      while (cursor < total) {
        cursor += 1; const requestStarted = performance.now();
        try { const { response } = await boundedFetch(target, { method: "GET", headers: { "cache-control": "no-cache" } }); await response.body?.cancel(); latencies.push(Math.round(performance.now() - requestStarted)); statusCodes[String(response.status)] = (statusCodes[String(response.status)] ?? 0) + 1; if (response.ok) successful += 1; else failed += 1; }
        catch { latencies.push(Math.round(performance.now() - requestStarted)); failed += 1; statusCodes.error = (statusCodes.error ?? 0) + 1; }
      }
    }
    await Promise.all(Array.from({ length: concurrency }, () => worker())); latencies.sort((a, b) => a - b); const elapsed = Math.max(1, Date.now() - started);
    const percentile = (p: number) => latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * p))] ?? 0;
    return NextResponse.json({ testedAt: new Date().toISOString(), total, successful, failed, p50Ms: percentile(0.5), p95Ms: percentile(0.95), requestsPerSecond: Number((total / (elapsed / 1000)).toFixed(1)), statusCodes });
  } catch (error) { return NextResponse.json({ error: error instanceof Error ? error.message : "Load testing failed." }, { status: 400 }); }
}
