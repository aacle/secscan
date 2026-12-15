import type { Report, ScanOptions } from "./types";

export class ScanError extends Error {
  unreachable = false;
}

export interface ProgressEvent {
  type: string;
  category?: string;
  name?: string;
  tier?: string;
  index?: number;
  total?: number;
  stage?: string;
  target?: string;
  message?: string;
  report?: Report;
}

type OnProgress = (ev: ProgressEvent) => void;

let cachedBase: string | null | undefined;

async function healthOk(base: string): Promise<boolean> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 1800);
  try {
    const resp = await fetch(`${base}/api/health`, { signal: ctrl.signal });
    return resp.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

/** Find the backend: same-origin (served by the API / Vite proxy) first, then :8000 on this host. */
async function resolveBase(): Promise<string | null> {
  if (cachedBase !== undefined) return cachedBase;
  const envBase = ((import.meta as unknown as { env?: Record<string, string> }).env?.VITE_API_BASE || "").replace(/\/$/, "");
  const host = window.location.hostname || "127.0.0.1";
  const candidates = [...new Set([envBase, "", `http://${host}:8000`])];
  for (const base of candidates) {
    if (await healthOk(base)) {
      cachedBase = base;
      return base;
    }
  }
  return null;
}

function unreachableError(): ScanError {
  const err = new ScanError(
    "Couldn’t reach the scanner backend. Start it with “secscan-serve” (one command: API + this page), then press Try again."
  );
  err.unreachable = true;
  return err;
}

async function parseError(resp: Response): Promise<ScanError> {
  const data = await resp.json().catch(() => null);
  let detail: string | undefined;
  if (data && typeof data.detail === "string") detail = data.detail;
  else if (data && Array.isArray(data.detail) && data.detail[0]?.msg) detail = String(data.detail[0].msg);
  return new ScanError(detail || `Scan failed (HTTP ${resp.status}). Please try again.`);
}

async function tryStream(
  base: string,
  target: string,
  opts: ScanOptions,
  onProgress?: OnProgress
): Promise<Report | null> {
  let resp: Response;
  try {
    resp = await fetch(`${base}/api/scan/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, fast: opts.fast, deep: opts.deep, active: opts.active }),
    });
  } catch {
    return null;
  }
  if (!resp.ok || !resp.body) return null;

  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let final: Report | null = null;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let idx: number;
    while ((idx = buffer.indexOf("\n\n")) >= 0) {
      const chunk = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      const line = chunk.split("\n").find((l) => l.startsWith("data:"));
      if (!line) continue;
      let ev: ProgressEvent;
      try {
        ev = JSON.parse(line.slice(5).trim()) as ProgressEvent;
      } catch {
        continue;
      }
      onProgress?.(ev);
      if (ev.type === "result" && ev.report) final = ev.report;
      if (ev.type === "error") throw new ScanError(ev.message || "Scan failed. Please try again.");
    }
  }
  return final;
}

async function plainScan(base: string, target: string, opts: ScanOptions): Promise<Report> {
  let resp: Response;
  try {
    resp = await fetch(`${base}/api/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, fast: opts.fast, deep: opts.deep, active: opts.active }),
    });
  } catch {
    cachedBase = undefined; // backend may have moved/died — rediscover next time
    throw unreachableError();
  }
  if (!resp.ok) throw await parseError(resp);
  return (await resp.json()) as Report;
}

export async function scanDomain(
  target: string,
  opts: ScanOptions,
  onProgress?: OnProgress
): Promise<Report> {
  const base = await resolveBase();
  if (base === null) throw unreachableError();
  if (onProgress) {
    const streamed = await tryStream(base, target, opts, onProgress).catch((e) => {
      if (e instanceof ScanError) throw e;
      return null;
    });
    if (streamed) return streamed;
    // older backend without streaming — fall through to the plain endpoint
  }
  return plainScan(base, target, opts);
}
