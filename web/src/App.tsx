import { useEffect, useRef, useState } from "react";
import { scanDomain, ScanError, type ProgressEvent } from "./api";
import type { Report, ScanOptions } from "./types";
import ReportCard from "./components/ReportCard";
import { ArrowRightIcon, CheckIcon, GlobeIcon } from "./icons";

const HISTORY_KEY = "secscan-history-v1";
// Mirrors the backend category order (scan.py CORE + EXTENDED).
const ALL_STEPS: { key: string; name: string }[] = [
  { key: "http_headers", name: "HTTP Headers" },
  { key: "ssl_tls", name: "SSL/TLS Security" },
  { key: "dns_security", name: "DNS Security" },
  { key: "email_security", name: "Email Security" },
  { key: "cookie_security", name: "Cookie Security" },
  { key: "network_security", name: "Network Security" },
  { key: "information_disclosure", name: "Information Disclosure" },
  { key: "client_side_security", name: "Client-Side Security" },
  { key: "redirects_https", name: "Redirects & HTTPS" },
  { key: "cors_api_exposure", name: "CORS & API Exposure" },
  { key: "third_party_privacy", name: "Third-Party & Privacy" },
  { key: "technology_exposure", name: "Technology & CMS Exposure" },
  { key: "deep_scan", name: "Deep Scan (SSLyze/nmap)" },
];

interface ScanUi {
  target: string;
  done: string[];
  current: string | null;
  note: string;
}
const EXAMPLES = ["example.com", "vulncure.com", "github.com"];

interface HistoryEntry {
  savedAt: string;
  report: Report;
}

function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as HistoryEntry[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function Toggle({
  pressed,
  onChange,
  label,
  description,
  disabled = false,
}: {
  pressed: boolean;
  onChange: (v: boolean) => void;
  label: string;
  description: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      className="toggle-chip"
      aria-pressed={pressed}
      disabled={disabled}
      onClick={() => onChange(!pressed)}
    >
      <span className="toggle-top">
        <span className="dot" aria-hidden="true" />
        {label}
      </span>
      <span className="toggle-desc">{description}</span>
    </button>
  );
}

export default function App() {
  const [target, setTarget] = useState("");
  const [options, setOptions] = useState<ScanOptions>({ fast: false, deep: false, active: false });
  const [report, setReport] = useState<Report | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const [scanUi, setScanUi] = useState<ScanUi | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const [navScrolled, setNavScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => setNavScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  const resultRef = useRef<HTMLDivElement>(null);
  const gotRealEvent = useRef(false);
  const lastAttempt = useRef<{ target: string } | null>(null);

  const visibleSteps = options.deep ? ALL_STEPS : ALL_STEPS.filter((s) => s.key !== "deep_scan");
  const stepKeys = visibleSteps.map((s) => s.key).join(",");

  useEffect(() => {
    if (!loading) return;
    const t0 = Date.now();
    setElapsed(0);
    const tick = setInterval(() => setElapsed((Date.now() - t0) / 1000), 250);
    // Fallback only: if the backend never streams progress (very old build),
    // advance the checklist on a timer so the UI still feels alive and honest.
    const fallback = setInterval(() => {
      if (gotRealEvent.current) return;
      setScanUi((ui) => {
        if (!ui) return ui;
        const keys = stepKeys.split(",").filter(Boolean);
        const doneCount = ui.done.length;
        if (doneCount >= keys.length - 1) return ui;
        return {
          ...ui,
          done: keys.slice(0, doneCount + 1),
          current: keys[doneCount + 1] ?? null,
          note: "",
        };
      });
    }, 2800);
    return () => {
      clearInterval(tick);
      clearInterval(fallback);
    };
    // stepKeys intentionally excluded: recomputed per scan from options at submit time via scanUi target
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [loading]);

  useEffect(() => {
    if (report && resultRef.current) {
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      resultRef.current.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "start" });
    }
  }, [report]);

  async function runScan(rawTarget: string) {
    const value = rawTarget.trim();
    if (!value) {
      setError("Enter a website domain first — for example, example.com.");
      return;
    }
    setError(null);
    setLoading(true);
    gotRealEvent.current = false;
    lastAttempt.current = { target: value };
    const stepsForScan = options.deep ? ALL_STEPS : ALL_STEPS.filter((s) => s.key !== "deep_scan");
    setScanUi({ target: value, done: [], current: null, note: "Connecting…" });

    const onProgress = (ev: ProgressEvent) => {
      gotRealEvent.current = true;
      setScanUi((ui) => {
        if (!ui) return ui;
        if (ev.type === "start") {
          return { ...ui, note: `Resolving ${ev.target || value}…` };
        }
        if (ev.type === "stage") {
          return {
            ...ui,
            note: ev.stage === "dns" ? "Querying DNS & email records…" : "Fetching the site & probing TLS…",
          };
        }
        if (ev.type === "category_start" && ev.category) {
          const keys = stepsForScan.map((s) => s.key);
          const idx = keys.indexOf(ev.category);
          return {
            ...ui,
            current: ev.category,
            done: idx >= 0 ? keys.slice(0, idx) : ui.done,
            note: `Testing ${ev.name || ev.category}…`,
          };
        }
        if (ev.type === "category_done" && ev.category) {
          const keys = stepsForScan.map((s) => s.key);
          const idx = keys.indexOf(ev.category);
          return {
            ...ui,
            current: null,
            done: idx >= 0 ? keys.slice(0, idx + 1) : [...ui.done, ev.category],
            note: `${ev.name || ev.category} done`,
          };
        }
        if (ev.type === "complete") {
          return { ...ui, current: null, done: stepsForScan.map((s) => s.key), note: "Compiling your report…" };
        }
        return ui;
      });
    };

    try {
      const fresh = await scanDomain(value, options, onProgress);
      setScanUi((ui) =>
        ui ? { ...ui, current: null, done: stepsForScan.map((s) => s.key), note: "Done — here’s your report" } : ui
      );
      await new Promise((r) => setTimeout(r, 650)); // let the final checkmarks land
      setReport(fresh);
      setHistory((prev) => {
        const next = [
          { savedAt: new Date().toISOString(), report: fresh },
          ...prev.filter((h) => h.report.host !== fresh.host),
        ].slice(0, 8);
        try {
          localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
        } catch {
          /* storage full/blocked — history is best-effort */
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof ScanError ? err.message : "Something went wrong while scanning. Please try again.");
    } finally {
      setLoading(false);
      setScanUi(null);
    }
  }

  function clearHistory() {
    setHistory([]);
    try {
      localStorage.removeItem(HISTORY_KEY);
    } catch {
      /* ignore */
    }
  }

  return (
    <div className="page">
      <div className="page-grid" aria-hidden="true">
        <div className="page-grid-inner" />
      </div>
      <header className={`topbar${navScrolled ? " scrolled" : ""}`}>
        <div className="brand">secscan</div>
        <span className="version-tag">free website security audit</span>
      </header>

      <main>
        <div className={`hero${report ? " compact" : ""}`}>
          <p className={`hero-badge${loading ? " busy" : ""}`} id="scan-status">
            <span className="live-dot" aria-hidden="true" />
            {loading ? "Scanning — progress below" : "80+ passive checks · usually 5–30 seconds"}
          </p>
          <h1>
            {report ? (
              "Check another site"
            ) : (
              <>
                How secure is
                <br />
                <em>your website?</em>
              </>
            )}
          </h1>
          <p className="sub">
            Paste a domain and get an instant grade across headers, TLS, DNS, email, cookies and more —
            with the exact fixes to improve it.
          </p>

          <form
            className="scan-form"
            onSubmit={(e) => {
              e.preventDefault();
              void runScan(target);
            }}
          >
            <div className="url-pill">
              <span className="globe" aria-hidden="true"><GlobeIcon /></span>
              <label htmlFor="target-input" className="sr-only">
                Website domain
              </label>
              <input
                id="target-input"
                type="text"
                inputMode="url"
                autoComplete="off"
                autoCapitalize="off"
                autoCorrect="off"
                spellCheck={false}
                placeholder="your-domain.com"
                value={target}
                disabled={loading}
                aria-describedby="scan-status"
                aria-invalid={error ? true : undefined}
                onChange={(e) => setTarget(e.target.value)}
              />
              <button type="submit" className="scan-btn" disabled={loading}>
                {loading ? (
                  <>
                    <span className="spinner" aria-hidden="true" /> Scanning…
                  </>
                ) : (
                  <>
                    Scan site <ArrowRightIcon />
                  </>
                )}
              </button>
            </div>

            <div className="options-row" role="group" aria-label="Scan options">
              <Toggle
                label="Fast mode"
                description="Skip port & API probes. Quicker, slightly less complete."
                pressed={options.fast}
                disabled={loading}
                onChange={(v) => setOptions((o) => ({ ...o, fast: v }))}
              />
              <Toggle
                label="Deep scan"
                description="Full TLS analysis (SSLyze) & service versions. Slower."
                pressed={options.deep}
                disabled={loading}
                onChange={(v) => setOptions((o) => ({ ...o, deep: v }))}
              />
              <Toggle
                label="Active probes"
                description="Probe for sensitive files (.git, .env). Authorised sites only."
                pressed={options.active}
                disabled={loading}
                onChange={(v) => setOptions((o) => ({ ...o, active: v }))}
              />
            </div>

            {options.active && (
              <p className="active-note">Active probes on — only scan sites you own or are authorised to test.</p>
            )}
          </form>

          {loading && scanUi && (
            <section className="progress-panel" aria-live="polite" aria-label="Scan progress">
              <div className="progress-head">
                <span>
                  Scanning <strong>{scanUi.target}</strong>
                </span>
                <span className="progress-meta">
                  {scanUi.done.length}/{visibleSteps.length} · {elapsed.toFixed(0)}s
                </span>
              </div>
              <div
                className="progress-track"
                role="progressbar"
                aria-valuemin={0}
                aria-valuemax={visibleSteps.length}
                aria-valuenow={scanUi.done.length}
                aria-label="Scan progress"
              >
                <span
                  className="progress-fill"
                  style={{
                    width: `${
                      visibleSteps.length
                        ? ((scanUi.done.length + (scanUi.current ? 0.5 : 0)) / visibleSteps.length) * 100
                        : 0
                    }%`,
                  }}
                />
              </div>
              <p className="progress-note">{scanUi.note}</p>
              <ol className="step-list">
                {visibleSteps.map((step) => {
                  const done = scanUi.done.includes(step.key);
                  const active = scanUi.current === step.key;
                  return (
                    <li key={step.key} className={`step-row${done ? " done" : ""}${active ? " active" : ""}`}>
                      <span className={`step-circle${done ? " done" : ""}${active ? " active" : ""}`} aria-hidden="true">
                        {done ? <CheckIcon /> : active ? <span className="step-spinner" /> : ""}
                      </span>
                      <span className="step-name">{step.name}</span>
                      {active && <span className="step-state">testing…</span>}
                      {done && <span className="step-state">done</span>}
                    </li>
                  );
                })}
              </ol>
            </section>
          )}

          {error && (
            <div className="error-box" role="alert">
              <strong>Scan didn’t run.</strong> {error}{" "}
              {lastAttempt.current && (
                <button
                  type="button"
                  className="retry-btn"
                  onClick={() => void runScan(lastAttempt.current?.target || target)}
                >
                  Try again
                </button>
              )}
            </div>
          )}

          <p className="try-row">
            Try an example:{" "}
            {EXAMPLES.map((ex, i) => (
              <span key={ex}>
                <button
                  type="button"
                  onClick={() => {
                    setTarget(ex);
                    void runScan(ex);
                  }}
                >
                  {ex}
                </button>
                {i < EXAMPLES.length - 1 ? " · " : ""}
              </span>
            ))}
          </p>

          {history.length > 0 && (
            <div className="history-row">
              <span>Recent:</span>
              {history.map((h) => {
                const s = h.report.core_score;
                const bandCls = s === null ? "na" : s >= 80 ? "good" : s >= 50 ? "warn" : "bad";
                return (
                  <button
                    key={`${h.savedAt}-${h.report.host}`}
                    type="button"
                    className="hist-chip"
                    title={`Scanned ${h.savedAt}`}
                    onClick={() => setReport(h.report)}
                  >
                    <span className={`hist-dot band-fill-${bandCls}`} aria-hidden="true" />
                    {h.report.host} · {s ?? "—"} ({h.report.grade})
                  </button>
                );
              })}
              <button type="button" className="hist-clear" onClick={clearHistory}>
                clear
              </button>
            </div>
          )}
        </div>

        {report && (
          <div ref={resultRef} className="card-stage">
            <ReportCard key={`${report.host}-${report.scanned_at}`} report={report} />
          </div>
        )}
      </main>

      <footer className="page-foot">
        <p>
          Passive checks only — a normal visit, plus light protocol probes.
          <br />
          Only scan sites you own or are authorised to test.
        </p>
        <p>
          Powered by{" "}
          <a href="https://vulncure.com" target="_blank" rel="noopener noreferrer">
            Vulncure
          </a>{" "}
          · same checks as the CLI: <code>secscan your-domain.com</code>
        </p>
      </footer>
    </div>
  );
}
