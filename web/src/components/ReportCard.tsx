import { useState } from "react";
import type { CategoryResult, CheckResult, Report } from "../types";
import {
  AlertIcon,
  CategoryIcon,
  CheckIcon,
  ChevronIcon,
  CopyIcon,
  DownloadIcon,
  InfoIcon,
  ShieldIcon,
  XIcon,
} from "../icons";

export function bandOf(score: number | null): "good" | "warn" | "bad" | "na" {
  if (score === null) return "na";
  if (score >= 80) return "good";
  if (score >= 50) return "warn";
  return "bad";
}

function Donut({ score }: { score: number | null }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const pct = score === null ? 0 : score / 100;
  const band = bandOf(score);
  return (
    <div className="donut" role="img" aria-label={score === null ? "No score" : `Score ${score} out of 100`}>
      <svg viewBox="0 0 128 128" width="128" height="128" aria-hidden="true">
        <circle cx="64" cy="64" r={r} className="donut-track" />
        <circle
          cx="64"
          cy="64"
          r={r}
          className={`donut-value donut-stroke-${band}`}
          strokeDasharray={c}
          strokeDashoffset={c * (1 - pct)}
          transform="rotate(-90 64 64)"
        />
      </svg>
      <div className="donut-center" aria-hidden="true">
        <span className="donut-score">{score === null ? "—" : score}</span>
        <span className="donut-total">out of 100</span>
      </div>
    </div>
  );
}

function StatusMark({ status }: { status: CheckResult["status"] }) {
  const icon =
    status === "pass" ? <CheckIcon /> :
    status === "warn" ? <AlertIcon /> :
    status === "fail" ? <XIcon /> :
    <InfoIcon />;
  const cls = status === "pass" ? "ok" : status === "warn" ? "warn" : status === "fail" ? "bad" : "na";
  return (
    <span className={`check-mark ${cls}`} aria-hidden="true">{icon}</span>
  );
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the textarea fallback */
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="copy-btn"
      aria-label={copied ? "Copied" : label}
      onClick={async () => {
        if (await copyText(text)) {
          setCopied(true);
          setTimeout(() => setCopied(false), 1600);
        }
      }}
    >
      {copied ? <CheckIcon /> : <CopyIcon />}
      <span>{copied ? "Copied" : "Copy"}</span>
    </button>
  );
}

function FixBlock({ fix, copyLabel }: { fix: string; copyLabel: string }) {
  return (
    <span className="fix-block">
      <code>{fix}</code>
      <CopyButton text={fix} label={copyLabel} />
    </span>
  );
}

function CheckRow({ check }: { check: CheckResult }) {
  const statusWord =
    check.status === "pass" ? "Passed" :
    check.status === "warn" ? "Warning" :
    check.status === "fail" ? "Failed" :
    check.status === "info" ? "Optional tip" : "Not applicable";
  return (
    <li className="check-row">
      <StatusMark status={check.status} />
      <div className="check-body">
        <span className="check-name">
          <span className="sr-only">{statusWord}: </span>
          {check.name}
        </span>
        {check.detail && <span className="check-detail">{check.detail}</span>}
        {check.fix && (
          <span className="check-fix">
            <span className="check-fix-label">
              {check.status === "info" ? "Optional tip" : "Fix"}
              {check.effort ? ` · ${check.effort}` : ""}
            </span>
            <FixBlock fix={check.fix} copyLabel={`Copy fix for ${check.name}`} />
          </span>
        )}
      </div>
      {check.critical && check.status === "fail" && <span className="crit-chip">Critical</span>}
    </li>
  );
}

function CategorySection({
  cat,
  open,
  onToggle,
  checks,
}: {
  cat: CategoryResult;
  open: boolean;
  onToggle: () => void;
  checks: CheckResult[];
}) {
  const band = bandOf(cat.score);
  const label = cat.score === null ? "N/A" : `${cat.score}/100`;
  const panelId = `cat-${cat.category}-checks`;
  const problems = cat.failed + cat.warned;
  return (
    <div className="cat">
      <button
        type="button"
        className="cat-head"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={onToggle}
      >
        <span className="cat-icon" aria-hidden="true"><CategoryIcon icon={cat.icon} /></span>
        <span className="cat-main">
          <span className="cat-title-row">
            <span className="cat-name">{cat.name}</span>
            {problems > 0 && (
              <span className="cat-counts" aria-label={`${cat.failed} failed, ${cat.warned} warnings`}>
                {cat.failed > 0 && <span className="cat-count-fail">{cat.failed} failed</span>}
                {cat.warned > 0 && <span className="cat-count-warn">{cat.warned} warning{cat.warned > 1 ? "s" : ""}</span>}
              </span>
            )}
            <span className={`cat-score band-${band}`}>{label}</span>
          </span>
          <span className="bar" aria-hidden="true">
            <span
              className={`bar-fill band-${band}`}
              style={{ width: cat.score === null ? "0%" : `${cat.score}%` }}
            />
          </span>
        </span>
        <ChevronIcon className={`chevron${open ? " open" : ""}`} />
      </button>
      {open && (
        <ul className="check-list" id={panelId}>
          {checks.length > 0 ? (
            checks.map((c) => <CheckRow key={c.check_id} check={c} />)
          ) : (
            <li className="check-empty">No failed or warning checks in this category.</li>
          )}
        </ul>
      )}
    </div>
  );
}

function BonusLines({ cats }: { cats: CategoryResult[] }) {
  const lines: string[] = [];
  for (const cat of cats) {
    for (const c of cat.checks) {
      if (c.detail) lines.push(`${cat.name}: ${c.detail}`);
    }
  }
  if (!lines.length) return null;
  return (
    <div className="bonus">
      <h3 className="section-label">Bonus / info</h3>
      <ul>
        {lines.map((line, i) => (
          <li key={i}>{line}</li>
        ))}
      </ul>
    </div>
  );
}

type Filter = "all" | "problems";

function worstCategoryKey(cats: CategoryResult[]): string | null {
  let worst: CategoryResult | null = null;
  for (const c of cats) {
    if (c.score === null || c.failed + c.warned === 0) continue;
    if (!worst || c.score < (worst.score ?? Infinity)) worst = c;
  }
  return worst?.category ?? null;
}

export default function ReportCard({ report }: { report: Report }) {
  const core = report.categories.filter((c) => c.tier === "core");
  const extended = report.categories.filter((c) => c.tier === "extended");
  const bonus = report.categories.filter((c) => c.tier === "bonus");
  const [filter, setFilter] = useState<Filter>("all");
  const [openKeys, setOpenKeys] = useState<Set<string>>(() => {
    const worst = worstCategoryKey(core);
    return new Set(worst ? [worst] : []);
  });
  const [summaryCopied, setSummaryCopied] = useState(false);

  const coreCounts = core.reduce(
    (acc, c) => ({
      total: acc.total + c.passed + c.warned + c.failed,
      passed: acc.passed + c.passed,
      warned: acc.warned + c.warned,
      failed: acc.failed + c.failed,
    }),
    { total: 0, passed: 0, warned: 0, failed: 0 }
  );
  const pct = (n: number) => (coreCounts.total ? (n / coreCounts.total) * 100 : 0);
  const passedPct = Math.round(pct(coreCounts.passed));
  const tipCount = core.reduce(
    (n, c) => n + c.checks.filter((k) => k.status === "info" && k.fix).length,
    0
  );
  const when = new Date(report.scanned_at);
  const whenText = Number.isNaN(when.getTime())
    ? report.scanned_at
    : when.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const capped =
    report.core_score_raw !== null && report.core_score !== null && report.core_score < report.core_score_raw;

  const hasProblems = (c: CategoryResult) => c.failed + c.warned > 0;
  const visibleChecks = (c: CategoryResult) =>
    filter === "problems" ? c.checks.filter((k) => k.status === "fail" || k.status === "warn") : c.checks;
  const visibleCore = filter === "problems" ? core.filter(hasProblems) : core;
  const visibleExtended = filter === "problems" ? extended.filter(hasProblems) : extended;
  const problemCategoryCount = [...core, ...extended].filter(hasProblems).length;

  function toggleCategory(key: string) {
    setOpenKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function setFilterAndOpen(next: Filter) {
    setFilter(next);
    if (next === "problems") {
      setOpenKeys(new Set([...core, ...extended].filter(hasProblems).map((c) => c.category)));
    }
  }

  function expandAll() {
    setOpenKeys(new Set([...visibleCore, ...visibleExtended].map((c) => c.category)));
  }
  function collapseAll() {
    setOpenKeys(new Set());
  }

  function summaryText(): string {
    const lines = [
      `secscan audit — ${report.host}`,
      `Score: ${report.core_score ?? "—"}/100 (Grade ${report.grade}) · scanned ${whenText}`,
      `${coreCounts.passed} passed · ${coreCounts.warned} warnings · ${coreCounts.failed} failed`,
    ];
    if (report.quick_wins.length > 0) {
      lines.push("", "Quick wins — fix these first:");
      report.quick_wins.slice(0, 5).forEach((w, i) => {
        lines.push(`${i + 1}. ${w.name}${w.effort ? ` (${w.effort})` : ""}`);
        if (w.fix) lines.push(`   ${w.fix}`);
      });
    }
    return lines.join("\n");
  }

  async function copySummary() {
    if (await copyText(summaryText())) {
      setSummaryCopied(true);
      setTimeout(() => setSummaryCopied(false), 1600);
    }
  }

  function downloadJson() {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `secscan-${report.host}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  return (
    <section className="card" aria-label="Security audit report">
      <header className="card-head">
        <span className="card-head-icon" aria-hidden="true"><ShieldIcon width={22} height={22} /></span>
        <div className="card-head-text">
          <h2>Website Security Audit</h2>
          <p className="card-sub">{report.host} · scanned {whenText}</p>
        </div>
        <div className="card-actions no-print">
          <button type="button" className="ghost-btn" onClick={() => void copySummary()}>
            {summaryCopied ? <CheckIcon /> : <CopyIcon />}
            <span>{summaryCopied ? "Copied" : "Copy summary"}</span>
          </button>
          <button type="button" className="ghost-btn" onClick={downloadJson}>
            <DownloadIcon />
            <span>JSON</span>
          </button>
        </div>
      </header>

      <div className="score-row">
        <Donut score={report.core_score} />
        <div className="score-meta">
          <p className="grade">Grade {report.grade}</p>
          <p className="checks-line">{coreCounts.total} security checks performed</p>
          <div className="split-row">
            <span className="passed-label">{coreCounts.passed} passed</span>
            <span className="split-right">
              {coreCounts.warned > 0 && <span className="warned-label">{coreCounts.warned} warnings</span>}
              <span className="failed-label">{coreCounts.failed} failed</span>
            </span>
          </div>
          <div
            className="split-bar"
            role="img"
            aria-label={`${passedPct}% passed, ${coreCounts.warned} warnings, ${coreCounts.failed} failed`}
          >
            <span className="split-pass" style={{ width: `${pct(coreCounts.passed)}%` }} />
            <span className="split-warn" style={{ width: `${pct(coreCounts.warned)}%` }} />
            <span className="split-fail" style={{ width: `${pct(coreCounts.failed)}%` }} />
          </div>
          {tipCount > 0 && (
            <p className="tips-line">
              + {tipCount} optional hardening tip{tipCount > 1 ? "s" : ""} (not graded) — open a category to see them
            </p>
          )}
          {capped && (
            <p className="cap-note">
              Capped by critical issue{report.critical_failures.length > 1 ? "s" : ""}:{" "}
              {report.critical_failures.join("; ")}
            </p>
          )}
          <p className="ext-score-line">
            Extended audit:{" "}
            <strong>{report.extended_score === null ? "—" : `${report.extended_score}/100`}</strong>
            {report.duration_seconds ? ` · ${report.duration_seconds.toFixed(1)}s` : ""}
          </p>
        </div>
      </div>

      {report.quick_wins.length > 0 && (
        <div className="quick-wins">
          <h3 className="section-label">Quick wins — fix these first</h3>
          <ol>
            {report.quick_wins.slice(0, 5).map((w, i) => (
              <li key={i}>
                <span className="qw-num" aria-hidden="true">{i + 1}</span>
                <div className="qw-body">
                  <strong>{w.name}</strong>
                  {w.effort ? <span className="effort"> · {w.effort}</span> : null}
                  {w.critical && w.status === "fail" ? <span className="crit-chip">Critical</span> : null}
                  <span className="sr-only"> ({w.status === "fail" ? "failed" : "warning"})</span>
                  <p>{w.detail}</p>
                  {w.fix && <FixBlock fix={w.fix} copyLabel={`Copy fix for ${w.name}`} />}
                </div>
              </li>
            ))}
          </ol>
        </div>
      )}

      <hr className="divider" />

      <div className="cats-toolbar no-print">
        <div className="seg-group" role="group" aria-label="Filter checks">
          <button
            type="button"
            className="seg-btn"
            aria-pressed={filter === "all"}
            onClick={() => setFilterAndOpen("all")}
          >
            All checks
          </button>
          <button
            type="button"
            className="seg-btn"
            aria-pressed={filter === "problems"}
            onClick={() => setFilterAndOpen("problems")}
          >
            Problems only{problemCategoryCount > 0 ? ` (${problemCategoryCount})` : ""}
          </button>
        </div>
        <div className="cats-toolbar-actions">
          <button type="button" className="text-btn" onClick={expandAll}>Expand all</button>
          <span aria-hidden="true" className="toolbar-sep">·</span>
          <button type="button" className="text-btn" onClick={collapseAll}>Collapse all</button>
        </div>
      </div>

      {visibleCore.length === 0 && (
        <p className="cats-empty">No failed or warning core checks — nice work.</p>
      )}
      <div className="cats">
        {visibleCore.map((cat) => (
          <CategorySection
            key={cat.category}
            cat={cat}
            open={openKeys.has(cat.category)}
            onToggle={() => toggleCategory(cat.category)}
            checks={visibleChecks(cat)}
          />
        ))}
      </div>

      {visibleExtended.length > 0 && (
        <>
          <h3 className="section-label">Extended checks</h3>
          <div className="cats">
            {visibleExtended.map((cat) => (
              <CategorySection
                key={cat.category}
                cat={cat}
                open={openKeys.has(cat.category)}
                onToggle={() => toggleCategory(cat.category)}
                checks={visibleChecks(cat)}
              />
            ))}
          </div>
        </>
      )}

      <BonusLines cats={bonus} />

      <p className="card-foot">
        Passive audit of {report.url}. Only scan sites you own or are authorised to test.
      </p>
    </section>
  );
}
