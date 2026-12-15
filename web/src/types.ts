export type CheckStatus = "pass" | "warn" | "fail" | "na" | "info";

export interface CheckResult {
  category: string;
  check_id: string;
  name: string;
  status: CheckStatus;
  detail: string;
  fix: string;
  effort: string;
  weight: number;
  critical: boolean;
  points: number | null;
}

export interface CategoryResult {
  category: string;
  name: string;
  tier: "core" | "extended" | "bonus";
  icon: string;
  score: number | null;
  passed: number;
  warned: number;
  failed: number;
  checks: CheckResult[];
}

export interface QuickWin {
  category: string;
  check_id: string;
  name: string;
  status: string;
  detail: string;
  fix: string;
  effort: string;
  critical: boolean;
}

export interface Report {
  tool: string;
  version: string;
  target: string;
  url: string;
  host: string;
  domain: string;
  scanned_at: string;
  duration_seconds: number;
  core_score: number | null;
  core_score_raw: number | null;
  extended_score: number | null;
  grade: string;
  critical_failures: string[];
  counts: { total: number; passed: number; warned: number; failed: number };
  quick_wins: QuickWin[];
  error: string | null;
  categories: CategoryResult[];
}

export interface ScanOptions {
  fast: boolean;
  deep: boolean;
  active: boolean;
}
