# secscan web — design system (as built)

Source of truth in code: `web/src/styles.css`. Mode: **Operate** (one task: scan a domain, read the grade, get fixes).

## World
Near-black utility surface inherited from the owner's reference screenshot. No gradients/glass; depth from 1px borders on dark surfaces only.

## Tokens
- Page `--bg #080808`; card `--card #171717`, border `#2b2b2b`, radius 20px (16px mobile)
- Text: `--ink #f4f4f2`, secondary `#b8b8b4`, muted `#8f8f8a` (all ≥4.5:1 on card)
- Score bands: good `#57b47e` (≥80), warn `#d9a441` (50–79), bad `#e0655f` (<50), N/A `#555555`
- Type: system sans stack (Operate workhorse), headings 650–680 weight, tight tracking (-0.02em), tabular numerals for scores
- Donut: SVG ring, 9px stroke, rounded cap, animated dashoffset 900ms ease-out; track `#2e2e2e`

## Components
- URL pill form: dark field, inset white submit pill, amber focus ring
- Scan options: three bordered option cards (label + plain description visible, no hover-only tooltips) with dot indicator + `aria-pressed`; disabled while scanning
- Audit card: header with Copy-summary / JSON download actions, donut + grade + passed/warn/failed split bar (mirrors reference), quick wins first (numbered, copyable fixes), then a filter toolbar (All / Problems only, Expand/Collapse all) and expandable category rows (icon, name, failed/warning counts, band-colored score + bar, chevron). Worst category auto-opens. Drill-down check list with SVG status marks (sr-only status word), mono fix snippets with per-fix Copy buttons, bonus lines, footer disclaimer
- Compact hero once a report exists (smaller heading/sub, same form) so the audit card leads
- States: loading (progressbar + step checklist with elapsed), error (role=alert with recovery text + retry), empty (hero + example sites), N/A categories dimmed and excluded from score; `print` hides form/controls
- Motion: one authored moment (card rise + donut sweep); `prefers-reduced-motion` honored (including JS smooth-scroll)
- Touch targets ≥36px (44px for primary controls); all interactive states have visible focus; text colors ≥4.5:1 on card (N/A score uses `--na-text`, not the muted bar fill)

## Voice
Plain English, no hype. Buttons name the action ("Scan site"); errors name the problem and the fix
(e.g. backend unreachable → exact start command).
