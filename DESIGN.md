# secscan web — design system

Source of truth in code: `web/src/styles.css`. Mode: **Operate** (one task: scan a domain, read the grade, get fixes).

## World
Matches the Vulncure design (`../vulncure/DESIGN.md`): light paper surface, ink typography, hairline frame, restrained red actions, and the audit artifact seated in a dark smoke stage like Vulncure's workflow diagrams. (Replaced the former near-black world on 2026-12-15 at the owner's direction.)

## Tokens (Vulncure names kept in comments where they differ)
- Page `--bg #fafafa` (paper); card `--card #ffffff`; inset `--surface-2 #f4f4f5` (sunken); borders `#e7e7e7`, controls `#d4d4d4`; radius 12px cards / 8px insets / 999px pills
- Text: ink `#262626`, secondary `#595959`, muted `#6b6b6b` (≥4.5:1 on paper and white)
- Accent: `--accent #c81e26` (primary actions, focus, selection), hover `#a7171f`
- Score bands (fills meet ≥3:1 on white; text uses the darker ink step): good fill `#16a34a` / ink `#166534`, warn fill `#ea580c` / ink `#c2410c`, bad fill `#ea2831` (crit) / ink `#9f1d24`, N/A `#a8a8a8` / muted text. Soft tints mirror Vulncure's pass/high/crit soft+ink pairs
- Type: Geist Sans (display 400 with -0.035em tracking; UI 500/600), Geist Mono for code, fixes and measurements, Lora italic accent-ink on the hero's second line only. Tabular numerals for scores/counts
- Stage: `#04070c` smoke frame (blue bloom top-left, red bloom bottom-right, CSS gradients) with 14px padding around the white audit card
- Frame: vertical hairline guides at the 1100px container (20px gutters), sticky topbar that gains paper fill + hairline rule after 8px scroll

## Components
- Hero: status badge pill (live dot + "80+ passive checks…", doubles as the input's `aria-describedby`), two-line headline with Lora italic second line, muted sub
- URL pill form: white field, accent focus ring, inset accent-red submit pill (44px, Vulncure hover lift)
- Scan options: three white option cards (label + visible description, no hover-only tooltips) with dot indicator + `aria-pressed`; disabled while scanning
- Progress panel: white card, accent progress track (`progressbar` role), step checklist with SVG checks
- Audit card in smoke stage: header with Copy-summary / JSON actions, donut + grade + passed/warn/failed split bar, quick wins first (numbered mono markers, copyable fixes), filter toolbar (All / Problems only ink-pill segmented control, Expand/Collapse all), expandable category rows (icon, name, failed/warning counts, band-colored score + bar, chevron). Worst category auto-opens. Drill-downs sit on sunken panels with soft-tint SVG status marks (sr-only status word) and mono fix snippets with per-fix Copy buttons
- Compact hero once a report exists; `scroll-margin-top` keeps the report head clear of the sticky topbar
- States: loading, error (`role=alert`, crit-soft panel, retry), empty (hero + examples + recent scans), N/A categories dimmed and excluded from score; print drops chrome and the stage frame
- Motion: one authored moment (card rise + donut sweep) on the Vulncure ease `cubic-bezier(0.22,1,0.36,1)`; `prefers-reduced-motion` honored (including JS smooth-scroll)
- Touch targets ≥36px (44px primary controls); visible accent focus rings; selection and scrollbar take the Vulncure palette

## Voice
Plain English, no hype. Buttons name the action ("Scan site"); errors name the problem and the fix
(e.g. backend unreachable → exact start command).
