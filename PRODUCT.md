# secscan — product context

*Inferred from the explicit brief and reference screenshot (no interview run).*

- **Product**: free website security audit for non-experts. Paste a domain, get a grade (0–100) across headers, TLS, DNS, email, cookies, network, disclosure, client-side code, plus extended/deep checks — each failure with a plain-English fix.
- **Audience**: site owners and builders doing a first basic security check of their own domain.
- **Job of the web surface (Operate mode)**: one task — enter a URL, optionally pick scan options (fast / deep / active), run, read the grade and the highest-impact fixes. Minimal chrome; the audit card is the product.
- **Visual authority**: the Vulncure design (`../vulncure/DESIGN.md`) — light paper page, ink type, hairline frame, restrained red actions, score bands (pass/high/crit), donut score, category bars, and the audit card seated in a dark smoke stage. Matched on 2026-12-15; see `DESIGN.md`.
- **Constraints**: passive checks by default (active probes are opt-in with a warning), results must explain themselves (detail + fix per failed check), honest states for loading/error/empty/partial (N/A categories).
