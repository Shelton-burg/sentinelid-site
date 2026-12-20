# SentinelID — AI-assisted security assessments (new brand, static site)

## Positioning (locked)
- **Name:** SentinelID (`sentinelid.com`-style). "Sentinel" = watchful guardian; "ID" = identification of risk.
- **Model:** Consulting/agency — assessment engagements + retainers. Sell TRUST + OUTCOME, not fear or "unhackable" claims.
- **Legitimacy gate (non-negotiable):** authorization-only scanning. We assess a client's OWN assets, with written consent. Zero proactive scanning of third parties — that is illegal and it is exactly what credible buyers avoid.
- **Score:** evidence-based 0–100 security score. 100 = no known gaps found in THIS assessment; 0 = extensive, exploitable findings. Always caveated: a point-in-time assessment, not a guarantee. Higher = lower *observed* exposure, never "unhackable".
- **Audience:** Australian SMBs/companies worried about ransomware, backdoors, data breaches, nation-state actors — who want a plain-English report + remediation path.

## Visual identity
- Dark navy base (#0a1628-ish) + single sharp cyan/teal accent (sentinel scan-beam / scrutiny colour). Distinct from TradeDesk's navy+amber.
- Logo: shield/monogram SVG — a stylised shield with a scan-line / iris motif + wordmark.
- Typography: strong geometric sans for display, clean body sans. Uppercase wordmark.

## Site structure (single static HTML + CSS + JS, no framework, mobile-responsive)
1. **Hero** — headline leading with outcome ("Find the gaps before they do."), subline, primary CTA "Get your security score" + secondary "See what we check".
2. **The score** — explain the 0–100 model + three tier bands (Critical 0–39, At-risk 40–69, Hardened 70–100) with what each means.
3. **What we assess** — services grid: external attack-surface scan, leaked-credential / exposure monitoring, config & web-app review, AI-assisted threat triage, Essential Eight & Notifiable Data Breach readiness.
4. **How it works** — 4 steps: scope + consent → scan → report (score + findings) → remediate + retest. Makes the authorization gate explicit up front.
5. **Report mockup** — a rendered example report card (score gauge + severity-ranked findings + recommendation).
6. **Methodology / honesty** — what the score is and ISN'T (point-in-time; complements, not replaces, penetration testing; AI assists but a human signs off).
7. **Engagement CTA + footer** — contact, disclaimers ("authorized testing only", "not a guarantee of security").

## Honesty rules (hard)
- Never say "unhackable", "100% secure", "we stop all hackers", or promise state-actor immunity.
- "AI-assisted" not "AI does security". A human reviews every finding.
- The score is "observed exposure", always shown with its assessment date and scope.
- Legal footer: authorized testing only; assessments are point-in-time; disclose your own breach obligations under the NDB scheme.

## Deliverables (this pass)
- `logo.svg` (monogram + wordmark, navy/cyan)
- `index.html` + `styles.css` + `app.js` (if needed) — full responsive landing site
- `report-mockup` section rendered inline (score gauge + findings table)
- Ready to serve locally / deploy (same static-preview approach as prior work)

## Open threads for later (not this pass)
- Actual scan engine (this pass ships the SITE + brand + report DESIGN; the live scanning backend is a separate build).
- Australian domain registration / ABN entity.
- Certificate-issuing / insurance posture (professional indemnity) before taking paid engagements.
