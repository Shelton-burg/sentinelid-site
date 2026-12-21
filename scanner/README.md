# SentinelID scanner

Authorization-only, non-destructive external assessment scanner + branded report
generator. Part of the SentinelID pilot validation.

## Setup

    cd scanner
    python -m venv .venv
    .venv/Scripts/python -m pip install -r requirements.txt

## Run (real client)

1. Copy `consent.sample.json` to e.g. `clients/robs-realty.json` and fill it in.
   **The written authorization line is mandatory — the tool refuses to run without it.**
2. Run:

       .venv/Scripts/python scan.py --consent clients/robs-realty.json --out results

3. Deliverable: `results/<client>/<timestamp>/report.html` (print-to-PDF via the
   button) + `scan.json` (machine-readable evidence).

## Run (safe demo)

    .venv/Scripts/python scan.py --demo

Scans three designated public test fixtures (example.com, httpforever.com,
expired.badssl.com) — no consent needed because these exist for scanning practice.

## Safety rules (hard)

- Only scan domains the client owns and authorized IN WRITING. Keep the consent file.
- The scanner never exploits, never fuzzes, never tries credentials, never touches
  anything beyond GET requests to a small fixed list of paths on ports 80/443.
- One request at a time, ~0.4 s apart, to each target. Polite by design.
- Scanning a third-party site without consent is illegal in Australia. Don't.

## Scoring model

- 100 - sum(weights). critical −20, high −14, medium −4, low −2, info −1.
- Any critical finding caps the score at 39 (Critical band).
- Medium findings in the same family (headers, cookies) cap at 3 / 2 respectively
  so one root cause isn't punished repeatedly.
- Bands: 0–39 Critical · 40–69 At risk · 70–100 Hardened.

## Checks performed

- HTTPS reachability, redirect behaviour, cert validity/expiry/chain, TLS versions
- **TLS cipher-suite quality** (new): detects weak/legacy ciphers the server still
  accepts (RC4, 3DES, DES, EXPORT, NULL, MD5, aNULL) by actively probing each family
  over TLS 1.2, checks TLS 1.3 support, and forward-secrecy (ECDHE/DHE). Legacy CBC
  is reported as an info nudge, not a downgrade-risk alarm.
- Security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy)
- Cookie flags (Secure, HttpOnly, SameSite), mixed content
- Fixed list of common exposed files (22 paths, single GET each)
- Directory listing, security.txt, server/X-Powered-By disclosure
- Homepage software fingerprint (jQuery version, generator meta)
- Email anti-spoofing: SPF, DMARC, DKIM (common selectors)
- Passive subdomain discovery via crt.sh (best-effort)
- Domain breach history via Have I Been Pwned (free API)
- **Privacy & compliance surface** (scan-able signals, NOT legal advice): privacy-policy
  presence + light content checks (references "personal information", NDB scheme, OAIC),
  and terms/terms-of-trade presence. A missing privacy policy is a HIGH finding — its own
  penalty tier (Privacy Act s 13K, up to ~$364K) even without a breach.
- **Open-redirect probe** (new): GET-only, benign IANA-reserved destination
  (`https://example.com/`), 20 common redirect params. Flags a 3xx (or JS redirect) to
  an EXTERNAL domain as a medium finding. Never sends a malicious-looking URL.
- **Deep subdomain scanning** (new, opt-in): set `"include_subdomains": true` in the
  consent file ONLY when written authorization covers all subdomains. Each subdomain
  found via crt.sh then gets the full passive suite (reachability, cert, TLS versions,
  headers), capped at 12, rate-limited.
- **Anti-bot challenge handling** (v3.1): sites behind a JavaScript anti-bot challenge
  (Cloudflare-family "One moment, please…" interstitial) are detected by body
  fingerprint. Header, exposure and compliance checks are suppressed/annotated instead
  of producing a wall of false findings — a challenge page answers every path with
  HTTP 200, which previously read as "exposed wp-config.php" criticals.
- **Uniform catch-all guard**: exposure probes whose normalized body (nonces + echoed
  path stripped) matches the root page are treated as soft-404/challenge catch-alls,
  not real file leaks.
- **Reachability hardening**: up to 3 HTTPS attempts with backoff; if TLS negotiates
  but HTTP stalls (rate-limit/anti-bot), the finding is "up but refused/stalled HTTP
  assessment" (medium) — never a false "Target unreachable" critical.

## Email-auth domain rule

SPF/DMARC/DKIM lookups run against the **registrable apex**, never the `www.` hostname
(records live on the apex; checking `www.` yields false "missing" findings).

## Scan etiquette with anti-bot edges

Some hosts (CDN challenge modes, hosting-provider WAFs) throttle or block repeated
automated requests — even at the TLS layer after several runs. Space scan attempts
out, whitelist the scanner IP/UA for the assessment window when a client runs one,
and never re-run back-to-back several times in minutes.

## Continuous monitoring (`monitor.py`)

- `<client>` configs live in `monitors/*.json` (same consent gate — refuses without `authorization`).
- Each pass re-scans every client, diffs findings vs last scan (new/resolved), alerts the
  owner on score drop ≥10 or any new critical/high finding, and writes a static score-history
  dashboard to `dashboards/<slug>.html`.
- Alerts send via Resend (key in `.env`); with no key they land in `outbox/*.eml` instead.
- Run manually: `.venv/Scripts/python monitor.py [--dry-run]`. For scheduling, use Windows
  Task Scheduler (daily 06:00) — see `install-task.ps1`.
