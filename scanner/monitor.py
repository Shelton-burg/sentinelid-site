#!/usr/bin/env python3
"""
SentinelID continuous monitor.

Scheduled re-scans of every enrolled client (monitors/*.json), regression
detection against the previous scan, alert emails (Resend) for the owner to
relay, and a per-client static score dashboard (dashboards/<slug>.html).

Authorization-only: every client config carries the written-consent record
(same gate as scan.py — refuse to run without it).

Usage:
  .venv/Scripts/python monitor.py            # one pass over all enrolled clients
  .venv/Scripts/python monitor.py --dry-run  # no emails sent, full output

Windows Task Scheduler entry (daily 06:00) registered by install-task.ps1 /
see README. Alerts go to owner_email (and client_email when set); if
RESEND_API_KEY is unset, alerts are written to outbox/ as .eml files instead.
"""
import argparse, json, os, sys
from datetime import datetime, timezone
from pathlib import Path

import requests

from scan import scan_target, WEIGHT, BANDS

HERE = Path(__file__).parent
MONITORS = HERE / "monitors"
HISTORY = HERE / "history"
DASHBOARDS = HERE / "dashboards"
OUTBOX = HERE / "outbox"
CERT_WARN_DAYS = 21

try:
    from dotenv import load_dotenv
    load_dotenv(HERE / ".env")
except Exception:
    pass

RESEND_KEY = os.environ.get("RESEND_API_KEY", "")
FROM_EMAIL = os.environ.get("SENTINEL_FROM", "SentinelID Monitor <alerts@allplumbandgas.com.au>")


def band_of(score):
    return next(b for lo, hi, b in BANDS if lo <= score <= hi)


def load_history(slug):
    p = HISTORY / f"{slug}.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return []


def save_history(slug, history):
    HISTORY.mkdir(exist_ok=True)
    (HISTORY / f"{slug}.json").write_text(
        json.dumps(history[-120:], indent=2, default=str), encoding="utf-8")


def diff_findings(prev, cur):
    prev_keys = {(f["title"], f["asset"]) for f in prev}
    cur_keys = {(f["title"], f["asset"]) for f in cur}
    new = [f for f in cur if (f["title"], f["asset"]) not in prev_keys]
    resolved = [f for f in prev if (f["title"], f["asset"]) not in cur_keys]
    return new, resolved


def sparkline(scores, dates, width=620, height=130):
    """SVG score-history chart with band zones and labels. No JS, no external assets."""
    if not scores:
        return "<p class='muted'>No history yet — the first scan is today's baseline.</p>"
    pad_l, pad_r, pad_t, pad_b = 34, 14, 10, 22
    n = len(scores)
    plot_w = width - pad_l - pad_r
    plot_h = height - pad_t - pad_b
    x = lambda i: pad_l + plot_w * (i / max(1, n - 1))
    y = lambda s: pad_t + plot_h - plot_h * (s / 100.0)
    bands = (
        (0, 39, "rgba(224,85,85,.10)"),
        (40, 69, "rgba(232,161,60,.09)"),
        (70, 100, "rgba(62,207,142,.10)"),
    )
    rects = "".join(
        f'<rect x="{pad_l}" y="{y(hi):.1f}" width="{plot_w}" height="{y(lo)-y(hi):.1f}" fill="{c}"/>'
        for lo, hi, c in bands)
    guides = "".join(
        f'<line x1="{pad_l}" y1="{y(v):.1f}" x2="{width-pad_r}" y2="{y(v):.1f}" '
        f'stroke="rgba(125,146,168,.25)" stroke-dasharray="3 4"/>'
        f'<text x="{pad_l-6}" y="{y(v)+4:.1f}" text-anchor="end" '
        f'font-size="10" fill="#7d92a8">{v}</text>'
        for v in (0, 40, 70, 100))
    pts = " ".join(f"{x(i):.1f},{y(s):.1f}" for i, s in enumerate(scores))
    dots = "".join(
        f'<circle cx="{x(i):.1f}" cy="{y(s):.1f}" r="3" fill="#29d5c3"/>'
        for i, s in enumerate(scores[:-1]))
    last = scores[-1]
    dots += (f'<circle cx="{x(n-1):.1f}" cy="{y(last):.1f}" r="4.5" fill="#29d5c3" '
             f'stroke="#0a1628" stroke-width="1.6"/>')
    d0, d1 = dates[0], dates[-1]
    labels = (f'<text x="{pad_l}" y="{height-7:.0f}" font-size="11" fill="#9fb2c6">{d0}</text>'
              f'<text x="{width-pad_r}" y="{height-7:.0f}" text-anchor="end" '
              f'font-size="11" fill="#9fb2c6">{d1}</text>')
    return (f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Score history">'
            f'{rects}{guides}'
            f'<polyline fill="none" stroke="#29d5c3" stroke-width="2.5" points="{pts}"/>'
            f'{dots}{labels}</svg>')


def render_dashboard(cfg, current, history):
    slug = cfg["slug"]
    score = current["score"]["value"]
    band = current["score"]["band"]
    band_cls = {"Critical": "band-critical", "At risk": "band-risk",
                "Hardened": "band-hardened"}[band]
    scores = [h["score"] for h in history]
    dates = [h["ts"][5:16].replace("T", " ") for h in history]
    changes = history[-1].get("changes", {}) if history else {}
    new = changes.get("new", [])
    resolved = changes.get("resolved", [])
    scans = current["targets"]
    last_scan = datetime.fromisoformat(current["scanned_at"]).strftime("%d %b %Y, %H:%M")
    findings_rows = "".join(
        f"<tr><td><span class='sev sev-{f['severity']}'>{f['severity'].upper()}</span></td>"
        f"<td>{esc(f['title'])}</td><td>{esc(f['asset'])}</td></tr>"
        for f in sorted(current["findings"],
                        key=lambda x: ["critical","high","medium","low","info"].index(x["severity"]))[:20])
    findings_table = (
        "<table><tr class='hd'><td>Severity</td><td>Finding</td><td>Where</td></tr>"
        + findings_rows + "</table>") if findings_rows else \
        "<p class='muted'>No findings observed in the latest scan.</p>"
    change_rows = ""
    for label, items in (("NEW SINCE LAST SCAN", new), ("FIXED SINCE LAST SCAN", resolved)):
        if items:
            rows = "".join(
                f"<tr><td><span class='sev sev-{f['severity']}'>{f['severity'].upper()}</span></td>"
                f"<td>{esc(f['title'])}</td><td>{esc(f['asset'])}</td></tr>" for f in items[:10])
            change_rows += f"<h3 class='sub'>{label}</h3>"
            change_rows += "<table><tr class='hd'><td>Severity</td><td>Finding</td><td>Where</td></tr>"
            change_rows += rows + "</table>"
    html = f"""<!DOCTYPE html>
<html lang="en-AU"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{esc(cfg['client_name'])} — SentinelID Monitor</title>
<style>
:root{{--bg:#0a1628;--panel:#0d1f33;--line:#1c3550;--text:#e8f0f8;--text-2:#b6c6d8;
--muted:#7d92a8;--accent:#29d5c3;}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);line-height:1.55;}}
.wrap{{max-width:760px;margin:0 auto;padding:28px 20px 60px;}}
h1{{font-size:24px;}}
h2{{font-size:13px;letter-spacing:1.6px;text-transform:uppercase;color:var(--accent);margin:26px 0 10px;}}
h3.sub{{font-size:12px;letter-spacing:1.2px;color:var(--muted);margin:16px 0 8px;}}
.meta{{color:var(--muted);font-size:13px;margin-top:4px;}}
.head{{display:flex;justify-content:space-between;gap:18px;align-items:center;flex-wrap:wrap;}}
.score{{font-size:44px;font-weight:800;}}
.score small{{font-size:14px;color:var(--muted);font-weight:500;}}
.band{{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:1px;border:1px solid;}}
.band-critical{{background:rgba(224,85,85,.15);color:#ff8a8a;border-color:rgba(224,85,85,.45);}}
.band-risk{{background:rgba(232,161,60,.15);color:#e8a13c;border-color:rgba(232,161,60,.45);}}
.band-hardened{{background:rgba(62,207,142,.12);color:#3ecf8e;border-color:rgba(62,207,142,.4);}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin-top:12px;}}
table{{width:100%;border-collapse:collapse;font-size:13.5px;}}
td{{padding:8px 10px;border-bottom:1px solid var(--line);color:var(--text-2);vertical-align:top;}}
tr:last-child td{{border-bottom:none;}}
tr.hd td{{font-size:11px;letter-spacing:1.1px;text-transform:uppercase;color:var(--muted);font-weight:600;padding-bottom:4px;border-bottom:1px solid var(--line);}}
.sev{{display:inline-block;padding:2px 8px;border-radius:6px;font-size:10.5px;font-weight:700;letter-spacing:.8px;white-space:nowrap;}}
.sev-critical{{background:rgba(224,85,85,.18);color:#ff8a8a;}}
.sev-high{{background:rgba(224,85,85,.15);color:#ff8a8a;}}
.sev-medium{{background:rgba(232,161,60,.15);color:#e8a13c;}}
.sev-low{{background:rgba(62,207,142,.12);color:#3ecf8e;}}
.sev-info{{background:rgba(41,213,195,.12);color:var(--accent);}}
svg{{width:100%;height:auto;display:block;margin-top:6px;}}
.muted{{color:var(--muted);font-size:13px;}}
.foot{{margin-top:34px;font-size:12px;color:var(--muted);border-top:1px solid var(--line);padding-top:14px;}}
</style></head><body><div class="wrap">
<div class="head"><div><h1>{esc(cfg['client_name'])}</h1>
<p class="meta">Monitored by SentinelID · scope: {esc(', '.join(scans))} · last scan {last_scan}</p></div>
<div class="score">{score}<small>/100</small><br><span class="band {band_cls}">{band.upper()}</span></div></div>

<h2>Score history</h2>
<div class="card">{sparkline(scores, dates)}</div>

<h2>Changes</h2>
<div class="card">{change_rows or "<p class='muted'>No changes since the previous scan.</p>"}</div>

<h2>Current findings</h2>
<div class="card">{findings_table}</div>

<p class="foot">SentinelID monitors your exposure — it does not block attacks. Scores are
point-in-time observations for each scan date and are not a guarantee against breach.
Monitored under written authorization only.</p>
</div></body></html>"""
    DASHBOARDS.mkdir(exist_ok=True)
    (DASHBOARDS / f"{slug}.html").write_text(html, encoding="utf-8")
    return DASHBOARDS / f"{slug}.html"


def esc(s):
    import html as _h
    return _h.escape(str(s), quote=True)


def send_alert(cfg, subject, body_html, dry_run):
    """Send via Resend; fall back to an outbox .eml when no key is configured."""
    import re
    text = re.sub(r"<[^>]+>", "", body_html)
    if dry_run:
        print(f"      [dry-run] would email: {subject}")
        return
    if not RESEND_KEY:
        OUTBOX.mkdir(exist_ok=True)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        p = OUTBOX / f"{cfg['slug']}-{ts}.eml"
        p.write_text(f"To: {cfg['owner_email']}\nFrom: {FROM_EMAIL}\n"
                     f"Subject: {subject}\n\n{text}", encoding="utf-8")
        print(f"      [outbox] no Resend key configured — wrote {p}")
        return
    try:
        r = requests.post("https://api.resend.com/emails",
                          headers={"Authorization": f"Bearer {RESEND_KEY}"},
                          json={"from": FROM_EMAIL,
                                "to": [cfg["owner_email"]],
                                "subject": subject,
                                "html": body_html},
                          timeout=20)
        print(f"      [resend] {r.status_code} {subject}")
    except Exception as e:
        print(f"      [resend] FAILED: {e}")


def monitor_client(cfg, dry_run=False):
    slug = cfg["slug"]
    print(f"[*] {cfg['client_name']} ({', '.join(cfg['scope'])})")
    current = scan_target({"client_name": cfg["client_name"],
                           "scope": cfg["scope"],
                           "authorization": cfg["authorization"]})
    history = load_history(slug)
    prev = history[-1] if history else None
    new, resolved = [], []
    alerts = []
    if prev:
        new, resolved = diff_findings(prev["findings"], current["findings"])
        score_delta = current["score"]["value"] - prev["score"]
        if score_delta <= -10:
            alerts.append(f"Score dropped {score_delta} points "
                          f"({prev['score']} → {current['score']['value']}).")
        for f in new:
            if f["severity"] in ("critical", "high"):
                alerts.append(f"New {f['severity'].upper()} finding: {f['title']} ({f['asset']}).")
    for f in current["findings"]:
        if f["family"] == "cert" and f["severity"] in ("critical", "high"):
            alerts.append(f"Certificate alert: {f['title']} ({f['asset']}).")
    history.append({
        "ts": current["scanned_at"],
        "score": current["score"]["value"],
        "band": current["score"]["band"],
        "counts": current["score"]["counts"],
        "findings": current["findings"],
        "changes": {"new": new, "resolved": resolved},
    })
    save_history(slug, history)
    dash = render_dashboard(cfg, current, history)
    print(f"      score {current['score']['value']}/100 {current['score']['band']}"
          f" | new {len(new)} | fixed {len(resolved)} | dashboard {dash.name}")
    if alerts:
        body = ("<h3>SentinelID monitor alert — {}</h3><p>{}</p><p>{}</p>"
                "<p>Full dashboard attached to this week's digest or available on request.</p>"
                .format(esc(cfg["client_name"]),
                        " · ".join(esc(a) for a in alerts),
                        f"Current score: {current['score']['value']}/100 ({current['score']['band']})."))
        send_alert(cfg, f"[SentinelID] {cfg['client_name']} — {len(alerts)} alert(s)",
                   body, dry_run)
    return current


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="no emails sent")
    ap.add_argument("--client", help="run only this slug")
    args = ap.parse_args()
    if not MONITORS.exists():
        print("No monitors/ directory — create client configs (see monitor.sample.json).")
        return 1
    for f in sorted(MONITORS.glob("*.json")):
        cfg = json.loads(f.read_text(encoding="utf-8"))
        if not cfg.get("scope"):
            print(f"[!] {f.name}: no scope — skipped")
            continue
        if not cfg.get("authorization"):
            print(f"[!] {f.name}: no written authorization record — REFUSING (policy)")
            continue
        cfg["slug"] = f.stem
        if args.client and cfg["slug"] != args.client:
            continue
        try:
            monitor_client(cfg, dry_run=args.dry_run)
        except Exception as e:
            print(f"[!] {cfg['slug']}: FAILED {e}")
    print("[*] monitor pass complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
