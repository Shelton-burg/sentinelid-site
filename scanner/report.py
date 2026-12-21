#!/usr/bin/env python3
"""Branded HTML report generator for SentinelID scan results (see scan.py)."""
import html
from datetime import datetime

SEV_LABEL = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MED",
    "low": "LOW", "info": "INFO",
}
BAND_LABEL = {"Critical": "CRITICAL", "At risk": "AT RISK", "Hardened": "HARDENED"}

CSS = """
:root{--bg:#0a1628;--panel:#0d1f33;--panel-2:#10263f;--line:#1c3550;
--text:#e8f0f8;--text-2:#b6c6d8;--muted:#7d92a8;--accent:#29d5c3;
--red:#e05555;--amber:#e8a13c;--green:#3ecf8e;}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',system-ui,Arial,sans-serif;background:var(--bg);color:var(--text);line-height:1.6;}
.container{max-width:880px;margin:0 auto;padding:0 24px;}
.site-header{border-bottom:1px solid var(--line);padding:16px 0;}
.header-row{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;}
.btn{display:inline-block;padding:10px 18px;border-radius:10px;font-weight:600;font-size:14px;text-decoration:none;cursor:pointer;border:1px solid var(--line);background:var(--panel);color:var(--text);}
.btn-primary{background:var(--accent);color:#04222e;border-color:var(--accent);}
.report{margin:40px auto 64px;}
.report-sheet{background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden;}
.report-cover{padding:36px 36px 28px;border-bottom:1px solid var(--line);}
.cover-top{display:flex;justify-content:space-between;gap:24px;flex-wrap:wrap;align-items:flex-start;}
.cover-meta{font-size:12.5px;letter-spacing:1.2px;color:var(--muted);}
.cover-title{font-size:28px;font-weight:700;margin-top:8px;}
.cover-sub{color:var(--text-2);font-size:15px;margin-top:6px;}
.score-card{display:flex;align-items:center;gap:20px;}
.score-num{font-size:46px;font-weight:800;line-height:1;}
.score-of{color:var(--muted);font-size:14px;}
.band{display:inline-block;padding:3px 12px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:1px;border:1px solid;}
.band-critical{background:rgba(224,85,85,.15);color:#ff8a8a;border-color:rgba(224,85,85,.45);}
.band-risk{background:rgba(232,161,60,.15);color:var(--amber);border-color:rgba(232,161,60,.45);}
.band-hardened{background:rgba(62,207,142,.12);color:var(--green);border-color:rgba(62,207,142,.4);}
.report-section{padding:26px 36px;border-bottom:1px solid var(--line);}
.report-section h2{font-size:16px;letter-spacing:1.4px;text-transform:uppercase;color:var(--accent);margin-bottom:14px;}
.report-section p{color:var(--text-2);font-size:14.5px;}
.report-section p+p{margin-top:10px;}
table{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:12px;}
th{text-align:left;padding:9px 12px;color:var(--muted);font-size:11.5px;letter-spacing:1px;text-transform:uppercase;border-bottom:1px solid var(--line);}
td{padding:10px 12px;border-bottom:1px solid var(--line);color:var(--text-2);vertical-align:top;}
.num{font-variant-numeric:tabular-nums;color:var(--text);font-weight:600;white-space:nowrap;}
.table-wrap{overflow-x:auto;margin-top:12px;}
.findings{min-width:640px;}
.sev{display:inline-block;padding:2px 9px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.8px;white-space:nowrap;}
.sev-critical{background:rgba(224,85,85,.18);color:#ff8a8a;border:1px solid rgba(224,85,85,.5);}
.sev-high{background:rgba(224,85,85,.15);color:#ff8a8a;border:1px solid rgba(224,85,85,.45);}
.sev-med{background:rgba(232,161,60,.15);color:var(--amber);border:1px solid rgba(232,161,60,.45);}
.sev-low{background:rgba(62,207,142,.12);color:var(--green);border:1px solid rgba(62,207,142,.4);}
.sev-info{background:rgba(41,213,195,.12);color:var(--accent);border:1px solid rgba(41,213,195,.4);}
.roadmap{list-style:none;}
.roadmap li{display:flex;gap:14px;padding:10px 0;border-bottom:1px dashed var(--line);font-size:14px;color:var(--text-2);}
.roadmap li:last-child{border-bottom:none;}
.roadmap .when{flex:0 0 190px;font-weight:700;color:var(--text);font-size:13px;}
.tag{display:inline-block;padding:1px 8px;border-radius:5px;font-size:10.5px;font-weight:700;letter-spacing:.8px;margin-right:8px;}
.tag-now{background:rgba(224,85,85,.15);color:#ff8a8a;}
.tag-soon{background:rgba(232,161,60,.15);color:var(--amber);}
.tag-good{background:rgba(62,207,142,.12);color:var(--green);}
.disclaimer{background:var(--panel-2);font-size:12.5px;color:var(--muted);padding:14px 36px;}
.sample-tag{display:inline-block;padding:3px 10px;border-radius:999px;font-size:11px;letter-spacing:1.2px;font-weight:700;background:rgba(232,161,60,.15);color:var(--amber);border:1px solid rgba(232,161,60,.4);}
.toolbar{display:flex;gap:12px;align-items:center;}
.noprint{display:inline-block;}
@media print{
body{background:#fff;color:#111;}
.noprint{display:none;}
.site-header{border:none;}
.report-sheet{border:none;background:#fff;}
.report-sheet,.report-sheet *{color:#111;}
.report-cover,.report-section,.disclaimer{border-color:#ddd;}
.report-section h2{color:#0a7c75;}
td,th{border-color:#ddd;}
.roadmap li{border-color:#ddd;}
.disclaimer{background:#f4f4f4;}
.sev,.band,.tag{border-color:#999;}
}
"""

LOGO = """
<svg viewBox="0 0 240 64" width="140" height="37" aria-hidden="true">
<defs><linearGradient id="lgs" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#29d5c3"/><stop offset="1" stop-color="#0a8d8a"/></linearGradient></defs>
<g transform="translate(2,2)"><path d="M22 1 L44 8.5 V23 C44 36.5 33.5 44.5 22 48 C10.5 44.5 0 36.5 0 23 V8.5 Z" fill="#0d1f33" stroke="url(#lgs)" stroke-width="2.2"/><circle cx="22" cy="21" r="5.2" fill="none" stroke="#29d5c3" stroke-width="1.8"/><circle cx="22" cy="21" r="1.9" fill="#29d5c3"/><path d="M3 21 H41" stroke="#29d5c3" stroke-width="1.3" opacity="0.5"/></g>
<text x="52" y="37" font-family="'Segoe UI',Arial,sans-serif" font-size="21" font-weight="700" letter-spacing="3" fill="#e8f0f8">SENTINEL<tspan dx="2" fill="#29d5c3">ID</tspan></text>
</svg>
"""

def esc(s):
    return html.escape(str(s), quote=True)

def executive_summary(data):
    c = data["score"]["counts"]
    top = [f for f in data["findings"] if f["severity"] in ("critical", "high")][:3]
    parts = []
    parts.append(f"This assessment mapped {len(data['targets'])} target(s) — "
                 f"{', '.join(data['targets'])} — in a single authorized pass. "
                 f"SentinelID observed <strong>{sum(c.values())} finding(s)</strong>: "
                 f"{c['critical']} critical, {c['high']} high, {c['medium']} medium, "
                 f"{c['low']} low, {c['info']} informational.")
    if top:
        parts.append("The highest-priority items: " + "; ".join(
            f"{f['title']} ({f['asset']})" for f in top) + ".")
    if c["critical"]:
        parts.append("Critical findings mean an attacker could likely act on them today — "
                     "close them before anything else.")
    elif data["score"]["band"] == "At risk":
        parts.append("Posture is at risk, not critical: real weaknesses that raise breach odds, "
                     "none requiring sophisticated technique to close.")
    else:
        parts.append("Few gaps observed in this window. Strong posture — security is continuous, "
                     "and the next quarter is a new test.")
    return "\n".join(f"<p>{p}</p>" for p in parts)

def findings_table(data):
    rows = []
    for f in sorted(data["findings"], key=lambda x: ["critical","high","medium","low","info"].index(x["severity"])):
        rows.append(
            f"<tr><td><span class=\"sev sev-{f['severity']}\">{SEV_LABEL[f['severity']]}</span></td>"
            f"<td>{esc(f['title'])}</td><td>{esc(f['asset'])}</td>"
            f"<td>{esc(f['evidence'])}</td><td>{esc(f['remediation'])}</td></tr>")
    return "".join(rows)

def roadmap(data):
    items = []
    crits = [f for f in data["findings"] if f["severity"] == "critical"]
    highs = [f for f in data["findings"] if f["severity"] == "high"]
    meds = [f for f in data["findings"] if f["severity"] == "medium"]
    if crits or highs:
        body = " ".join(f"{f['title']} ({f['asset']})." for f in (crits + highs)[:6])
        items.append(('<span class="tag tag-now">NOW</span>Within 48h', body))
    if meds:
        body = " ".join(f"{f['title']} ({f['asset']})." for f in meds[:6])
        items.append(('<span class="tag tag-soon">NEXT 2 WEEKS</span>', body))
    lows = [f for f in data["findings"] if f["severity"] in ("low", "info")]
    if lows:
        body = " ".join(f"{f['title']} ({f['asset']})." for f in lows[:6])
        items.append(('<span class="tag tag-good">GOOD PRACTICE</span>', body))
    if not items:
        items.append(('<span class="tag tag-good">DONE</span>', "No actionable findings in this assessment. Retest on your normal cadence."))
    return "".join(
        f"<li><span class=\"when\">{w}</span><span>{esc(b)}</span></li>" for w, b in items)

def render_report(data):
    band = data["score"]["band"]
    band_cls = {"Critical": "band-critical", "At risk": "band-risk", "Hardened": "band-hardened"}[band]
    demo = data.get("demo")
    scope_str = ", ".join(esc(t) for t in data["targets"])
    scan_date = datetime.fromisoformat(data["scanned_at"]).strftime("%d %B %Y")
    score_rows = (
        '<tr><td><strong>Starting score</strong></td><td class="num">—</td>'
        '<td class="num"></td><td class="num">100</td></tr>'
    )
    for r in data["score"]["deductions"]:
        if r["severity"] == "TOTAL":
            score_rows += (
                '<tr><td><strong>Total</strong></td>'
                f'<td class="num">{r["count"]}</td><td class="num"></td>'
                f'<td class="num"><strong>{r["subtotal"]}</strong></td></tr>')
        else:
            score_rows += (
                f'<tr><td><span class="sev sev-{r["severity"].lower()}">{r["severity"]}</span></td>'
                f'<td class="num">{r["count"]}</td><td class="num">{r["weight"]}</td>'
                f'<td class="num">{r["subtotal"]}</td></tr>')
    if data["score"].get("capped"):
        arith = data["score"]["arith"]
        val = data["score"]["value"]
        cap_rows = ""
        for label, cap in data["score"]["caps"]:
            cap_rows += (
                '<tr><td><span class="sev sev-critical">CAP</span></td>'
                '<td class="num">—</td>'
                f'<td class="num">any {label} finding caps the score at {cap}</td>'
                f'<td class="num">≤ {cap}</td></tr>')
        score_rows = score_rows.replace('<tr><td><strong>Total</strong>',
            '<tr><td><strong>Arithmetic subtotal</strong></td>'
            f'<td class="num"></td><td class="num"></td>'
            f'<td class="num">{arith}</td></tr>'
            + cap_rows +
            '<tr><td><strong>Total</strong>', 1)
    counts = data["score"]["counts"]
    c = counts["critical"]; h = counts["high"]; m = counts["medium"]; l = counts["low"]; i = counts["info"]

    return f"""<!DOCTYPE html>
<html lang="en-AU">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Security Assessment — {esc(data['client'])} — SentinelID</title>
<style>{CSS}</style>
</head>
<body>

<header class="site-header">
  <div class="container header-row">
    {LOGO}
    <div class="toolbar">
      {'<span class="sample-tag">SAMPLE REPORT</span>' if demo else ''}
      <button class="btn btn-primary noprint" onclick="window.print()">Download PDF</button>
    </div>
  </div>
</header>

<main class="container report">
  <div class="report-sheet">

    <div class="report-cover">
      <div class="cover-top">
        <div>
          <div class="cover-meta">SENTINELID · EXTERNAL SECURITY ASSESSMENT · {esc(data['client'])} · ASSESSED {scan_date}</div>
          <div class="cover-title">External security assessment</div>
          <div class="cover-sub">Prepared for: {esc(data['client'])} — {scope_str} · Authorization: {esc(data.get('authorization',''))} · Human-reviewed</div>
        </div>
        <div class="score-card">
          <div class="score-num">{data['score']['value']}</div>
          <div>
            <div class="score-of">/ 100</div>
            <span class="band {band_cls}">{BAND_LABEL[band]}</span>
          </div>
        </div>
      </div>
    </div>

    <div class="report-section">
      <h2>Executive summary</h2>
      {executive_summary(data)}
    </div>

    <div class="report-section">
      <h2>How the score was calculated</h2>
      <p>Every point below 100 maps to a specific, observed finding, weighted by severity. No deduction is theoretical. Critical findings cap the overall score in the Critical band regardless of arithmetic.</p>
      <table class="deduction">
        <thead><tr><th>Severity</th><th class="num">Count</th><th class="num">Weight</th><th class="num">Subtotal</th></tr></thead>
        <tbody>{score_rows}</tbody>
      </table>
    </div>

    <div class="report-section">
      <h2>Findings</h2>
      <div class="table-wrap">
        <table class="findings">
          <thead><tr><th>Severity</th><th>Finding</th><th>Asset</th><th>Evidence</th><th>Remediation</th></tr></thead>
          <tbody>{findings_table(data)}</tbody>
        </table>
      </div>
    </div>

    <div class="report-section">
      <h2>Remediation roadmap</h2>
      <ul class="roadmap">{roadmap(data)}</ul>
    </div>

    <div class="report-section" style="background:var(--panel); border:1px solid var(--red); border-radius:12px; padding:20px 24px;">
      <h2 style="color:var(--red); margin-top:0;">Keep this — if you're ever breached</h2>
      <p>Every SentinelID report includes our free first-response guide. The short version: disconnect the affected machine from the internet (but don't turn it off), isolate it, change critical passwords from a clean device, and call the free 24/7 Australian Cyber Security Hotline on <strong>1300 CYBER1 (1300 292 371)</strong> — then report at cyber.gov.au/report. Full guide: <strong>sentinelid-site/breach-response.html</strong></p>
    </div>

    <div class="report-section">
      <h2>Continuing</h2>
      <p>Security decays as you ship. A retest after your fixes confirms the score actually moved — and gives your insurer a before-and-after record. <strong>Retest assessment: $590.</strong> (Included with Assess + Retest and retainer engagements.)</p>
    </div>

    <div class="report-section">
      <h2>Methodology &amp; scope</h2>
      <p>Non-destructive, authorization-only external assessment of: {scope_str}. Checks performed: HTTPS/TLS posture and certificate validity, security headers and cookie hardening, common exposed-file checks (a small fixed list, one request each), software-version fingerprinting on the homepage, email anti-spoofing records (SPF/DKIM/DMARC), passive subdomain discovery via public certificate transparency, and domain breach history via Have I Been Pwned.</p>
      <p>Rate-limited and read-only by design — no data was modified and no service was disrupted. This assessment observes exposure; it does not exploit vulnerabilities. It complements, and does not replace, credentialed penetration testing for high-risk systems.</p>
    </div>

    <div class="disclaimer">
      Security scores are point-in-time measures of observed exposure for the assessed window and do not guarantee against breach. Findings reflect what was observable on the assessment date; software changes after that date may alter posture. This document is confidential and prepared solely for the named client.
    </div>

  </div>
</main>

</body>
</html>
"""


if __name__ == "__main__":
    import json, sys
    data = json.loads(open(sys.argv[1], encoding="utf-8").read())
    print(render_report(data))
