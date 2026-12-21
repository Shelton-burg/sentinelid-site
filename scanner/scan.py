#!/usr/bin/env python3
"""
SentinelID external assessment scanner.

Authorization-only, non-destructive. Scans ONLY the domains listed in a
consent file (see consent.sample.json). No exploitation, no fuzzing, no
credential attacks, no port scanning beyond 80/443, polite rate limiting.

Usage:
  .venv/Scripts/python scan.py --consent client.json --out results
  .venv/Scripts/python scan.py --demo            # scans built-in safe fixtures

Produces: results/<slug>/<timestamp>/scan.json + report.html (branded deliverable).
"""
import argparse, hashlib, json, re, socket, ssl, sys, time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import dns.resolver
    HAS_DNS = True
except Exception:
    HAS_DNS = False

UA = "SentinelID-Scanner/1.0 (authorized security assessment; contact: hello@sentinelid.com)"
TIMEOUT = 12
DELAY = 0.4          # seconds between requests to the same target
MAX_EXPOSURE_PATHS = 22

# ----------------------------------------------------------------- scoring model
# Deduction weights per severity. Score = max(0, 100 - sum(deductions)).
# Critical findings additionally cap the total at 39 (Critical band) if any exist.
WEIGHT = {"critical": 20, "high": 14, "medium": 4, "low": 2, "info": 1}
# Same-family medium findings cap (avoid punishing one root cause repeatedly).
FAMILY_CAP = {"headers": 3, "cookies": 2}
BANDS = [(0, 39, "Critical"), (40, 69, "At risk"), (70, 100, "Hardened")]

EXPOSURE_PATHS = [
    "/.git/config", "/.env", "/.aws/credentials", "/.htaccess",
    "/wp-config.php", "/wp-config.php.bak", "/wp-config.php.save",
    "/backup.sql", "/backup.zip", "/backup.tar.gz", "/db.sql",
    "/phpinfo.php", "/server-status", "/server-info", "/config.php",
    "/.DS_Store", "/web.config", "/crossdomain.xml",
]

DEMO_TARGETS = [
    # Designated, scan-safe public test fixtures:
    {"client_name": "DEMO — Example (hardened reference)", "scope": ["example.com"]},
    {"client_name": "DEMO — HTTP-forever (no TLS)", "scope": ["httpforever.com"]},
    {"client_name": "DEMO — BadSSL expired-cert", "scope": ["expired.badssl.com"]},
]

# ----------------------------------------------------------------- http plumbing
class TargetError(Exception):
    pass

def http_get(url, scheme_hint=None, allow_redirects=False, verify=True):
    """GET a URL with one retry (transient resets are common on real hosts).
    Returns requests.Response or None on connection failure."""
    s = requests.Session()
    s.headers["User-Agent"] = UA
    # NOTE: never set s.max_redirects — a 0/absent value makes requests raise
    # TooManyRedirects on ANY 3xx even when allow_redirects=False, which breaks
    # every check that must SEE the redirect (HTTP→HTTPS detection, open-redirect).
    for attempt in range(2):
        try:
            r = s.get(url, timeout=TIMEOUT, allow_redirects=allow_redirects, verify=verify)
            return r
        except requests.exceptions.SSLError:
            # retry without verification to capture cert/body info
            try:
                return s.get(url, timeout=TIMEOUT, allow_redirects=allow_redirects, verify=False)
            except Exception:
                return None
        except Exception:
            if attempt == 0:
                time.sleep(1.0)
    return None

def add_finding(findings, severity, category, family, title, asset, evidence, remediation):
    findings.append({
        "severity": severity, "category": category, "family": family,
        "title": title, "asset": asset, "evidence": evidence,
        "remediation": remediation,
    })

# ----------------------------------------------------------------- anti-bot challenge guards
# Some hosts sit behind a JavaScript anti-bot challenge (Cloudflare-family). Every path
# returns the SAME ~12KB challenge interstitial with HTTP 200, which used to produce
# a wall of false "exposed file" criticals and fake header/compliance findings.
# Detected by body fingerprint; file probes compare NORMALIZED body hashes against the
# root page (per-request nonces are stripped first, or no two responses would ever match).
CHALLENGE_MARKERS = (
    "one moment, please", "being verified", "checking your browser",
    "verify you are human", "enable javascript", "just a moment",
)

def _challenge_page(r):
    """True if the response body looks like an anti-bot JS challenge interstitial."""
    t = (r.text or "")
    if not t:
        return False
    low = t[:8000].lower()
    m = re.search(r"<title>([^<]*)</title>", t, re.I)
    title = (m.group(1) if m else "").lower().strip()
    if any(k in low for k in CHALLENGE_MARKERS):
        return True
    return title in ("one moment, please...", "just a moment...", "attention required")

def _normalize_body(content, strip_path=None):
    """Strip per-request randomness (nonces, URL echoes) so catch-all/challenge pages hash equal."""
    s = (content or b"").decode("utf-8", "ignore")
    s = re.sub(r"nonce\s*=\s*[\"'][^\"']*[\"']", "nonce=''", s)
    s = re.sub(r"'nonce-[^']*'", "'nonce-x'", s)
    if strip_path:
        # challenge/catch-all pages often embed the requested path — strip it
        # so the same template hashes identically across probe paths.
        s = s.replace(strip_path, "")
    return s.encode("utf-8", "ignore")

# ----------------------------------------------------------------- checks
def _openssl_handshake(host, ver_flag):
    import shutil, subprocess
    if shutil.which("openssl") is None:
        return False
    try:
        p = subprocess.run(
            ["openssl", "s_client", ver_flag, "-connect", f"{host}:443",
             "-servername", host],
            input=b"", capture_output=True, timeout=15)
    except Exception:
        return False
    return b"Server certificate" in p.stdout

def classify_https_failure(host):
    """If HTTPS is unreachable from our client, classify WHY via the openssl CLI.
    Returns a human-readable classification string, or None (generic)."""
    for ver in ("-tls1", "-tls1_1"):
        if _openssl_handshake(host, ver):
            return f"server only negotiates legacy TLS {ver.lstrip('-').upper()}; modern browsers and clients refuse it"
    if _openssl_handshake(host, "-tls1_2"):
        return ("TLS negotiates only with lenient clients (expired certificate, "
                "SHA-1 signatures or legacy cipher configuration) — modern "
                "browsers and clients refuse the handshake")
    return None

def check_reachability(host):
    """Try HTTPS then HTTP. Returns dict describing the site's primary scheme.
    Retries with backoff: a single stalled/flaky response must not classify a
    live site as unreachable (rate-limits and anti-bot edges stall app-layer
    responses while TCP/TLS still work)."""
    res = {"https_ok": False, "http_ok": False, "redirects_to_https": False,
           "primary": None, "tls_error": None, "tls_reachable": False}
    for attempt in range(3):
        r = http_get(f"https://{host}/")
        if r is not None:
            res["https_ok"] = True
            res["primary"] = "https"
            break
        if attempt < 2:
            time.sleep(3.0 + attempt * 3.0)
    if not res["https_ok"]:
        # distinguish TLS failure from app-layer stall via raw handshake
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    pass  # handshake alone is the test — do NOT wait for app data
            # TLS negotiated fine → the site is UP; HTTP just stalled/refused us.
            res["tls_reachable"] = True
            res["tls_error"] = "tls_handshake_failed"
        except Exception as e:
            res["tls_error"] = str(e)[:120]
    for attempt in range(2):
        r = http_get(f"http://{host}/")
        if r is not None:
            res["http_ok"] = True
            if res["primary"] is None:
                res["primary"] = "http"
            # redirect to https?
            if r.status_code in (301, 302, 307, 308):
                loc = r.headers.get("Location", "")
                if loc.lower().startswith("https://"):
                    res["redirects_to_https"] = True
            break
        if attempt < 1:
            time.sleep(3.0)
    return res

def _raw_capture(host, ctx):
    """Raw TLS handshake with the given context; returns DER cert or raises."""
    with socket.create_connection((host, 443), timeout=8) as s:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            return ss.getpeercert(binary_form=True)

def fetch_cert(host):
    """Extract certificate details (works even for expired/mismatched certs and
    servers that only speak legacy TLS — the capture context negotiates down)."""
    out = {"present": False}
    capture = ssl.create_default_context()
    capture.check_hostname = False
    capture.verify_mode = ssl.CERT_NONE
    try:
        capture.minimum_version = ssl.TLSVersion.TLSv1  # accept legacy TLS for capture only
    except Exception:
        pass
    der = None
    for ctx in (capture, ssl.create_default_context()):
        try:
            der = _raw_capture(host, ctx)
            break
        except Exception as e:
            out.setdefault("error", str(e)[:160])
    if der is None:
        return out
    try:
        cert = x509.load_der_x509_certificate(der, default_backend())
        now = datetime.now(timezone.utc)
        out.update({
            "present": True,
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "days_left": (cert.not_valid_after_utc - now).days,
            "expired": cert.not_valid_after_utc < now,
            "not_yet_valid": cert.not_valid_before_utc > now,
        })
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            out["sans"] = [str(n.value) for n in san]
        except x509.ExtensionNotFound:
            out["sans"] = []
        # verified chain/hostname attempt (fails for expired/mismatched/self-signed)
        try:
            ctx2 = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=8) as s:
                with ctx2.wrap_socket(s, server_hostname=host):
                    out["chain_valid"] = True
        except ssl.SSLCertVerificationError as e:
            out["chain_valid"] = False
            out["chain_error"] = str(e)[:160]
        except Exception as e:
            out["chain_valid"] = False
            out["chain_error"] = str(e)[:160]
        if "chain_valid" not in out:
            out["chain_valid"] = True
    except Exception as e:
        out["error"] = str(e)[:160]
    return out

def check_tls_versions(host):
    """Which TLS versions does the server accept? Older = weaker."""
    versions = {}
    specs = []
    for name, attr in (("tls1.0", "TLSv1"), ("tls1.1", "TLSv1_1"),
                       ("tls1.2", "TLSv1_2"), ("tls1.3", "TLSv1_3")):
        if hasattr(ssl.TLSVersion, attr):
            specs.append((name, getattr(ssl.TLSVersion, attr)))
    for name, ver in specs:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((host, 443), timeout=6) as s:
                with ctx.wrap_socket(s, server_hostname=host):
                    versions[name] = True
        except Exception:
            versions[name] = False
    return versions

def check_cipher_suite(host):
    """Grade the server's TLS cipher suite quality via `openssl s_client`.

    Returns a dict describing weak ciphers, key-exchange type, and whether TLS 1.3
    (which implies modern AEAD ciphers) is offered. Uses the openssl oracle already
    relied upon elsewhere; silently returns None if openssl is absent.
    """
    import shutil, subprocess
    if shutil.which("openssl") is None:
        return None
    out = {"weak_ciphers": [], "forward_secret": None, "tls13": None, "error": None}

    def _probe(args):
        # returns (stdout_text, exit_code)
        try:
            p = subprocess.run(args, input=b"", capture_output=True, timeout=20)
            return p.stdout.decode("utf-8", "replace"), p.returncode
        except Exception as e:
            return "", 1

    def _handshake_ok(probe):
        # A successful handshake negotiates a real cipher: "Cipher is <name>".
        # A failure prints "Cipher is (NONE)" and returns non-zero exit.
        text, code = probe
        if code != 0:
            return False
        m = re.search(r"Cipher is (\S+)", text)
        if not m:
            return False
        return m.group(1) not in ("(NONE)", "(NONE),")

    text, _ = _probe(["openssl", "s_client", "-cipher", "ALL", "-connect", f"{host}:443",
                       "-servername", host])
    if not text:
        out["error"] = "openssl handshake produced no output"
        return out
    # negotiated protocol version
    m = re.search(r"Protocol\s*:\s*(\S+)", text)
    if m:
        out["protocol"] = m.group(1).strip()
    ciphers = []
    for line in text.splitlines():
        l = line.strip()
        if "Cipher is " in l:
            ciphers.append(l.split("Cipher is ", 1)[1].strip())
        elif l.startswith("Cipher:"):
            c = l.split("Cipher:", 1)[1].strip()
            if c and c not in ciphers:
                ciphers.append(c)
    out["negotiated"] = ciphers
    # TLS 1.3 probe (modern AEAD mandatory)
    out["tls13"] = _handshake_ok(_probe(["openssl", "s_client", "-tls1_3", "-connect", f"{host}:443", "-servername", host]))

    # --- confirm which weak cipher GROUPS the server actually still accepts ---
    # Each probe forces openssl to offer only that (weak) family; if the handshake
    # completes with a negotiated cipher, the server genuinely accepts it.
    weak_probes = [
        # Each pinned to TLS 1.2 (or lower) because TLS 1.3 ignores `-cipher` — its
        # cipher suite set is fixed/unconfigurable. Weak ciphers can ONLY exist on
        # TLS ≤1.2, so a bare (unpinned) probe would just re-run a clean TLS 1.3
        # handshake and false-positive on any working site.
        ("RC4", ["-cipher", "RC4", "-tls1_2"]),
        ("3DES", ["-cipher", "3DES", "-tls1_2"]),
        ("DES", ["-cipher", "DES", "-tls1_2"]),
        ("EXPORT", ["-cipher", "EXP", "-tls1_2"]),
        ("NULL (no encryption)", ["-cipher", "NULL", "-tls1_2"]),
        ("MD5 signatures", ["-cipher", "MD5", "-tls1_2"]),
        ("CBC-mode", ["-cipher", "AES128-SHA", "-tls1_2"]),
        ("aNULL", ["-cipher", "aNULL", "-tls1_2"]),
    ]
    for label, cipher_args in weak_probes:
        if _handshake_ok(_probe(["openssl", "s_client", *cipher_args,
                                 "-connect", f"{host}:443", "-servername", host])):
            out["weak_ciphers"].append(label)

    # forward secrecy: TLS 1.3 implies ephemeral key exchange (no static RSA possible),
    # so if TLS 1.3 negotiates we know PFS holds. For TLS 1.2 we look for ECDHE/DHE.
    if out.get("tls13"):
        out["forward_secret"] = True
    else:
        out["forward_secret"] = bool(re.search(r"(?i)(ECDHE|DHE)", text))
    return out

def _fetch_not_challenged(base_https, base_http, tries=3):
    """Fetch the homepage, retrying briefly past an intermittent anti-bot edge.
    Returns (response, was_challenged_at_all). If every attempt lands on the
    challenge interstitial, returns the LAST response (still a challenge page)
    so callers can report the block honestly."""
    seen_challenge = False
    last = None
    for i in range(tries):
        r = http_get(f"{base_https}/") or http_get(f"{base_http}/")
        if r is None:
            return None, seen_challenge
        last = r
        if _challenge_page(r):
            seen_challenge = True
            time.sleep(4.0)
            continue
        return r, seen_challenge
    return last, seen_challenge

def check_headers(host, find):
    r, saw_challenge = _fetch_not_challenged(f"https://{host}", f"http://{host}")
    if r is None:
        return
    if _challenge_page(r):
        add_finding(find, "info", "disclosure", "challenge",
                    "Anti-bot challenge layer — security headers not assessable",
                    host,
                    "Homepage is served behind a JavaScript anti-bot challenge interstitial. "
                    "Header checks were suppressed: headers observed belong to the challenge "
                    "layer, not the application behind it.",
                    "Whitelist the scanner (IP/UA) for the assessment window, or accept that "
                    "header checks require a JS-capable/manual review.")
        return
    h = r.headers
    def has(k): return k.lower() in {x.lower() for x in h}
    missing_core = []
    if not has("Strict-Transport-Security"):
        missing_core.append("HSTS")
    if not has("Content-Security-Policy"):
        missing_core.append("CSP")
    if not (has("X-Frame-Options") or ("content-security-policy" in h and "frame-ancestors" in h.get("Content-Security-Policy", ""))):
        missing_core.append("X-Frame-Options")
    if len(missing_core) == 3:
        # No security-header baseline AT ALL is a high-severity posture gap —
        # one composite finding, not three discounted mediums.
        add_finding(find, "high", "TLS/headers", "headers",
                    "No security-header baseline (HSTS, CSP and clickjacking protection all missing)",
                    host,
                    "None of HSTS, CSP or X-Frame-Options/frame-ancestors present on responses.",
                    "Apply a baseline header policy: HSTS, CSP and X-Frame-Options together.")
    else:
        if "HSTS" in missing_core:
            add_finding(find, "medium", "TLS/headers", "headers",
                        "HTTP Strict Transport Security (HSTS) missing",
                        host, "No Strict-Transport-Security header on response.",
                        "Add HSTS (e.g. 'max-age=31536000; includeSubDomains') once HTTPS is solid.")
        if "CSP" in missing_core:
            add_finding(find, "medium", "TLS/headers", "headers",
                        "Content Security Policy (CSP) missing",
                        host, "No Content-Security-Policy header.",
                        "Add a CSP that allows only the scripts/styles your site uses.")
        if "X-Frame-Options" in missing_core:
            add_finding(find, "medium", "TLS/headers", "headers",
                        "Clickjacking protection missing",
                        host, "No X-Frame-Options and no frame-ancestors CSP directive.",
                        "Add X-Frame-Options: SAMEORIGIN or frame-ancestors 'self'.")
    if not has("X-Content-Type-Options"):
        add_finding(find, "low", "TLS/headers", "headers",
                    "X-Content-Type-Options missing",
                    host, "Header absent (MIME sniffing allowed).",
                    "Add X-Content-Type-Options: nosniff.")
    if not has("Referrer-Policy"):
        add_finding(find, "low", "TLS/headers", "headers",
                    "Referrer-Policy missing",
                    host, "Header absent.",
                    "Add Referrer-Policy: strict-origin-when-cross-origin.")
    if "Server" in h:
        v = h.get("Server", "")
        specific = re.sub(r"[0-9.]+", "x", v)
        if re.search(r"[/ ]\d", v) and "cloudflare" not in v.lower():
            add_finding(find, "medium", "disclosure", "server",
                        "Server header discloses software version",
                        host, f"Server: {v}",
                        "Suppress or genericise the Server header.")
        else:
            add_finding(find, "low", "disclosure", "server",
                        "Server header present", host, f"Server: {v}",
                        "Suppress if practical — every fingerprint helps an attacker.")
    if "X-Powered-By" in h:
        add_finding(find, "low", "disclosure", "server",
                    "X-Powered-By discloses technology stack",
                    host, f"X-Powered-By: {h.get('X-Powered-By')}",
                    "Remove the X-Powered-By header.")
    for disc_hdr, label in (("X-AspNet-Version", "ASP.NET version"), ("X-AspNetMvc-Version", "ASP.NET MVC version"),
                            ("X-Runtime", "app runtime"), ("X-Version", "app version"),
                            ("X-Generator", "generator/stack")):
        if disc_hdr in h:
            add_finding(find, "low", "disclosure", "server",
                        f"{label} disclosed by header",
                        host, f"{disc_hdr}: {h.get(disc_hdr)}",
                        f"Remove the {disc_hdr} header.")
    # cookies
    for c in r.cookies:
        name, is_session = c.name.lower(), any(k in c.name.lower() for k in ("sess", "token", "auth", "wordpress", "login"))
        if c.secure is not True:
            add_finding(find, "medium" if is_session else "low", "TLS/cookies", "cookies",
                        "Cookie without Secure flag", f"{host} ({c.name})",
                        f"Set-Cookie: {c.name} lacks 'Secure'.",
                        "Set the Secure flag on all cookies.")
        if c._rest.get("HttpOnly") is not True:
            add_finding(find, "medium" if is_session else "low", "TLS/cookies", "cookies",
                        "Cookie without HttpOnly flag", f"{host} ({c.name})",
                        f"Set-Cookie: {c.name} lacks 'HttpOnly'.",
                        "Set the HttpOnly flag on all cookies.")
        if is_session and not c._rest.get("samesite"):
            add_finding(find, "low", "TLS/cookies", "cookies",
                        "Session cookie lacks SameSite", f"{host} ({c.name})",
                        "No SameSite attribute on a session cookie.",
                        "Set SameSite=Lax or Strict on session cookies.")
    # mixed content
    if r.text:
        mixed = re.findall(r"""(?:src|href)=["']http://(?!127\.0\.0\.1|localhost)""", r.text[:200000])
        if mixed:
            add_finding(find, "low", "TLS/mixed", "mixed",
                        "Mixed content: page loads resources over plain HTTP",
                        host, f"{len(mixed)} http:// reference(s) on an HTTPS page.",
                        "Load all sub-resources over HTTPS; enable HSTS.")

def check_exposures(host, find):
    base_https, base_http = f"https://{host}", f"http://{host}"
    r0, saw_challenge = _fetch_not_challenged(base_https, base_http)
    if r0 is None:
        return
    # directory listing heuristic on '/'
    if "index of /" in r0.text[:5000].lower():
        add_finding(find, "medium", "exposure", "listing",
                    "Directory listing enabled on site root",
                    host, "Root page contains an auto-generated 'Index of' listing.",
                    "Disable directory auto-indexing in the web server config.")
    # security.txt (positive control)
    st = http_get(f"{base_https}/.well-known/security.txt")
    if st is None or st.status_code != 200:
        add_finding(find, "info", "disclosure", "securitytxt",
                    "No security.txt", host,
                    "No /.well-known/security.txt (or not reachable over HTTPS).",
                    "Publish security.txt with a security contact — researchers then report to you first.")
    # uniform-body guard: a challenge wall / soft-404 catch-all serves the SAME page
    # for every path. If a probe returns the root body (after nonce normalization),
    # it is NOT a real file — skip it. This prevents the false-critical storm that
    # hit every path behind a JS anti-bot challenge (each ~12KB → '>400 bytes' = critical).
    root_sig = hashlib.sha256(_normalize_body(r0.content)).hexdigest()
    if _challenge_page(r0):
        add_finding(find, "info", "disclosure", "challenge",
                    "Anti-bot challenge layer — exposure probes inconclusive",
                    host,
                    "Every path is served by a JavaScript anti-bot challenge interstitial, "
                    "so exposed-file probes return the same catch-all page. File-exposure "
                    "findings were suppressed for this scan.",
                    "Whitelist the scanner for the assessment window, or review the web-root "
                    "contents directly with the host.")
    uniform = 0
    for path in EXPOSURE_PATHS:
        time.sleep(DELAY)
        r = http_get(f"{base_https}{path}") or http_get(f"{base_http}{path}")
        if r is None or r.status_code != 200:
            continue
        if _challenge_page(r):
            # probe hit the anti-bot interstitial — not the application
            uniform += 1
            continue
        if hashlib.sha256(_normalize_body(r.content, strip_path=path)).hexdigest() == root_sig:
            uniform += 1
            continue
        body_head = (r.text or "")[:300]
        looks_real = not any(marker in body_head.lower() for marker in
                             ("<html", "<!doctype", "not found", "404", "page not found"))
        if path in ("/.git/config", "/.env", "/.aws/credentials", "/config.php",
                    "/wp-config.php", "/wp-config.php.bak", "/wp-config.php.save",
                    "/backup.sql", "/backup.zip", "/backup.tar.gz", "/db.sql"):
            # NOTE: body must DIFFER from the root catch-all (guard above) AND look
            # like a real file dump — a 12KB HTML page no longer counts as a leak.
            if looks_real and len(r.content) > 40:
                add_finding(find, "critical", "exposure", "secrets",
                            f"Exposed sensitive file: {path}",
                            f"{host}{path}",
                            f"HTTP 200, {len(r.content)} bytes returned.",
                            "Remove the file from the web root immediately and rotate any credentials in it.")
            else:
                add_finding(find, "high", "exposure", "secrets",
                            f"Path returns 200: {path}",
                            f"{host}{path}",
                            f"HTTP 200 ({len(r.content)} bytes) — verify contents.",
                            "Confirm whether real data is exposed and remove it.")
        elif path in ("/phpinfo.php", "/server-status", "/server-info"):
            add_finding(find, "high", "disclosure", "server",
                        f"Server information page exposed: {path}",
                        f"{host}{path}", "HTTP 200.",
                        "Disable these pages in production.")
        elif path == "/.htaccess":
            add_finding(find, "medium", "exposure", "secrets",
                        ".htaccess downloadable", f"{host}{path}",
                        "HTTP 200.", "Block access to dot-files at the server level.")
        elif path in ("/web.config", "/crossdomain.xml", "/.DS_Store"):
            add_finding(find, "low", "exposure", "secrets",
                        f"Config/system file reachable: {path}",
                        f"{host}{path}", "HTTP 200.",
                        "Block access to dot-files and config files.")
    if uniform >= 5 and not _challenge_page(r0):
        add_finding(find, "info", "exposure", "catchall",
                    "Uniform catch-all responses on probe paths",
                    host,
                    f"{uniform}/{len(EXPOSURE_PATHS)} exposure probes returned the identical "
                    "root page — a soft-404 catch-all (e.g. SPA fallback). File-exposure "
                    "checks are inconclusive.",
                    "Serve real 404s for missing paths and review web-root contents directly.")
    # software fingerprinting on the homepage
    body = r0.text or ""
    m = re.search(r"jquery[^\"']*?(\d+\.\d+\.\d+)", body, re.I)
    if m:
        ver = m.group(1)
        add_finding(find, "medium" if ver < "3.5.0" else "info", "software", "versions",
                    f"jQuery {ver} detected",
                    host, f"Script reference to jQuery {ver}.",
                    "Upgrade to a current supported version." if ver < "3.5.0" else "Keep updated.")
    mg = re.search(r'<meta name="generator" content="([^"]+)"', body, re.I)
    if mg:
        add_finding(find, "low", "software", "versions",
                    "CMS generator meta discloses version",
                    host, f"Generator: {mg.group(1)}",
                    "Remove the generator meta tag.")

def check_email(host, find):
    domain = host
    # Email-auth records (SPF/DMARC/DKIM) live on the registrable apex, not the
    # www hostname — looking them up under www.* yields false "missing" findings.
    if domain.lower().startswith("www."):
        domain = domain[4:]
    if not HAS_DNS:
        add_finding(find, "info", "email", "dns", "DNS checks skipped (dnspython unavailable)",
                    domain, "", "")
        return
    def txt(name):
        try:
            ans = dns.resolver.resolve(name, "TXT", lifetime=6)
            return "".join(str(r) for r in ans)
        except Exception:
            return None
    spf = txt(domain)
    if spf is None:
        add_finding(find, "high", "email", "spoofing",
                    "SPF record missing — your domain can be spoofed in email",
                    domain, "No TXT SPF record found.",
                    "Publish an SPF record listing only mail senders you use.")
    dmarc = txt(f"_dmarc.{domain}")
    if dmarc is None:
        add_finding(find, "high", "email", "spoofing",
                    "DMARC missing — email impersonation undefended",
                    domain, "No TXT record at _dmarc.",
                    "Publish DMARC (start p=none, move to quarantine/reject).")
    elif "p=none" in dmarc.lower():
        add_finding(find, "low", "email", "spoofing",
                    "DMARC policy is p=none (monitoring only)",
                    domain, f"DMARC: {dmarc[:120]}",
                    "Tighten DMARC to p=quarantine or p=reject once legitimate mail passes.")
    dkim_found = False
    for sel in ("default", "google", "selector1", "selector2", "s1", "mail", "dkim"):
        if txt(f"{sel}._domainkey.{domain}"):
            dkim_found = True
            break
    if not dkim_found:
        add_finding(find, "low", "email", "spoofing",
                    "No DKIM signing detected on common selectors",
                    domain, "No TXT at common DKIM selectors.",
                    "Enable DKIM signing in your mail provider and publish the record.")

def check_subdomains(host, find, deep=False):
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{host}&output=json",
                         headers={"User-Agent": UA}, timeout=25)
        if r.status_code != 200:
            raise ValueError("non-200")
        certs = r.json()
    except Exception:
        return  # passive best-effort; no finding if the service is unreachable
    names, seen = [], set()
    for c in certs:
        for nv in c.get("name_value", "").split("\n"):
            nv = nv.strip().lower().lstrip("*.")
            # MUST be a proper hostname AND an actual subdomain (label boundary):
            # "foo.example.com" yes · "notexample.com" no · "user@example.com" no
            # (crt.sh also returns S/MIME email cert names and sibling domains).
            if nv not in seen and " " not in nv and "@" not in nv \
                    and re.match(r"^[a-z0-9.-]+$", nv) \
                    and (nv == host or nv.endswith("." + host)):
                seen.add(nv)
                names.append(nv)
    names.sort()
    if not names:
        return
    # spot-check discovered subdomains for HTTP-only exposure (cap 8, polite)
    http_only = []
    for n in names[:8]:
        time.sleep(DELAY)
        rh = http_get(f"https://{n}/")
        if rh is None:
            rh = http_get(f"http://{n}/")
            if rh is not None:
                http_only.append(n)
    if http_only:
        add_finding(find, "medium", "exposure", "subdomains",
                    "Subdomain(s) reachable without HTTPS",
                    host, f"Discovered via certificate transparency: {', '.join(http_only[:5])}",
                    "Put HTTPS on every subdomain or retire the ones you don't use.")
    if len(names) > 25:
        add_finding(find, "info", "exposure", "subdomains",
                    "Large public subdomain footprint",
                    host, f"{len(names)} names visible in certificate transparency.",
                    "Retire unused subdomains — every live host is attack surface.")
    add_finding(find, "info", "exposure", "subdomains",
                "Subdomain discovery (certificate transparency)",
                host, f"{len(names)} name(s): {', '.join(names[:12])}{'…' if len(names)>12 else ''}",
                "Review these hosts; anything unused should be taken offline.")
    # Deep pass: when the consent explicitly authorizes "include_subdomains",
    # run the full passive check suite on each discovered subdomain (cap 12, polite).
    if deep:
        for n in names[:12]:
            if n == host:
                continue
            time.sleep(DELAY)
            reach = check_reachability(n)
            if reach["primary"] is None:
                add_finding(find, "info", "subdomain", "deep",
                            f"Subdomain {n} unreachable",
                            n, "Discovered in certificate transparency; no HTTP/HTTPS response.",
                            "Confirm whether this host is still in use; retire if not.")
                continue
            if reach["https_ok"]:
                cert = fetch_cert(n)
                if cert.get("present"):
                    if cert.get("expired"):
                        add_finding(find, "high", "TLS", "cert",
                                    f"Subdomain {n} certificate EXPIRED",
                                    n, f"Not after: {cert['not_after']}",
                                    "Renew immediately.")
                    elif cert.get("days_left", 0) <= 14:
                        add_finding(find, "high", "TLS", "cert",
                                    f"Subdomain {n} certificate expires in {cert['days_left']} day(s)",
                                    n, f"Not after: {cert['not_after']}",
                                    "Renew now; enable auto-renewal.")
                tls_versions = check_tls_versions(n)
                for v, ok in tls_versions.items():
                    if ok and v in ("tls1.0", "tls1.1"):
                        add_finding(find, "medium", "TLS", "tlsver",
                                    f"Subdomain {n} accepts legacy {v.upper()}",
                                    n, f"{v.upper()} handshake succeeded.",
                                    "Disable TLS 1.0/1.1.")
            check_headers(n, find)

def check_open_redirect(host, find):
    """Open-redirect probe — non-destructive, GET-only, benign destination.

    An open redirect lets an attacker bounce a victim off the client's own domain
    to a hostile one (phishing) while the victim believes they're still on the
    client's site. We probe common redirect parameters with the IANA-reserved
    test destination https://example.com/ — never a malicious-looking URL, never
    anything that could actually exfiltrate. A 3xx (or JS/meta refresh) to an
    EXTERNAL domain is a real finding.
    """
    base_https, base_http = f"https://{host}", f"http://{host}"
    r0 = http_get(f"{base_https}/") or http_get(f"{base_http}/")
    if r0 is None:
        return
    from urllib.parse import urlparse as _up
    host_root = host.split(".")[-2:] if host.count(".") >= 1 else [host]
    host_root = ".".join(host_root)
    params = ["url", "returnUrl", "returnTo", "return", "redirect", "redirect_uri",
              "next", "continue", "dest", "destination", "r", "u", "target", "go",
              "link", "out", "redirect_to", "return_url", "callback", "cb", "forward"]
    external_targets = []
    for p in params:
        time.sleep(DELAY)
        probe_url = f"{base_https}/?{p}=https%3A%2F%2Fexample.com%2F"
        r = http_get(probe_url, allow_redirects=False) or http_get(f"{base_http}/?{p}=https%3A%2F%2Fexample.com%2F", allow_redirects=False)
        if r is None:
            continue
        loc = (r.headers.get("Location") or "").strip()
        if r.status_code in (301, 302, 303, 307, 308) and loc:
            try:
                target_domain = _up(loc).netloc.lower()
            except Exception:
                target_domain = ""
            # external = not our host, and looks like a real domain
            if target_domain and not target_domain.endswith(host_root) and "." in target_domain:
                external_targets.append(f"{p} → {loc[:80]}")
        elif r.status_code == 200 and r.text:
            # JS/meta-refresh redirects (less common, still real)
            m = re.search(r'(?:location\.href|window\.location|location\.replace)\s*=\s*["\'](https?://[^"\']+example\.com[^"\']*)["\']', r.text[:100000], re.I)
            if m:
                external_targets.append(f"{p} → {m.group(1)[:80]}")
    if external_targets:
        add_finding(find, "medium", "exposure", "redirect",
                    "Open redirect detected (user can be bounced to an external site)",
                    host,
                    "Confirmed on: " + "; ".join(sorted(set(external_targets))[:4]),
                    "Validate/whitelist redirect destinations server-side, or remove the redirect handler.")

def check_privacy_compliance(host, find):
    """Privacy-policy / legal-presence checks — scan-able signals, NOT legal advice.
    These surface the compliance surface an SMB is exposed on after a breach."""
    base_https, base_http = f"https://{host}", f"http://{host}"
    r, saw_challenge = _fetch_not_challenged(base_https, base_http)
    if r is None:
        return
    if _challenge_page(r):
        add_finding(find, "info", "compliance", "challenge",
                    "Anti-bot challenge layer — compliance pages not assessable",
                    host,
                    "Privacy/terms pages could not be checked: every path is served by a "
                    "JavaScript anti-bot challenge interstitial.",
                    "Whitelist the scanner for the assessment window, or review the policy "
                    "pages manually in a browser.")
        return
    body = r.text or ""
    # 1. privacy-linked pages discovery (common paths)
    pp_paths = ["/privacy", "/privacy-policy", "/privacy.html", "/privacy-policy.html",
                "/policies/privacy", "/legal/privacy"]
    found = None
    for path in pp_paths:
        rr = http_get(f"{base_https}{path}") or http_get(f"{base_http}{path}")
        if rr is not None and rr.status_code == 200 and len(rr.text) > 40:
            found = path
            break
    if found:
        # page exists — light content signals
        pp = http_get(f"{base_https}{found}") or http_get(f"{base_http}{found}")
        text = (pp.text if pp else "").lower()
        signals = {}
        if found and pp is not None:
            signals["mentions_notifiable"] = "notifiable data breach" in text or "ndb" in text
            signals["mentions_oaic"] = "oaic" in text or "information commissioner" in text
            signals["mentions_personal_info"] = "personal information" in text
            signals["mentions_rights"] = "access" in text and "correction" in text
        add_finding(find, "info", "compliance", "privacy",
                    "Privacy policy present",
                    f"{host}{found}",
                    "Policy page found. Content coverage reviewed at a signal level "
                    f"(NDB: {'yes' if signals.get('mentions_notifiable') else 'no'}, "
                    f"OAIC: {'yes' if signals.get('mentions_oaic') else 'no'}).",
                    "Keep the policy current and aligned with the data you actually collect.")
        if not signals.get("mentions_personal_info"):
            add_finding(find, "medium", "compliance", "privacy",
                        "Privacy policy found but does not reference 'personal information'",
                        f"{host}{found}",
                        "Policy page does not clearly describe the personal information it handles.",
                        "Ensure the policy names the types of personal information collected.")
        if not signals.get("mentions_notifiable"):
            add_finding(find, "low", "compliance", "privacy",
                        "Privacy policy does not mention breach notification (NDB scheme)",
                        f"{host}{found}",
                        "No reference to the Notifiable Data Breaches scheme.",
                        "Add an NDB/breach-notification section if you handle customer data.")
        else:
            add_finding(find, "info", "compliance", "privacy",
                        "Policy references the NDB scheme", f"{host}{found}",
                        "Policy mentions the Notifiable Data Breaches scheme.",
                        "Confirm the contact/process described is kept current.")
    else:
        add_finding(find, "high", "compliance", "privacy",
                    "No privacy policy found on the site",
                    host,
                    "No page found at common privacy-policy paths.",
                    "Publish one — if you collect any personal information you likely need a "
                    "privacy policy, and a missing or deficient one is its own penalty tier (s 13K).")
    # 2. terms / terms-of-trade
    t_found = None
    for path in ["/terms", "/terms-and-conditions", "/terms.html", "/terms-of-trade",
                 "/conditions", "/legal/terms"]:
        rr = http_get(f"{base_https}{path}") or http_get(f"{base_http}{path}")
        if rr is not None and rr.status_code == 200 and len(rr.text) > 40:
            t_found = path
            break
    if t_found:
        add_finding(find, "info", "compliance", "terms",
                    "Terms / terms-of-trade present", f"{host}{t_found}",
                    "Terms page found.", "Keep terms aligned with your privacy policy and actual services.")
    else:
        add_finding(find, "low", "compliance", "terms",
                    "No terms-and-conditions page found",
                    host, "No page found at common terms paths.",
                    "Review whether your business needs published terms; they commonly pair "
                    "with a privacy policy.")
    # 3. child/consent / security.txt overlap already covered elsewhere
    return


def check_breaches(host, find):
    try:
        r = requests.get(f"https://haveibeenpwned.com/api/v3/breacheddomain/{host}",
                         headers={"User-Agent": "SentinelID-Assessment"}, timeout=15)
    except Exception:
        return
    if r.status_code == 404:
        return  # none
    if r.status_code == 429:
        add_finding(find, "info", "breaches", "hibp",
                    "Breach check rate-limited (retry later)", host, "HIBP returned 429.", "")
        return
    if r.status_code != 200:
        return
    try:
        breaches = r.json()
    except Exception:
        return
    top = breaches[:3]
    desc = "; ".join(f"{b.get('Name')} ({b.get('BreachDate','?')})" for b in top)
    add_finding(find, "high", "breaches", "hibp",
                f"Domain appears in {len(breaches)} known breach(es)",
                host, f"e.g. {desc}{'…' if len(breaches)>3 else ''}",
                "Reset any breached credentials, enable MFA everywhere, and check what data was exposed.")


# ----------------------------------------------------------------- lookalike / phishing-impersonation
LOOKALIKE_SUFFIXES = [".com", ".net", ".org", ".au", ".com.au", ".co", ".io", ".xyz", ".info", ".biz"]
LOOKALIKE_TRANSFORMS = [("", "s"), ("", "e"), ("", "er"), ("", "ing")]  # plural/typo/verb-extension probes
HOMOGLYPHS = {
    "a": "а", "c": "с", "e": "е", "i": "і", "o": "о", "p": "р", "s": "ѕ", "x": "х", "y": "у",
}  # Cyrillic / homoglyph lookalikes (IDN-spoofing vector)

def _strip_apex(host):
    """Return the registrable domain minus TLD (works for .com.au style two-part TLDs)."""
    h = host.lower().lstrip("www.")
    parts = h.split(".")
    if len(parts) >= 3 and parts[-2] in ("com", "net", "org", "co", "gov", "edu", "id", "asn"):
        return parts[-3]  # e.g. example from example.com.au
    return parts[-2] if len(parts) >= 2 else h


def check_lookalike_domains(host, find):
    """Detect registered lookalike/typosquatting domains that could be used to
    phish against this business. External, non-destructive: DNS A-record lookups
    of common misspellings + TLD swaps + IDN-homoglyph variants. A live A record
    (even parked) is the signal — we do NOT visit or interact with these hosts."""
    if not HAS_DNS:
        return
    apex = _strip_apex(host)
    base_domain = ".".join(host.lower().lstrip("www.").split(".")[-2:])  # example.com.au or example.com

    def resolves(name):
        try:
            dns.resolver.resolve(name, "A", lifetime=4)
            return True
        except Exception:
            return False

    hits = []
    # 1. TLD swaps (example.com → example.net/org/au/net.au/.co/io/xyz/info/biz)
    tld_root = host.lower().lstrip("www.")
    for suf in LOOKALIKE_SUFFIXES:
        candidate = apex + suf
        if candidate == tld_root or candidate.endswith("." + tld_root.rsplit(".", 1)[-1]) and candidate in (apex + "." + tld_root.rsplit(".", 1)[-1],):
            continue
        if candidate == tld_root:
            continue
        if resolves(candidate) and candidate != tld_root:
            hits.append(candidate)

    # 2. singular/plural/typo transforms on the apex (example → examples, examplee)
    for a, b in LOOKALIKE_TRANSFORMS:
        cand = apex + b + "." + ".".join(tld_root.split(".")[1:]) if "." in tld_root else apex + b + ".com"
        if cand != tld_root and resolves(cand):
            hits.append(cand)

    # 3. IDN homoglyph (single-character swap to a Cyrillic lookalike)
    swapped = "".join(HOMOGLYPHS.get(ch, ch) for ch in apex)
    if swapped != apex:
        cand = swapped + "." + ".".join(tld_root.split(".")[1:])
        if cand != tld_root and resolves(cand):
            hits.append(cand + "  [IDN homoglyph — potential phishing domain]")

    hits = sorted(set(hits))
    if hits:
        add_finding(find, "medium", "phishing", "lookalike",
                    f"{len(hits)} lookalike domain(s) registered that could impersonate you",
                    host,
                    "Registered lookalikes: " + ", ".join(hits[:8]) + ("…" if len(hits) > 8 else ""),
                    "Monitor lookalike registrations; if one is actively phish-serving, "
                    "report the domain to its registrar and consider defensive registration.")
    else:
        # positive control signal — nothing registered. Only note when the check ran cleanly.
        add_finding(find, "info", "phishing", "lookalike",
                    "No lookalike/typosquatting domains detected",
                    host,
                    "Common misspellings, TLD swaps and IDN-homoglyph variants all resolve to nothing.",
                    "Re-check periodically; attackers register lookalikes opportunistically around incidents.")


# ----------------------------------------------------------------- blacklist / reputation
DNSBL_ZONES = ["zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "xbl.spamhaus.org"]

def check_blacklist(host, find):
    """Check whether the domain's mail-sending IPs / host are on public spam/abuse
    blocklists. Uses DNS-based blocklists (DNSBL) — non-intrusive, passive."""
    if not HAS_DNS:
        return
    # resolve the host's A record, then query it in reverse against DNSBL zones
    try:
        answers = dns.resolver.resolve(host, "A", lifetime=5)
        ip = None
        for a in answers:
            ip = a.to_text()
            break
    except Exception:
        return
    if not ip:
        return
    listed = []
    rev = ".".join(reversed(ip.split(".")))
    for zone in DNSBL_ZONES:
        try:
            dns.resolver.resolve(f"{rev}.{zone}", "A", lifetime=5)
            listed.append(zone.split(".")[0])
        except Exception:
            continue
    if listed:
        add_finding(find, "medium", "reputation", "blacklist",
                    "Mail/abuse blacklist listing detected",
                    host,
                    "Listed on: " + ", ".join(listed) + f" (IP {ip}).",
                    "Delist: fix the underlying abuse (spam, malware), then request delisting "
                    "from each list; blacklisting damages email deliverability.")
    # note: a clean result is not a finding (no noise); absence of listing is the default healthy state.


# ----------------------------------------------------------------- scoring
def compute_score(findings):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    fam_counts = {}
    deductions = 0
    for f in findings:
        sev = f["severity"]
        if sev == "medium" and f["family"] in FAMILY_CAP:
            fam_counts[f["family"]] = fam_counts.get(f["family"], 0) + 1
            if fam_counts[f["family"]] > FAMILY_CAP[f["family"]]:
                continue
        counts[sev] += 1
        deductions += WEIGHT[sev]
    score = max(0, 100 - deductions)
    caps = []
    if counts["critical"] > 0:
        caps.append(("critical", 39))
    if counts["high"] > 0:
        caps.append(("high", 69))
    final = score
    for _, cap in caps:
        final = min(final, cap)
    capped = final != score
    band = next(b for lo, hi, b in BANDS if lo <= final <= hi)
    rows = []
    for s, n in counts.items():
        if n:
            rows.append({"severity": s.upper(), "count": n,
                         "weight": f"−{WEIGHT[s]} each",
                         "subtotal": f"−{n * WEIGHT[s]}"})
    rows.append({"severity": "TOTAL", "count": sum(counts.values()), "weight": "",
                 "subtotal": f"{final} / 100"})
    return {"value": final, "band": band, "deductions": rows, "counts": counts,
            "arith": 100 - deductions, "caps": caps, "capped": capped}

# ----------------------------------------------------------------- orchestration
def scan_target(consent):
    client = consent["client_name"]
    results = []
    details = {}
    for domain in consent["scope"]:
        host = domain.replace("https://", "").replace("http://", "").split("/")[0].lower()
        details[host] = {}
        time.sleep(DELAY)
        details[host]["reachability"] = check_reachability(host)
        reach = details[host]["reachability"]
        if reach["primary"] is None:
            reason = classify_https_failure(host)
            if reason:
                add_finding(results, "critical", "TLS", "https",
                            f"HTTPS unreachable — {reason}", host,
                            "Connection verified against the server directly.",
                            "Upgrade the server to TLS 1.2+ with a valid, modern certificate chain.")
            elif reach.get("tls_reachable"):
                add_finding(results, "medium", "reachability", "throttled",
                            "Site is up but refused/stalled HTTP assessment",
                            host,
                            "TLS negotiates correctly but HTTP requests were refused "
                            "or stalled — typical of rate-limiting or an anti-bot edge "
                            "responding to repeated scans.",
                            "Re-scan after a cool-down; if the site blocks automated "
                            "assessment, whitelist the scanner for the assessment window.")
            else:
                add_finding(results, "critical", "reachability", "unreachable",
                            "Target unreachable", host, "Neither HTTP nor HTTPS responded.",
                            "Confirm the domain resolves and the site is up.")
            continue
        if reach["primary"] == "http":
            if not reach["redirects_to_https"]:
                add_finding(results, "critical", "TLS", "https",
                            "Site served over plain HTTP with no HTTPS redirect",
                            host, "HTTP reachable; HTTPS not. Credentials and traffic in cleartext.",
                            "Enable TLS everywhere and 301-redirect all HTTP to HTTPS.")
            else:
                add_finding(results, "high", "TLS", "https",
                            "HTTPS not directly reachable (HTTP redirects only)",
                            host, "Direct HTTPS connection failed.",
                            "Ensure the server terminates TLS directly.")
        if reach["https_ok"]:
            details[host]["cert"] = fetch_cert(host)
            cert = details[host]["cert"]
            if cert.get("present"):
                if cert.get("expired"):
                    add_finding(results, "critical", "TLS", "cert",
                                "TLS certificate has EXPIRED", host,
                                f"Not after: {cert['not_after']}",
                                "Renew immediately and enable auto-renewal.")
                elif cert.get("not_yet_valid"):
                    add_finding(results, "high", "TLS", "cert",
                                "TLS certificate not yet valid", host,
                                f"Not before: {cert['not_before']}",
                                "Fix the clock or install the correct certificate.")
                elif cert.get("days_left", 0) <= 14:
                    add_finding(results, "high", "TLS", "cert",
                                f"TLS certificate expires in {cert['days_left']} day(s)",
                                host, f"Not after: {cert['not_after']}",
                                "Renew now; enable auto-renewal.")
                if cert.get("chain_valid") is False and not (cert.get("expired") or cert.get("not_yet_valid")):
                    add_finding(results, "high", "TLS", "cert",
                                "Certificate chain validation failed",
                                host, cert.get("chain_error", "Verification failed."),
                                "Fix the chain (missing intermediate or untrusted issuer).")
            details[host]["tls_versions"] = check_tls_versions(host)
            for v, ok in details[host]["tls_versions"].items():
                if ok and v in ("tls1.0", "tls1.1"):
                    add_finding(results, "medium", "TLS", "tlsver",
                                f"Server accepts legacy {v.upper()}",
                                host, f"{v.upper()} handshake succeeded.",
                                "Disable TLS 1.0/1.1 and require TLS 1.2+.")
            # --- cipher-suite / TLS-quality grading ---
            details[host]["cipher_suite"] = check_cipher_suite(host)
            cs = details[host]["cipher_suite"]
            if cs and not cs.get("error"):
                # weak ciphers = downgrade risk → medium/high depending on severity.
                # "CBC-mode" is only a legacy TLS 1.2 fallback (not broken), so it's
                # an info nudge — never lump it with genuinely-broken suites.
                weak = cs.get("weak_ciphers", [])
                broken = [w for w in weak if w != "CBC-mode"]
                if broken:
                    critical_weak = [w for w in broken if any(k in w for k in ("EXPORT", "NULL", "DES", "RC4", "3DES"))]
                    sev = "high" if critical_weak else "medium"
                    add_finding(results, sev, "TLS", "cipher",
                                "Server offers weak/legacy cipher suites (downgrade risk)",
                                host,
                                "Detected: " + ", ".join(sorted(weak)) + ".",
                                "Disable weak cipher suites (RC4, 3DES, DES, CBC) and require TLS 1.2+ AEAD ciphers (AES-GCM/ChaCha20).")
                if "CBC-mode" in weak:
                    add_finding(results, "info", "TLS", "cipher",
                                "Legacy TLS 1.2 CBC cipher still offered",
                                host, "AES-CBC fallback present (not broken, but modernisable).",
                                "Prefer TLS 1.3 / AES-GCM; retire CBC once no legacy clients remain.")
                # forward secrecy
                if cs.get("forward_secret") is False:
                    add_finding(results, "medium", "TLS", "cipher",
                                "No forward-secrecy cipher offered",
                                host, "No ECDHE/DHE key exchange detected.",
                                "Enable ECDHE/DHE key exchange so session keys are not recoverable from a leaked server key.")
                # TLS 1.3 absence = low/informational ("suggest modernisation")
                if cs.get("tls13") is False:
                    add_finding(results, "low", "TLS", "tlsver",
                                "TLS 1.3 not supported",
                                host, "Server did not negotiate TLS 1.3.",
                                "Enable TLS 1.3 — it removes legacy cipher fallback and improves performance.")
            check_headers(host, results)
            check_exposures(host, results)
            check_open_redirect(host, results)
        check_email(host, results)
        check_subdomains(host, results, deep=bool(consent.get("include_subdomains")))
        check_breaches(host, results)
        check_privacy_compliance(host, results)
        check_lookalike_domains(host, results)
        check_blacklist(host, results)
    score = compute_score(results)
    return {
        "client": client,
        "targets": details,
        "findings": results,
        "score": score,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }

# ----------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description="SentinelID authorization-only assessment scanner")
    ap.add_argument("--consent", help="path to consent JSON (see consent.sample.json)")
    ap.add_argument("--out", default="results", help="output directory")
    ap.add_argument("--demo", action="store_true", help="scan built-in safe fixtures")
    args = ap.parse_args()

    if args.demo:
        for t in DEMO_TARGETS:
            consent = {"client_name": t["client_name"], "scope": t["scope"],
                       "authorization": "DEMO — designated public test fixture",
                       "demo": True}
            run_and_save(consent, args.out)
        return 0

    if not args.consent:
        ap.error("a --consent file is required (authorization-only tool)")
    consent = json.loads(Path(args.consent).read_text(encoding="utf-8"))
    if not consent.get("scope"):
        ap.error("consent file must list at least one domain in 'scope'")
    if not consent.get("authorization"):
        ap.error("consent file must record the written authorization")
    run_and_save(consent, args.out)
    return 0

def run_and_save(consent, out_dir):
    slug = re.sub(r"[^a-z0-9]+", "-", consent["client_name"].lower()).strip("-")[:40]
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    d = Path(out_dir) / slug / stamp
    d.mkdir(parents=True, exist_ok=True)
    print(f"[*] Scanning {consent['scope']} for {consent['client_name']} (authorization: {consent.get('authorization','?')[:60]}...)")
    data = scan_target(consent)
    (d / "scan.json").write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    print(f"[*] Findings: {data['score']['counts']}")
    print(f"[*] Score: {data['score']['value']}/100 — {data['score']['band']}")
    try:
        from report import render_report
        html = render_report(data)
        (d / "report.html").write_text(html, encoding="utf-8")
        print(f"[*] Report: {d / 'report.html'}")
    except Exception as e:
        print(f"[!] report generation failed: {e}")
    return d

if __name__ == "__main__":
    sys.exit(main())
