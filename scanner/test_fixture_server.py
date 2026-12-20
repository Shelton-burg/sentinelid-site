"""Local test fixture for the SentinelID open-redirect probe (dev only).
GET /?url=<target> on the VULNERABLE app 302-redirects to the target (positive control).
GET / (the SAFE app) ignores the param and 200s (negative control).
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys

class V(BaseHTTPRequestHandler):
    def do_GET(self):
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(self.path).query)
        target = q.get("url", [None])[0]
        if target:
            self.send_response(302)
            self.send_header("Location", target)
        else:
            self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *a):
        pass

class S(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"<html>safe page</html>")
    def log_message(self, *a):
        pass

kind = sys.argv[2] if len(sys.argv) > 2 else "vuln"
port = int(sys.argv[1])
HTTPServer(("127.0.0.1", port), V if kind == "vuln" else S).serve_forever()
