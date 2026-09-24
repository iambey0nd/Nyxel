"""
'Patched' counterpart to vuln_app.py — same endpoints, safe implementations.
Used only to verify remediation_validator.py's Fixed classification path
actually detects a real fix rather than always reporting Still Vulnerable.
"""
import threading
import http.server
import socketserver
import secrets
import hashlib
import json as _json
from urllib.parse import urlparse, parse_qs
import html as html_lib

ALLOWED_REDIRECT_HOSTS = {"127.0.0.1"}

_SESSION_LOCK = threading.Lock()
_VALID_SESSIONS = set()

# Simple process-wide counter simulating a rate limiter: the 21st+ request
# in this app's lifetime gets 429. Good enough for a test fixture (a fresh
# instance is started per test) -- not meant to model real per-client
# rate-limiting semantics.
_request_count_lock = threading.Lock()
_request_count = {"n": 0}


class FixedHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, headers=None):
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/search":
            q = qs.get("q", [""])[0]
            self._send(200, f"<html><body>Search results for: {html_lib.escape(q)}</body></html>")
            return

        if path == "/item":
            item_id = qs.get("id", [""])[0]
            # Parameterized-query style handling: quotes are just data now.
            self._send(200, f"<html><body>Item #{html_lib.escape(item_id)}: a perfectly normal item.</body></html>")
            return

        if path == "/redirect":
            target = qs.get("url", [""])[0]
            host = urlparse(target).hostname
            if host in ALLOWED_REDIRECT_HOSTS:
                self._send(302, "", headers={"Location": target})
            else:
                self._send(400, "<html><body>Redirect target not allowed.</body></html>")
            return

        if path == "/dict/login":
            error_html = ""
            if qs.get("error"):
                error_html = '<p class="login-error">Invalid password.</p>'
            self._send(200, f"""
                <html><body>
                {error_html}
                <form method="POST" action="/dict/login">
                    <input type="text" name="username" id="username">
                    <input type="password" name="password" id="password">
                    <button type="submit">Log In</button>
                </form>
                </body></html>
            """)
            return

        if path == "/dict/dashboard":
            self._send(200, "<html><body>Welcome to your dashboard.</body></html>")
            return

        if path == "/bot/page":
            # A basic (imperfect, deliberately not bulletproof) bot defense:
            # block requests whose User-Agent plainly self-identifies as a
            # non-browser HTTP client or a headless/scriptable browser.
            # Anything forging a real browser's User-Agent (Selenium with a
            # normal Chrome UA, "disguised" full-header bots, stealth
            # Playwright, etc) still gets through -- matching the honest
            # limits of UA-string filtering as a bot-detection technique,
            # which is the point: this fixture should show partial, not
            # perfect, detection.
            ua = self.headers.get("User-Agent", "").lower()
            bot_signatures = (
                "python-requests", "curl/", "scrapy", "python-httpx",
                "headlesschrome", "phantomjs",
            )
            if any(sig in ua for sig in bot_signatures):
                self._send(403, "<html><body>Access denied.</body></html>")
                return
            self._send(200, "<html><body>Welcome to the site.</body></html>")
            return

        if path == "/session/login":
            token = secrets.token_hex(8)
            with _SESSION_LOCK:
                _VALID_SESSIONS.add(token)
            self._send(200, "<html><body>Session page</body></html>",
                       headers={"Set-Cookie": f"session2={token}; Path=/"})
            return

        if path == "/session/protected":
            cookie = self.headers.get("Cookie", "")
            token = None
            for part in cookie.split(";"):
                if part.strip().startswith("session2="):
                    token = part.strip().split("=", 1)[1]
            if token and token in _VALID_SESSIONS:
                self._send(200, "<html><body>Protected resource content.</body></html>")
            else:
                self._send(401, "<html><body>Unauthorized.</body></html>")
            return

        if path == "/session/logout":
            cookie = self.headers.get("Cookie", "")
            token = None
            for part in cookie.split(";"):
                if part.strip().startswith("session2="):
                    token = part.strip().split("=", 1)[1]
            if token:
                with _SESSION_LOCK:
                    _VALID_SESSIONS.discard(token)
            self._send(200, "<html><body>Logged out.</body></html>")
            return

        if path == "/api/data":
            with _request_count_lock:
                _request_count["n"] += 1
                n = _request_count["n"]
            if n > 20:
                self._send(429, '{"error": "rate limited"}',
                           headers={"Content-Type": "application/json", "Retry-After": "1"})
            else:
                self._send(200, '{"status": "ok"}', headers={"Content-Type": "application/json"})
            return

        if path == "/account":
            self._send(403, "<html><body>Forbidden — you may only view your own account.</body></html>")
            return

        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8") if length else ""

        if parsed.path == "/dict/login":
            # Patched: the account's real password is a long, random string
            # that does not appear anywhere in modules/passwords.txt (a
            # 9,999-entry common-password wordlist), so a dictionary attack
            # against this account should exhaust its attempts with zero
            # successes.
            form = parse_qs(raw_body)
            user = form.get("username", [""])[0]
            pwd = form.get("password", [""])[0]
            if user == "admin" and pwd == "Xk9#mQ2vLp!7ZtRw4":
                self._send(302, "", headers={"Location": "/dict/dashboard"})
            else:
                self._send(302, "", headers={"Location": "/dict/login?error=1"})
            return

        if parsed.path == "/fairness/login":
            form = parse_qs(raw_body)
            user = form.get("username", [""])[0]
            pwd = form.get("password", [""])[0]
            if user == "testuser" and pwd == "testpass":
                self._send(200, "<html><body>Login OK</body></html>")
            else:
                self._send(403, "<html><body>Forbidden</body></html>")
            return

        if parsed.path == "/rainbow/login":
            try:
                payload = _json.loads(raw_body)
            except Exception:
                payload = {}
            supplied = str(payload.get("password", ""))
            # Correct behavior: the supplied value is hashed again before
            # comparison, so submitting a raw hash (pass-the-hash) never
            # matches -- the server expects a PASSWORD, not a hash of one.
            rehashed = hashlib.sha256(supplied.encode()).hexdigest()
            stored_hash_of_real_password = hashlib.sha256("apple".encode()).hexdigest()
            if rehashed == stored_hash_of_real_password:
                self._send(200, "<html><body>Login success — dashboard</body></html>")
            else:
                self._send(200, "<html><body>Invalid credentials</body></html>")
            return

        if parsed.path == "/session/login":
            # Correct behavior: ALWAYS issues a fresh token on successful
            # auth, regardless of any pre-existing (pre-auth) session
            # cookie -- no fixation.
            token = secrets.token_hex(8)
            with _SESSION_LOCK:
                _VALID_SESSIONS.add(token)
            self._send(200, "<html><body>Logged in.</body></html>",
                       headers={"Set-Cookie": f"session2={token}; Path=/"})
            return

        if parsed.path == "/session/logout":
            cookie = self.headers.get("Cookie", "")
            token = None
            for part in cookie.split(";"):
                if part.strip().startswith("session2="):
                    token = part.strip().split("=", 1)[1]
            if token:
                with _SESSION_LOCK:
                    _VALID_SESSIONS.discard(token)
            self._send(200, "<html><body>Logged out.</body></html>")
            return

        self._send(404, "<html><body>Not Found</body></html>")


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_fixed_app(port: int = 0):
    server = ThreadingHTTPServer(("127.0.0.1", port), FixedHandler)
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{actual_port}"
