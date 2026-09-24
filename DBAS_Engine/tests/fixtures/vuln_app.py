"""
Minimal, deliberately-vulnerable local HTTP app used ONLY as a regression
fixture for DBAS's own test suite (tests/test_regression.py).

Stdlib-only (http.server) so the suite needs no extra dependencies and runs
entirely on 127.0.0.1 — no external network access required, which matters
in sandboxed CI/dev environments that block outbound traffic.

This is NOT a general-purpose vulnerable app (like DVWA/testfire) — every
endpoint here exists to reproduce one specific bug class DBAS's modules were
fixed for this development cycle, so a future change that reintroduces one
of those bugs gets caught automatically instead of only being noticed the
next time someone happens to paste a live scan log.

Endpoints:
  GET  /login                  -> login form
  POST /login                  -> valid creds -> 302 /dashboard (+ session cookie)
                                   invalid creds -> 302 /login?error=1
                                   (regression target: credential_stuffer.py /
                                    rainbow_tester.py redirect-bounce-as-success bug)
  GET  /dashboard              -> 200 only with a valid session cookie
  GET  /search?q=              -> reflects q UNESCAPED (reflected XSS)
  GET  /item?id=                -> SQL-error-pattern on a quote character
  GET  /redirect?url=          -> unconditional 302 to url param (open redirect)
  GET  /account?id=            -> 200 w/ per-id content for id in 1..50, 404 otherwise
                                   (regression target: idor_tester.py true-positive case —
                                    a control id should look different from a real hit)
  GET  /public/post?id=        -> 200 w/ generic content for ANY id, including huge ones
                                   (regression target: idor_tester.py false-positive case —
                                    control id looks the same as the "hit", must NOT flag)
"""
import threading
import http.server
import socketserver
import secrets
import hashlib
import json as _json
from urllib.parse import urlparse, parse_qs

# Session store for the fixation / token-replay fixture endpoints below.
# Deliberately vulnerable: login never rotates an existing session token
# (fixation), and logout doesn't actually invalidate it server-side
# (replay). Separate from the login/dashboard flow above, which is only
# about credential correctness, not session-lifecycle security.
_SESSION_LOCK = threading.Lock()
_VALID_SESSIONS = set()

VALID_USER = "admin"
VALID_PASS = "CorrectHorseBattery9!"
VALID_SESSION = "dbastest-valid-session-token"


class VulnHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # keep test output quiet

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

        if path == "/login":
            self._send(200, """
                <html><body>
                <form method="POST" action="/login">
                    <input type="text" name="username">
                    <input type="password" name="password">
                    <button type="submit">Login</button>
                </form>
                </body></html>
            """)
            return

        if path == "/dashboard":
            cookie = self.headers.get("Cookie", "")
            if VALID_SESSION in cookie:
                self._send(200, "<html><body>Welcome to your dashboard, authenticated user.</body></html>")
            else:
                self._send(302, "", headers={"Location": "/login"})
            return

        if path == "/search":
            q = qs.get("q", [""])[0]
            # Deliberately unescaped reflection.
            self._send(200, f"<html><body>Search results for: {q}</body></html>")
            return

        if path == "/item":
            item_id = qs.get("id", [""])[0]
            if "'" in item_id:
                self._send(500, "Internal Server Error: you have an error in your sql syntax near '" + item_id + "'")
            else:
                self._send(200, f"<html><body>Item #{item_id}: a perfectly normal item.</body></html>")
            return

        if path == "/redirect":
            target = qs.get("url", [""])[0]
            self._send(302, "", headers={"Location": target})
            return

        if path == "/account":
            try:
                acct_id = int(qs.get("id", ["-1"])[0])
            except ValueError:
                acct_id = -1
            if 1 <= acct_id <= 50:
                self._send(200, f"<html><body>Account #{acct_id} — balance and private details for this specific account.</body></html>")
            else:
                self._send(404, "<html><body>Account not found.</body></html>")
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
            # Deliberately vulnerable: no bot detection at all -- every
            # request, regardless of User-Agent or headers, gets the exact
            # same 200 response. This is what a site with zero bot-defense
            # (no WAF, no UA blocklist, no JS/CAPTCHA challenge) looks like
            # to modules/bot_evaluator, which drives requests using the HTTP
            # profiles in config/profiles.json (python-requests, curl,
            # Scrapy, headless Chrome, a real-human baseline, etc).
            self._send(200, "<html><body>Welcome to the site.</body></html>")
            return

        if path == "/session/login":
            cookie = self.headers.get("Cookie", "")
            existing = None
            for part in cookie.split(";"):
                if part.strip().startswith("session2="):
                    existing = part.strip().split("=", 1)[1]
            if existing and existing in _VALID_SESSIONS:
                token = existing
            else:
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
            # BUG (deliberate, for the fixture): does NOT actually remove
            # the token from _VALID_SESSIONS, so it stays usable afterward.
            self._send(200, "<html><body>Logged out.</body></html>")
            return

        if path == "/api/data":
            # No rate limiting at all -- every request gets 200.
            self._send(200, '{"status": "ok"}', headers={"Content-Type": "application/json"})
            return

        if path == "/public/post":
            # Generic, always-200 content regardless of id — including a
            # huge/nonexistent one. No real IDOR here; a naive "200 with
            # content for a modified id = IDOR" check would false-positive.
            post_id = qs.get("id", ["0"])[0]
            self._send(200, f"<html><body>Blog post #{post_id}: Lorem ipsum dolor sit amet, generic public content.</body></html>")
            return

        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length).decode("utf-8") if length else ""
        form = parse_qs(raw_body)

        if parsed.path == "/login":
            user = form.get("username", [""])[0]
            pwd = form.get("password", [""])[0]
            if user == VALID_USER and pwd == VALID_PASS:
                self._send(302, "", headers={
                    "Location": "/dashboard",
                    "Set-Cookie": f"session={VALID_SESSION}; Path=/",
                })
            else:
                # This is the case that used to be misread as unconditional
                # success by credential_stuffer.py / rainbow_tester.py: ANY
                # redirect was treated as SUCCESS, even a bounce straight
                # back to a login/error page.
                self._send(302, "", headers={"Location": "/login?error=1"})
            return

        if parsed.path == "/dict/login":
            # Deliberately vulnerable: the account's password is "password"
            # -- line 1 of modules/passwords.txt, so any dictionary attack
            # against this account finds it almost immediately.
            user = form.get("username", [""])[0]
            pwd = form.get("password", [""])[0]
            if user == "admin" and pwd == "password":
                self._send(302, "", headers={"Location": "/dict/dashboard"})
            else:
                self._send(302, "", headers={"Location": "/dict/login?error=1"})
            return

        if parsed.path == "/fairness/login":
            # No credential validation at all -- every request succeeds,
            # legit or brute-forced alike.
            self._send(200, "<html><body>Login OK</body></html>")
            return

        if parsed.path == "/rainbow/login":
            try:
                payload = _json.loads(raw_body)
            except Exception:
                payload = {}
            supplied_password = str(payload.get("password", ""))
            # Deliberate vulnerability: the server compares whatever the
            # client sends in the "password" field DIRECTLY against a
            # stored hash, instead of hashing the client's plaintext first.
            # That means submitting the raw hash IS the credential --
            # classic pass-the-hash.
            if supplied_password == "3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b":
                self._send(200, "<html><body>Login success — dashboard</body></html>")
            else:
                self._send(200, "<html><body>Invalid credentials</body></html>")
            return

        if parsed.path == "/session/login":
            cookie = self.headers.get("Cookie", "")
            existing = None
            for part in cookie.split(";"):
                if part.strip().startswith("session2="):
                    existing = part.strip().split("=", 1)[1]
            # Deliberate bug: reuses the pre-auth token instead of rotating
            # it on successful login -- classic session fixation.
            if existing and existing in _VALID_SESSIONS:
                token = existing
            else:
                token = secrets.token_hex(8)
                with _SESSION_LOCK:
                    _VALID_SESSIONS.add(token)
            self._send(200, "<html><body>Logged in.</body></html>",
                       headers={"Set-Cookie": f"session2={token}; Path=/"})
            return

        if parsed.path == "/session/logout":
            self._send(200, "<html><body>Logged out.</body></html>")
            return

        self._send(404, "<html><body>Not Found</body></html>")


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_vuln_app(port: int = 0):
    """Starts the app on a background daemon thread. Returns (server, base_url)."""
    server = ThreadingHTTPServer(("127.0.0.1", port), VulnHandler)
    actual_port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{actual_port}"


if __name__ == "__main__":
    srv, url = start_vuln_app(8765)
    print(f"Vulnerable test app running at {url} (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
