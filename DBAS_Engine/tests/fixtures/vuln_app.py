"""
Minimal, deliberately-vulnerable local HTTP app used ONLY as a regression
fixture for Nyxel's own test suite (tests/test_regression.py).

Stdlib-only (http.server) so the suite needs no extra dependencies and runs
entirely on 127.0.0.1 — no external network access required, which matters
in sandboxed CI/dev environments that block outbound traffic.

This is NOT a general-purpose vulnerable app (like DVWA/testfire) — every
endpoint here exists to reproduce one specific bug class Nyxel's modules were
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
  GET  /cmdi?host=             -> real shell=True command injection; /cmdi_safe?host=
                                   reflects input only, never reaches a shell
                                   (regression target: cmdi_tester.py marker/time detection)
  GET  /ldap?user=            -> simulated LDAP filter eval (error + boolean oracle);
                                   /ldap_safe?user= reflects input only
                                   (regression target: ldap_injection_tester.py)
  GET  /xpath?user=           -> simulated XPath eval, error text deliberately phrased
                                   "Error parsing XPath input" (the exact real-world
                                   word-order this session's bug fix was for);
                                   /xpath_safe?user= reflects input only
                                   (regression target: xpath_injection_tester.py)
  POST /weakrand/sequential    -> sets a sequential-counter cookie each call
                                   (regression target: weak_randomness_tester.py
                                    sequential detection + POST-only sampling fix)
  POST /weakrand/small_range   -> sets a cookie from secrets.randbelow(99) -- a REAL
                                   CSPRNG draw but over a tiny value space, same shape
                                   as OWASP Benchmark's SecureRandom.nextInt(99) case
                                   (regression target: the birthday-collision false-
                                    positive fix in _duplicate_is_surprising)
  GET  /weakrand/strong        -> sets a cookie from secrets.token_hex(16) (real CSPRNG,
                                   full-size) -- must never be flagged
  GET  /weakrand/gated         -> like /weakrand/sequential but requires the auth
                                   cookie from /login first (401 otherwise)
                                   (regression target: the auth-gated sampling fix --
                                    weak_randomness_tester must apply config["session_cookie"])
  GET  /xyzcustom              -> pure existence-oracle LFI (os.path.exists only, zero
                                   content ever echoed) on a parameter name ("page")
                                   that's deliberately present in a URL whose PATH isn't
                                   named like a typical LFI endpoint, exercising
                                   lfi_tester.py's "test every param present" fix;
                                   /xyzcustom_safe reflects input only
                                   (regression target: lfi_tester.py existence-oracle +
                                    param-name-filter fix)
  GET  /weakcookie             -> sets a cookie missing HttpOnly/SameSite, on a page
                                   with no login form and a URL that doesn't look like
                                   one -- session_auditor.py must still flag it
                                   (regression target: the cookie-hygiene-sweep fix)
  GET  /ssti?name=            -> evaluates {{ a*b }} like a Jinja2 template would;
                                   /ssti_safe?name= reflects input only
                                   (regression target: ssti_tester.py)
  POST /xml, /xml_safe        -> /xml expands DTD entities and resolves a
                                   file:///etc/passwd external entity (simulated,
                                   no real file read); /xml_safe echoes the raw body
                                   (regression target: xxe_tester.py)
  POST /xml_internal          -> expands internal entities only (no external)
  GET  /nosql?user=           -> MongoDB-style operator handling of user[$op];
                                   /nosql_safe?user= reflects input only
  GET/POST /nosql/login       -> login form; the POST accepts a JSON body with
                                   {"$ne": ...} operators (login bypass)
                                   (regression target: nosql_injection_tester.py)
"""
import threading
import http.server
import socketserver
import secrets
import hashlib
import itertools
import os as _os
import re as _re
import subprocess
import json as _json
from urllib.parse import urlparse, parse_qs

_CMDI_COUNTER_LOCK = threading.Lock()
_NOSQL_USERS = ["alice", "bob", "admin"]


def _fake_template_render(value):
    """Evaluates {{ a*b }} and {{7*'7'}} the way Jinja2 would; nothing else."""
    def repl(m):
        left, right = m.group(1).strip(), m.group(2).strip()
        if right.startswith("'") and right.endswith("'"):
            return right.strip("'") * int(left)
        return str(int(left) * int(right))
    return _re.sub(r"\{\{\s*(\d+)\s*\*\s*('?\d+'?)\s*\}\}", repl, value)


def _nosql_query(qs):
    """users matching ?user=..., ?user[$ne]=..., ?user[$eq]=...; raises
    ValueError for an unknown operator, like MongoDB."""
    for key, values in qs.items():
        m = _re.fullmatch(r"user\[\$(\w+)\]", key)
        if not m:
            continue
        op, val = m.group(1), values[0]
        if op == "ne":
            return [u for u in _NOSQL_USERS if u != val]
        if op == "eq":
            return [u for u in _NOSQL_USERS if u == val]
        raise ValueError(f"unknown operator: ${op}")
    user = qs.get("user", [""])[0]
    return [u for u in _NOSQL_USERS if u == user]
_WEAKRAND_SEQ_COUNTER = itertools.count(1000)
_LDAP_USERS = {"alice", "bob", "admin"}
_XML_USERS = {"alice", "bob", "admin"}
# LFITesterModule tries traversal depths of 4 and 8, so the sandbox must sit
# at most 8 directories below "/" for "../"*8 + "etc/passwd" to resolve.
# Placing it inside the checkout made the result depend on where the repo
# lives (a CI runner's /home/runner/work/<repo>/<repo>/... is 9 deep).
import tempfile as _tempfile
_LFI_SANDBOX_DIR = _tempfile.mkdtemp(prefix="nyxel_lfi_oracle_", dir="/tmp" if _os.path.isdir("/tmp") else None)


def _ldap_filter_eval(raw_value):
    """Crude simulation of an app building `(uid=<value>)` and asking an LDAP
    server to evaluate it."""
    filt = f"(uid={raw_value})"
    if filt.count("(") != filt.count(")"):
        return "ERROR", None
    if "*" in raw_value:
        return "MATCH", list(_LDAP_USERS)
    if raw_value in _LDAP_USERS:
        return "MATCH", [raw_value]
    return "NOMATCH", []


def _xpath_eval(raw_value):
    """Crude simulation of an app building `//user[name='<value>']`."""
    expr = f"//user[name='{raw_value}']"
    if expr.count("'") % 2 != 0:
        return "ERROR", None
    if _re.search(r"or\s+'1'\s*=\s*'1", raw_value) or _re.search(r"or\s+''\s*=\s*'", raw_value):
        return "MATCH", list(_XML_USERS)
    if _re.search(r"or\s+'1'\s*=\s*'2", raw_value) or _re.search(r"or\s+'x'\s*=\s*'y", raw_value):
        return "NOMATCH", []
    if _re.search(r"and\s+'1'\s*=\s*'2", raw_value):
        return "NOMATCH", []
    if _re.search(r"and\s+'1'\s*=\s*'1", raw_value):
        base = raw_value.split("'")[0]
        return ("MATCH", [base]) if base in _XML_USERS else ("NOMATCH", [])
    return ("MATCH", [raw_value]) if raw_value in _XML_USERS else ("NOMATCH", [])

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

        if path == "/cmdi":
            host = qs.get("host", ["127.0.0.1"])[0]
            try:
                out = subprocess.run(f"echo pinging {host}", shell=True, capture_output=True,
                                      timeout=10, text=True)
                self._send(200, f"<html><body>Result: {out.stdout}</body></html>")
            except subprocess.TimeoutExpired:
                self._send(200, "<html><body>timeout</body></html>")
            return

        if path == "/cmdi_safe":
            host = qs.get("host", ["127.0.0.1"])[0]
            self._send(200, f"<html><body>You searched for: {host}</body></html>")
            return

        if path == "/ldap":
            user = qs.get("user", ["alice"])[0]
            status, matches = _ldap_filter_eval(user)
            if status == "ERROR":
                self._send(500, "<html><body>[LDAP: error code 1] Bad search filter "
                                 "javax.naming.directory.InvalidSearchFilterException</body></html>")
            elif status == "MATCH":
                self._send(200, f"<html><body>Found {len(matches)} matching directory "
                                 f"entr{'y' if len(matches) == 1 else 'ies'}.</body></html>")
            else:
                self._send(200, "<html><body>No matching directory entry.</body></html>")
            return

        if path == "/ldap_safe":
            user = qs.get("user", ["alice"])[0]
            self._send(200, f"<html><body>You searched the directory for: {user}</body></html>")
            return

        if path == "/xpath":
            user = qs.get("user", ["alice"])[0]
            status, matches = _xpath_eval(user)
            if status == "ERROR":
                self._send(500, "<html><body>Error parsing XPath input: '" + user + "'</body></html>")
            elif status == "MATCH":
                self._send(200, f"<html><body>Welcome back, found {len(matches)} user "
                                 f"record{'s' if len(matches) != 1 else ''}.</body></html>")
            else:
                self._send(200, "<html><body>No such user record.</body></html>")
            return

        if path == "/xpath_safe":
            user = qs.get("user", ["alice"])[0]
            self._send(200, f"<html><body>You searched for user: {user}</body></html>")
            return

        if path == "/weakrand/strong":
            token = secrets.token_hex(16)
            self._send(200, "<html><body>strong session issued</body></html>",
                       headers={"Set-Cookie": f"strongsession={token}; Path=/"})
            return

        if path == "/weakrand/gated":
            cookie = self.headers.get("Cookie", "")
            if VALID_SESSION not in cookie:
                self._send(401, "<html><body>Unauthorized.</body></html>")
                return
            with _CMDI_COUNTER_LOCK:
                sid = str(next(_WEAKRAND_SEQ_COUNTER))
            self._send(200, "<html><body>gated session issued</body></html>",
                       headers={"Set-Cookie": f"gatedsession={sid}; Path=/"})
            return

        if path == "/xyzcustom":
            page = qs.get("page", ["home"])[0]
            candidate = _os.path.join(_LFI_SANDBOX_DIR, page)
            if _os.path.exists(candidate):
                self._send(200, "<html><body>Document is available.</body></html>")
            else:
                self._send(200, "<html><body>Sorry, that document could not be located "
                                 "in our records.</body></html>")
            return

        if path == "/xyzcustom_safe":
            page = qs.get("page", ["home"])[0]
            self._send(200, f"<html><body>You requested: {page}</body></html>")
            return

        if path == "/echo-headers":
            self._send(200, _json.dumps({k.lower(): v for k, v in self.headers.items()}),
                       headers={"Content-Type": "application/json"})
            return

        if path == "/ssti":
            name = qs.get("name", ["guest"])[0]
            self._send(200, f"<html><body>Hello {_fake_template_render(name)}!</body></html>")
            return

        if path == "/ssti_safe":
            name = qs.get("name", ["guest"])[0]
            self._send(200, f"<html><body>Hello {name}!</body></html>")
            return

        if path == "/nosql":
            try:
                found = _nosql_query(qs)
            except ValueError as e:
                self._send(500, f"<html><body>MongoServerError: {e}</body></html>")
                return
            self._send(200, f"<html><body>{len(found)} user(s): {', '.join(found)}</body></html>")
            return

        if path == "/nosql_safe":
            user = qs.get("user", [""])[0]
            self._send(200, f"<html><body>You searched for: {user}</body></html>")
            return

        if path == "/nosql/login":
            self._send(200, '<html><body><form method="POST" action="/nosql/login">'
                            '<input name="username"><input type="password" name="password">'
                            '<input type="submit"></form></body></html>')
            return

        if path == "/weakcookie":
            self._send(200, "<html><body>Dashboard (no local login page)</body></html>",
                       headers={"Set-Cookie": "session_id=abc123; Path=/"})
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

        if parsed.path in ("/xml", "/xml_internal"):
            entities = dict(_re.findall(r'<!ENTITY\s+(\w+)\s+"([^"]*)"\s*>', raw_body))
            external = dict(_re.findall(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>', raw_body))
            m = _re.search(r"<probe>(.*?)</probe>", raw_body, _re.S)
            if m is None:
                self._send(400, "<result>malformed</result>")
                return
            content = m.group(1)
            for name, value in entities.items():
                content = content.replace(f"&{name};", value)
            for name, uri in external.items():
                if parsed.path == "/xml" and uri == "file:///etc/passwd":
                    content = content.replace(f"&{name};", "root:x:0:0:root:/root:/bin/bash")
                else:
                    content = content.replace(f"&{name};", "")
            self._send(200, f"<result>{content}</result>", headers={"Content-Type": "application/xml"})
            return

        if parsed.path == "/xml_safe":
            self._send(200, f"<result>received: {raw_body}</result>", headers={"Content-Type": "application/xml"})
            return

        if parsed.path == "/nosql/login":
            try:
                body = _json.loads(raw_body)
            except Exception:
                body = {k: v[0] for k, v in form.items()}

            def matches(field_value, actual):
                if isinstance(field_value, dict):
                    if "$ne" in field_value:
                        return actual != field_value["$ne"]
                    if "$eq" in field_value:
                        return actual == field_value["$eq"]
                    return False
                return actual == field_value
            ok = matches(body.get("username"), "admin") and matches(body.get("password"), "s3cret")
            if ok:
                self._send(200, "<html><body>Welcome back, admin. Your account dashboard.</body></html>")
            else:
                self._send(401, "<html><body>Invalid credentials.</body></html>")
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

        if parsed.path == "/weakrand/sequential":
            with _CMDI_COUNTER_LOCK:
                sid = str(next(_WEAKRAND_SEQ_COUNTER))
            self._send(200, "<html><body>weak session issued</body></html>",
                       headers={"Set-Cookie": f"weaksession={sid}; Path=/"})
            return

        if parsed.path == "/weakrand/small_range":
            # A REAL CSPRNG draw (secrets.randbelow is cryptographically
            # secure), but over a tiny value space -- same shape as OWASP
            # Benchmark's SecureRandom.nextInt(99) "safe" test case, which
            # collides by pure chance within a handful of samples.
            val = str(secrets.randbelow(99))
            self._send(200, "<html><body>small-range session issued</body></html>",
                       headers={"Set-Cookie": f"smallrangesession={val}; Path=/"})
            return

        if parsed.path in ("/sqli/login", "/sqli/login_safe"):
            # JSON login endpoint (the SPA/API shape: no URL param, no <form>).
            # Simulates a naive backend query:
            #   SELECT * FROM users WHERE email='<email>' AND password='<pwd>'
            # On /sqli/login the identifier is concatenated unsanitised, so an
            # injected tautology that closes the quote authenticates without a
            # valid password -- the auth-bypass class _test_json_auth_bypass
            # targets. /sqli/login_safe checks credentials literally, so the
            # same injection does nothing (the regression's negative control).
            try:
                body = _json.loads(raw_body)
            except Exception:
                body = {k: v[0] for k, v in form.items()}
            email = str(body.get("email", ""))
            pwd = str(body.get("password", ""))
            valid = (email == "admin@example.com" and pwd == VALID_PASS)
            injected = parsed.path == "/sqli/login" and "'" in email and bool(
                _re.search(r"or\s+1=1", email, _re.I)
                or _re.search(r"or\s+\(*'1'='1", email, _re.I)
            )
            if valid or injected:
                self._send(200, _json.dumps({"authentication": {"token": "eyJhbGciOi.FAKE.JWT"}}),
                           headers={"Content-Type": "application/json"})
            else:
                self._send(401, _json.dumps({"error": "Invalid email or password."}),
                           headers={"Content-Type": "application/json"})
            return

        self._send(404, "<html><body>Not Found</body></html>")


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # The default listen backlog (5) drops connections when a test fires
    # 100 concurrent requests (Fairness Tester), which then look like the
    # target "blocking" attack traffic.
    request_queue_size = 128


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
