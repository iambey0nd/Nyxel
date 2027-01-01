"""
HTTP Request Smuggling Tester Module for Nyxel.

Tests whether the target's HTTP parser resolves conflicting Content-Length
(CL) and Transfer-Encoding (TE) framing the same way at every hop — the
root cause of request smuggling. This is the one check in Nyxel that can't
go through `requests`/`urllib3` at all: both libraries either normalize
away or outright refuse to send a request with both headers present in a
deliberately conflicting way, which is exactly the byte sequence this needs
to send. Every probe here is built and sent over a raw socket.

SAFETY / SCOPE, stated honestly up front:

  This module uses ONLY the timing-based detection technique (PortSwigger's
  documented safe method for black-box smuggling detection), never the
  "smuggle a real second request and observe it land" technique. A timing
  probe just sends deliberately incomplete/ambiguous framing and measures
  whether the server hangs waiting for bytes that will never come, then
  gives up at a bounded timeout. It never embeds or delivers a working
  second HTTP request, so there's nothing here that could smuggle an actual
  request into another user's connection or otherwise cause a side effect
  beyond one slow, then abandoned, TCP connection. This is also why a
  positive here is reported as a "signal needing manual confirmation" and
  not an auto-confirmed vulnerability — timing over a network has an
  inherent false-positive rate from ordinary jitter or a genuinely slow
  endpoint, and confirming a real desync conclusively requires the
  differential/exploit-chain technique this module deliberately doesn't
  attempt.

  Smuggling is a property of how a request gets PARSED, not of any
  particular page's content — so unlike Nyxel's other DAST modules, this one
  tests the target's host:port ONCE, not once per crawled page. Testing
  every discovered URL would multiply a 10s-bounded socket timeout across
  dozens of pages for a check whose answer doesn't vary by page.

Implements two probe families, each compared against a normal baseline
request's latency:

  CL.TE probe: declares Content-Length shorter than the framing needs,
  while also declaring Transfer-Encoding: chunked with an intentionally
  INCOMPLETE chunked body. A server that honors Transfer-Encoding over
  Content-Length will wait for the rest of the chunked body that never
  arrives. Sent in three header-obfuscation variants (plain, duplicate TE
  header, and non-standard header spacing), since a front-end/back-end
  pair can disagree specifically because one of them normalizes an
  obfuscated Transfer-Encoding header and the other doesn't.

  TE.CL probe: declares Transfer-Encoding: chunked with a COMPLETE, valid
  (empty) chunked body, alongside a Content-Length larger than what's
  actually sent. A server that honors Content-Length over Transfer-Encoding
  will wait for the extra bytes Content-Length promised, which never come.
"""

import sys
import os
import socket
import ssl
import time
from urllib.parse import urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule


class SmugglingTesterModule(BaseModule):
    """
    Module: HTTP Request Smuggling Tester.
    Timing-based CL.TE / TE.CL desync detection over a raw socket.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.socket_timeout = self.config.get("smuggling_timeout", 10)
        # How much longer than baseline counts as a real signal, not jitter.
        self.delay_threshold = self.config.get("smuggling_delay_threshold", 5.0)

    @property
    def display_name(self):
        return "HTTP Smuggling Tester"

    def _connect(self, parsed):
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        sock = socket.create_connection((host, port), timeout=self.socket_timeout)
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
        return sock

    def _send_raw_and_time(self, parsed, raw_request: bytes) -> float:
        """
        Sends `raw_request` and returns elapsed seconds until a response
        starts arriving OR the socket timeout is hit. Hitting the timeout is
        not an error here — for the deliberately-incomplete probes, that IS
        the signal being measured.
        """
        start = time.time()
        try:
            sock = self._connect(parsed)
            sock.settimeout(self.socket_timeout)
            sock.sendall(raw_request)
            try:
                sock.recv(4096)
            except socket.timeout:
                pass
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                sock.close()
            except Exception:
                pass
        return time.time() - start

    def _baseline_latency(self, parsed) -> float:
        path = parsed.path or "/"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode()
        return self._send_raw_and_time(parsed, req)

    def _cl_te_probe(self, parsed, te_header_line: str) -> float:
        """
        Content-Length: 4 (too short) + an intentionally incomplete chunked
        body ("1\\r\\nA\\r\\nX" — a chunk claiming 1 byte, that byte, and then
        a stray byte instead of the required terminator). A
        Transfer-Encoding-respecting parser will keep waiting for the
        chunked terminator that's never sent.
        """
        path = parsed.path or "/"
        body = "1\r\nA\r\nX"
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: 4\r\n"
            f"{te_header_line}"
            f"Connection: close\r\n"
            f"\r\n"
            f"{body}"
        ).encode()
        return self._send_raw_and_time(parsed, req)

    def _te_cl_probe(self, parsed) -> float:
        """
        Transfer-Encoding: chunked with a COMPLETE, valid empty chunked body
        ("0\\r\\n\\r\\n" — 5 bytes) but Content-Length: 6, one byte more than
        what's actually sent. A Content-Length-respecting parser will keep
        waiting for the 6th body byte that's never sent.
        """
        path = parsed.path or "/"
        body = "0\r\n\r\n"
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: 6\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Connection: close\r\n"
            f"\r\n"
            f"{body}"
        ).encode()
        return self._send_raw_and_time(parsed, req)

    def run(self):
        print(f"    [HTTP Smuggling Tester] Starting CL/TE desync timing probes on {self.target}...")

        results = {"probes": [], "summary": ""}
        parsed = urlparse(self.target)
        if not parsed.hostname:
            results["summary"] = "Skipped: could not parse a hostname from the target."
            results["vulnerable"] = False
            self.results = results
            return self.results

        try:
            baseline = self._baseline_latency(parsed)
        except Exception as e:
            results["summary"] = f"Could not establish a baseline connection: {e}"
            results["vulnerable"] = False
            self.results = results
            return self.results

        print(f"    [HTTP Smuggling Tester] Baseline latency: {round(baseline, 2)}s")

        probes = [
            ("CL.TE (plain Transfer-Encoding)", lambda: self._cl_te_probe(parsed, "Transfer-Encoding: chunked\r\n")),
            ("CL.TE (duplicate Transfer-Encoding header)",
             lambda: self._cl_te_probe(parsed, "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n")),
            ("CL.TE (non-standard header spacing)",
             lambda: self._cl_te_probe(parsed, "Transfer-Encoding : chunked\r\n")),
            ("TE.CL", lambda: self._te_cl_probe(parsed)),
        ]

        flagged = []
        for label, probe_fn in probes:
            try:
                elapsed = probe_fn()
            except Exception as e:
                results["probes"].append({"technique": label, "error": str(e)})
                continue

            delay = elapsed - baseline
            entry = {
                "technique": label,
                "baseline_s": round(baseline, 2),
                "observed_s": round(elapsed, 2),
                "delay_s": round(delay, 2),
            }
            results["probes"].append(entry)

            if delay >= self.delay_threshold:
                flagged.append(entry)
                req_data = {"url": self.target, "method": "POST (raw socket, conflicting CL/TE framing)"}
                self.log_poc_event(
                    "HTTP_Request_Smuggling_Signal", req_data,
                    f"{label} timing probe took {round(elapsed, 2)}s vs a {round(baseline, 2)}s baseline "
                    f"({round(delay, 2)}s excess delay) — the server appears to be waiting for body bytes "
                    f"that a conflicting Content-Length/Transfer-Encoding declaration promised but never "
                    f"arrived. This is a SIGNAL requiring manual confirmation (e.g. with Burp's HTTP "
                    f"Request Smuggler), not an auto-confirmed vulnerability — network jitter or a "
                    f"genuinely slow endpoint can also produce a delay (a server simply waiting out its "
                    f"request-body timeout, as Apache/nginx commonly do, yields exactly this signature).",
                    # Medium, not High: this is an unconfirmed timing-only signal
                    # (confidence HEURISTIC) that the module deliberately does NOT
                    # mark vulnerable=True. A plain server body-read timeout is a
                    # common false positive, so it must not carry the same severity
                    # as a confirmed desync — it's a "worth manually verifying" lead.
                    severity="Medium"
                )

        if flagged:
            results["summary"] = (
                f"{len(flagged)} timing signal(s) suggesting possible CL/TE desync — "
                f"needs manual confirmation, not auto-confirmed"
            )
            results["vulnerable"] = False  # deliberately not marked "confirmed vulnerable" -- see module docstring
        else:
            results["summary"] = f"No smuggling timing signals detected across {len(probes)} probe(s)"
            results["vulnerable"] = False

        self.results = results
        return self.results
