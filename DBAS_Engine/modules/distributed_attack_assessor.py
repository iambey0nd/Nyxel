"""
Module 8: Distributed Attack Assessor (a.k.a. Distributed Attack Simulator
in the product plan).

What this module is honestly able to do, and why:

The product spec calls for simulating attack traffic from 10-1000 distinct
IP addresses to measure how a target's defenses scale against distributed
(botnet-style) load, rather than a single-source burst. That requires an
actual source of distinct outbound IPs. Paid residential/datacenter proxy
pools are the commercial-grade way to do this, but this deployment isn't
paying for proxies, and free public proxy lists are — empirically, almost
without exception — dead, slow, or themselves malicious/honeypots, which
would make this module either fail silently or produce made-up results.

So this module sources IP diversity, in priority order, from:
  1. Tor (SOCKS5, default 127.0.0.1:9050) — free, legitimate for authorized
     testing, and rotates real exit-node circuits via Tor's control port
     between request batches. The honest caveat: Tor's exit-node pool is
     small (roughly a few thousand relays) and well-known, so plenty of
     WAFs/CDNs already blocklist Tor exits outright — this proves the
     "does the target differentiate by source IP" question, but the
     traffic won't resemble organic distributed/residential attack traffic.
  2. config['proxies'] (the same pool used by --proxy-file elsewhere in
     the engine), if Tor isn't available/enabled and a proxy list was
     supplied.
  3. A single-IP fallback. If neither of the above is available, the
     module still runs, but it cannot claim to test IP-based distribution
     — it degrades to testing request-PATTERN distribution (rotating
     User-Agent/fingerprint per "virtual attacker" from the one real
     source IP) instead, and the results/report say so explicitly rather
     than silently pretending distributed-IP coverage was achieved.

Whichever source is used, IP diversity actually achieved is verified
empirically per request via a lightweight external "what's my IP" check —
NOT just trusted from "we asked Tor for a new circuit" (Tor's NEWNYM
signal requests a new circuit but does not guarantee a different exit node
right away; a report claiming N distinct IPs should mean N distinct IPs
were actually observed, not N rotation requests were sent).
"""
import os
import random
import socket
import sys
import time
from collections import Counter

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

# Lightweight "what is my outbound IP" endpoints, tried in order. Kept to
# services that answer plain text/JSON with no auth/key required.
IP_CHECK_URLS = [
    "https://api.ipify.org?format=json",
    "https://httpbin.org/ip",
]

VIRTUAL_ATTACKER_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
]


class DistributedAttackAssessorModule(BaseModule):
    """
    Module 8: Distributed Attack Assessor.
    Measures how defense effectiveness scales with the number of distinct
    attacking sources, rather than just request volume from one source
    (which is what api_abuse_tester.py already covers).
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        # Kept modest on purpose: the orchestrator gives every module a
        # fixed 300s wall-clock budget (see orchestrator.py
        # _run_module_async), and Tor circuits are genuinely slow (multi-hop,
        # often 3-8s per request). volume=20 with these timeouts stays
        # comfortably inside that budget even in a pessimistic case;
        # raise distributed_volume explicitly if you want a longer run.
        self.volume = int(self.config.get("distributed_volume", 20) or 20)
        self.use_tor = self.config.get("use_tor", True)
        self.tor_socks_port = int(self.config.get("tor_socks_port", 9050) or 9050)
        self.tor_control_port = int(self.config.get("tor_control_port", 9051) or 9051)
        self.tor_control_password = self.config.get("tor_control_password")
        self.rotate_every = int(self.config.get("tor_rotate_every", 3) or 3)
        self.proxy_list = self.config.get("proxies", [])
        self.req_timeout = int(self.config.get("distributed_timeout", 6) or 6)
        self._proxy_index = 0

    @property
    def display_name(self):
        return "Distributed Attack Assessor"

    # ── IP source resolution ───────────────────────────────────────────

    def _tor_socks_reachable(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.tor_socks_port), timeout=2):
                return True
        except OSError:
            return False

    def _tor_proxy_dict(self):
        proxy_url = f"socks5h://127.0.0.1:{self.tor_socks_port}"
        return {"http": proxy_url, "https": proxy_url}

    def _tor_socks_dependency_ok(self) -> bool:
        """requests needs PySocks installed to actually use a socks5h://
        proxy URL; without it every request would raise, which we'd rather
        detect once up front than per-request."""
        try:
            import socks  # noqa: F401  (PySocks)
            return True
        except ImportError:
            return False

    def _rotate_tor_circuit(self) -> bool:
        """Ask Tor's control port for a new circuit (SIGNAL NEWNYM). This
        is best-effort: many default Tor installs don't expose an open
        control port (cookie auth required, or ControlPort disabled
        entirely), and even when it succeeds Tor does not guarantee a
        different exit node immediately. We don't rely on this call's
        success/failure to claim IP diversity — that's verified separately
        via _check_apparent_ip(). Returns whether the control command was
        accepted, purely for diagnostics in the results."""
        try:
            with socket.create_connection(("127.0.0.1", self.tor_control_port), timeout=3) as s:
                s.settimeout(3)
                if self.tor_control_password:
                    auth_cmd = f'AUTHENTICATE "{self.tor_control_password}"\r\n'.encode()
                else:
                    auth_cmd = b'AUTHENTICATE\r\n'
                s.sendall(auth_cmd)
                resp = s.recv(1024)
                if not resp.startswith(b"250"):
                    return False
                s.sendall(b"SIGNAL NEWNYM\r\n")
                resp2 = s.recv(1024)
                return resp2.startswith(b"250")
        except OSError:
            return False

    def _resolve_ip_source(self):
        """Returns (source_name, note). source_name is one of
        'tor' / 'proxy_list' / 'single_ip'."""
        if self.use_tor and self._tor_socks_reachable():
            if not self._tor_socks_dependency_ok():
                return "single_ip", (
                    "Tor's SOCKS port is reachable, but the 'PySocks' package "
                    "(needed by requests to use a socks5h:// proxy) isn't "
                    "installed — install it with 'pip install pysocks' to "
                    "enable Tor-based distribution. Falling back to "
                    "single-IP request-pattern testing for this run."
                )
            return "tor", "Using Tor SOCKS5 (127.0.0.1:%d) for source-IP diversity." % self.tor_socks_port
        if self.use_tor and not self._tor_socks_reachable():
            tor_note = ("Tor was enabled but its SOCKS port (127.0.0.1:%d) isn't reachable "
                        "— Tor doesn't appear to be running. " % self.tor_socks_port)
        else:
            tor_note = ""
        if self.proxy_list:
            return "proxy_list", tor_note + f"Using configured proxy pool ({len(self.proxy_list)} proxies)."
        return "single_ip", (tor_note +
            "No Tor and no proxy pool configured — this run cannot claim real "
            "source-IP diversity. Testing request-PATTERN distribution "
            "(User-Agent/fingerprint rotation per virtual attacker) from a "
            "single real IP instead. Results reflect that honestly rather "
            "than simulating IP diversity that wasn't actually achieved."
        )

    def _proxies_for_round(self, source: str):
        if source == "tor":
            return self._tor_proxy_dict()
        if source == "proxy_list" and self.proxy_list:
            proxy = self.proxy_list[self._proxy_index % len(self.proxy_list)]
            self._proxy_index += 1
            return {"http": proxy, "https": proxy}
        return None

    def _check_apparent_ip(self, proxies) -> "str | None":
        """Empirically confirm the outbound IP actually used for this
        round, rather than trusting rotation requests blindly."""
        for url in IP_CHECK_URLS:
            try:
                resp = requests.get(url, proxies=proxies, timeout=self.req_timeout)
                if resp.status_code != 200:
                    continue
                try:
                    data = resp.json()
                    ip = data.get("ip") or data.get("origin")
                except ValueError:
                    ip = resp.text.strip()
                if ip:
                    return ip.split(",")[0].strip()
            except requests.RequestException:
                continue
        return None

    # ── Attack ────────────────────────────────────────────────────────

    def _probe_target(self, proxies, user_agent):
        headers = {"User-Agent": user_agent}
        try:
            resp = requests.get(self.target, headers=headers, proxies=proxies,
                               timeout=self.req_timeout, verify=False)
            return resp.status_code
        except requests.RequestException:
            return "FAILED"

    def run(self):
        print(f"    [Distributed Attack Assessor] Starting on {self.target} (volume={self.volume})...")

        results = {
            "ip_source": None,
            "source_note": "",
            "requested_volume": self.volume,
            "rounds": [],
            "distinct_ips_achieved": 0,
            "circuit_rotations_accepted": 0,
            "status_distribution": {},
            "summary": "",
        }

        source, note = self._resolve_ip_source()
        results["ip_source"] = source
        results["source_note"] = note
        print(f"    [Distributed Attack Assessor] IP source: {source} — {note}")

        seen_ips = set()
        status_tracker = Counter()
        blocked_at_ip_count = None
        rotations_ok = 0

        cached_ip = None  # for 'tor': only re-check right after a rotation,
                          # not every round — the exit node doesn't change
                          # between rotations, so re-checking every round is
                          # both wasted latency and no more accurate.
        for i in range(self.volume):
            proxies = self._proxies_for_round(source)
            ua = random.choice(VIRTUAL_ATTACKER_USER_AGENTS)

            if source == "proxy_list":
                # The proxy itself changes every round here (round-robin),
                # so a fresh check is actually informative each time.
                apparent_ip = self._check_apparent_ip(proxies)
            elif source == "tor":
                if cached_ip is None:
                    cached_ip = self._check_apparent_ip(proxies)
                apparent_ip = cached_ip
            else:
                apparent_ip = None
            if apparent_ip:
                seen_ips.add(apparent_ip)

            status = self._probe_target(proxies, ua)
            status_tracker[status] += 1
            blocked = status in (403, 429, 503)
            if blocked and blocked_at_ip_count is None:
                blocked_at_ip_count = max(1, len(seen_ips)) if source != "single_ip" else (i + 1)

            results["rounds"].append({
                "round": i + 1,
                "apparent_ip": apparent_ip,
                "status": status,
                "blocked": blocked,
            })

            if source == "tor" and (i + 1) % self.rotate_every == 0 and (i + 1) < self.volume:
                if self._rotate_tor_circuit():
                    rotations_ok += 1
                # Small pause to let Tor actually build the new circuit —
                # NEWNYM is a request, not an instant switch.
                time.sleep(1.5)
                cached_ip = None  # force a fresh check next round

        results["distinct_ips_achieved"] = len(seen_ips)
        results["circuit_rotations_accepted"] = rotations_ok
        results["status_distribution"] = dict(status_tracker)

        blocked_total = sum(v for k, v in status_tracker.items() if k in (403, 429, 503))

        req_data = {
            "url": self.target,
            "method": "GET",
            "headers": {"User-Agent": "(rotated per round — see rounds[] for detail)"},
        }

        if source == "single_ip":
            results["summary"] = (
                f"No real IP diversity available this run (Tor/proxy pool not usable) — "
                f"tested request-pattern distribution only across {self.volume} requests "
                f"from one source IP. {blocked_total} blocked, {self.volume - blocked_total} not blocked."
            )
        elif results["distinct_ips_achieved"] < 2:
            results["summary"] = (
                f"IP source was '{source}' but only {results['distinct_ips_achieved']} distinct outbound "
                f"IP(s) were actually confirmed across {self.volume} requests — not enough genuine "
                f"diversity to draw a defense-scaling conclusion this run."
            )
        else:
            if blocked_total == 0:
                results["summary"] = (
                    f"Genuine distributed load confirmed: {results['distinct_ips_achieved']} distinct source "
                    f"IPs observed across {self.volume} requests via {source}, and the target never blocked "
                    f"a single one — no IP-based/distributed-load defense was triggered."
                )
                self.log_poc_event(
                    "Distributed_Attack_No_IP_Defense", req_data,
                    results["summary"], severity="Medium",
                )
            else:
                results["summary"] = (
                    f"{results['distinct_ips_achieved']} distinct source IPs observed across {self.volume} "
                    f"requests via {source}; defenses activated (403/429/503) after roughly "
                    f"{blocked_at_ip_count} distinct IP(s)/requests into the run — {blocked_total} of "
                    f"{self.volume} requests were blocked."
                )
                self.log_poc_event(
                    "Distributed_Attack_Breaking_Point", req_data,
                    results["summary"], severity="Info",
                )

        print(f"    [Distributed Attack Assessor] {results['summary']}")
        self.results = results
        return self.results
