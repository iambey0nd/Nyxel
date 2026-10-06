"""
Weak Randomness Tester Module for Nyxel.

Unlike every other injection-style scanner in this codebase, weak-randomness
testing isn't about sending a malicious payload and reading a response back
-- it's about collecting many INDEPENDENT samples of a security-relevant
token (session cookie, CSRF token) the application generates on its own,
and checking whether those samples are statistically predictable.

Collection: each sample is captured with a brand-new, cookie-less
requests.Session() (never self.session) so the server has no way to know
these are related requests and nothing carries over between samples --
anything but fully independent sampling would invalidate every check below.

Four checks, run per token source, roughly in order of how strong the
evidence is:

  1. Duplicate: any two independent samples are byte-identical. Direct,
     deterministic proof the "random" value isn't varying at all.
  2. Sequential: samples parse as plain integers with small, consistent
     gaps (a counter, not a PRNG). Direct, deterministic.
  3. Timestamp-correlated: a digit run embedded in the token matches the
     request's own Unix time (seconds or milliseconds) within a loose
     window. Strong circumstantial evidence the token is seeded from
     wall-clock time, which an attacker can narrow to a small search space.
  4. Low positional entropy: for same-length tokens, measures the actual
     Shannon entropy observed per character position across all samples
     and sums it. This is a HEURISTIC bounded by sample size (collecting
     N samples can observe at most log2(N) bits of entropy per position
     no matter how random the real generator is) -- reported as Medium/
     High rather than Critical, and listed in cvss_scorer.py's
     _PROBABILISTIC_NAMES, the same honesty-of-confidence treatment
     sqli_scanner.py's time-based check and ssrf_tester.py's suggestive
     tier already get in this codebase. More samples would narrow this
     further; this is a real signal at the sample size actually collected,
     not a definitive crack.
"""

import sys
import os
import re
import math
import time
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule, discover_forms, CSRF_NAME_HINTS

SAMPLE_COUNT = 20
MIN_SAMPLES_FOR_ANALYSIS = 8  # fewer than this and every check below is too noisy to trust

# A digit run this short is too likely to be a coincidental match inside an
# otherwise-random token; this range covers Unix seconds (10 digits through
# year ~2286) and Unix milliseconds (13 digits) without casting so wide a
# net that ordinary numeric IDs start matching by chance.
_TIMESTAMP_DIGIT_RUN = re.compile(r"\d{9,13}")
_TIMESTAMP_WINDOW_SECONDS = 300  # generous clock-skew/request-latency allowance


def _shannon_entropy_bits(symbols):
    """Shannon entropy (bits) of the distribution of `symbols` (a list of
    single characters or tokens)."""
    if not symbols:
        return 0.0
    counts = {}
    for s in symbols:
        counts[s] = counts.get(s, 0) + 1
    n = len(symbols)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _positional_entropy_bits(samples):
    """Sum of per-position Shannon entropy across equal-length samples.
    Returns None if samples aren't all the same length (nothing meaningful
    to align position-by-position)."""
    lengths = {len(s) for s in samples}
    if len(lengths) != 1:
        return None
    length = lengths.pop()
    if length == 0:
        return 0.0
    total = 0.0
    for i in range(length):
        total += _shannon_entropy_bits([s[i] for s in samples])
    return total


def _check_duplicates(samples):
    seen = set()
    for s in samples:
        if s in seen:
            return s
        seen.add(s)
    return None


def _duplicate_is_surprising(samples):
    """
    A duplicate is only real evidence of weak randomness if it's actually
    unlikely to happen by chance given the token's OWN observed value
    space. A small output range makes a collision likely by chance alone
    even from a correct CSPRNG -- confirmed empirically against OWASP
    Benchmark's own "safe" weakrand test cases, several of which call
    SecureRandom.nextInt(99) (only 99 possible outputs): collecting 10
    samples collided purely by the birthday effect, which the original
    "any duplicate = Critical" rule reported as a false positive.

    Estimates the apparent value space from what was actually observed
    (numeric range for all-digit samples; alphabet-size^shortest-length for
    opaque samples -- using the SHORTEST sample's length is deliberately
    conservative, since it can only UNDER-estimate the true space, never
    make a real collision look less surprising than it is), then applies
    the birthday approximation P(>=1 collision) ~= 1 - exp(-n(n-1)/(2m)).
    Only treated as surprising -- i.e. worth reporting -- if a perfect RNG
    over that observed space would produce this collision less than 1% of
    the time.
    """
    n = len(samples)
    if n < 2:
        return False
    try:
        values = [int(s) for s in samples]
        observed_space = max(1, max(values) - min(values) + 1)
    except ValueError:
        alphabet_size = len({ch for s in samples for ch in s}) or 1
        min_len = min(len(s) for s in samples) if samples else 0
        observed_space = max(1, alphabet_size ** min_len) if min_len else 1
    collision_prob = 1 - math.exp(-n * (n - 1) / (2 * observed_space))
    return collision_prob < 0.01


def _check_sequential(samples):
    """True if every sample is a pure non-negative integer and consecutive
    SORTED values differ by a small, consistent gap -- the signature of a
    counter, not a PRNG. Requires at least 3 distinct values to be
    meaningful (2 points always have "one gap")."""
    try:
        values = sorted(int(s) for s in samples)
    except ValueError:
        return None
    distinct = sorted(set(values))
    if len(distinct) < 3:
        return None
    gaps = [distinct[i + 1] - distinct[i] for i in range(len(distinct) - 1)]
    if max(gaps) <= 5 and (max(gaps) - min(gaps)) <= 2:
        return {"min": distinct[0], "max": distinct[-1], "gaps": gaps}
    return None


def _check_timestamp_correlation(samples_with_time):
    """samples_with_time: list of (token_value, capture_unix_time). Returns
    the fraction of samples whose embedded digit run matches their own
    capture time (as seconds or milliseconds) within the allowed window."""
    hits = 0
    for value, captured_at in samples_with_time:
        matched = False
        for run in _TIMESTAMP_DIGIT_RUN.findall(value):
            candidate = int(run)
            for divisor in (1, 1000):  # treat the run as seconds, then as milliseconds
                as_seconds = candidate / divisor
                if abs(as_seconds - captured_at) <= _TIMESTAMP_WINDOW_SECONDS:
                    matched = True
                    break
            if matched:
                break
        if matched:
            hits += 1
    return hits / len(samples_with_time) if samples_with_time else 0.0


class WeakRandomnessTesterModule(BaseModule):
    """
    Module: Weak Randomness Tester.
    Collects independent samples of session cookies and CSRF tokens and
    checks them for predictability (duplication, sequential counters,
    timestamp-derived values, low observed entropy).
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("randomness_timeout", 10)
        self.sample_count = self.config.get("randomness_sample_count", SAMPLE_COUNT)

    @property
    def display_name(self):
        return "Weak Randomness Tester"

    def _fresh_session(self):
        """A brand-new, independent session -- no state carries over
        between samples (that independence is what every statistical check
        in this module relies on). Still applies the operator's own
        configured session_cookie, if any, exactly like BaseModule.
        get_http_session() does for every other module -- that's a
        constant, externally-supplied credential, not state accumulated
        BY the test itself, so reusing the same static value on every
        sample doesn't compromise independence. Needed because the
        vulnerable page/action itself may require authentication: found
        via real-world validation that an unauthenticated request to
        DVWA's own Weak Session IDs page gets redirected to login and
        never reaches the real vulnerable code path at all."""
        s = requests.Session()
        s.headers.update({"User-Agent": "Mozilla/5.0 (Nyxel Weak Randomness Tester)"})
        cookie_str = self.config.get("session_cookie", "")
        if cookie_str:
            cookies = {}
            for chunk in cookie_str.split(";"):
                chunk = chunk.strip()
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    cookies[k.strip()] = v.strip()
            if cookies:
                requests.utils.add_dict_to_cookiejar(s.cookies, cookies)
        return s

    def _fresh_get(self, url):
        """A single independent request -- see _fresh_session."""
        with self._fresh_session() as s:
            return s.get(url, timeout=self.req_timeout, verify=False)

    def _fresh_post(self, url):
        """Same independence guarantee as _fresh_get, but POST with an
        empty body -- some 'generate a new token' actions (a button click
        with no named form fields at all) only issue their cookie on POST,
        never on a plain page load. Found via real-world validation: DVWA's
        own Weak Session IDs page sets its cookie exclusively via POST, and
        its form has zero named inputs (just an unnamed submit button), so
        there's nothing for a field-based form submission to even target --
        the empty-body POST itself is what triggers it."""
        with self._fresh_session() as s:
            return s.post(url, timeout=self.req_timeout, verify=False)

    def _collect_cookie_samples(self, url):
        """One (name, [(value, captured_at), ...]) list per cookie name the
        server sets on a fresh, unauthenticated request -- tries both GET
        and POST per sample since which method actually issues the cookie
        varies by target (see _fresh_post)."""
        per_cookie = {}
        for _ in range(self.sample_count):
            for fetch in (self._fresh_get, self._fresh_post):
                try:
                    resp = fetch(url)
                except requests.RequestException:
                    continue
                captured_at = time.time()
                for name, value in resp.cookies.items():
                    per_cookie.setdefault(name, []).append((value, captured_at))
        return per_cookie

    def _collect_csrf_samples(self, url):
        """One (field_name, [(value, captured_at), ...]) list per hidden
        CSRF-looking field discovered on the page, resampled fresh each time
        (CSRF tokens are commonly tied to a fresh session, so each sample
        needs its own independent request/session the same as cookies)."""
        per_field = {}
        for _ in range(self.sample_count):
            try:
                with self._fresh_session() as s:
                    forms = discover_forms(s, url, timeout=self.req_timeout)
            except Exception:
                continue
            captured_at = time.time()
            for form in forms:
                for name, value in form["base_data"].items():
                    if any(hint in name.lower() for hint in CSRF_NAME_HINTS) and value:
                        per_field.setdefault(name, []).append((value, captured_at))
        return per_field

    def _analyze(self, label, samples_with_time):
        """Runs all four checks against one token source's samples and
        returns a finding dict, or None if nothing predictable was found."""
        if len(samples_with_time) < MIN_SAMPLES_FOR_ANALYSIS:
            return None
        values = [v for v, _ in samples_with_time]

        dup = _check_duplicates(values)
        if dup is not None and _duplicate_is_surprising(values):
            finding = {
                "type": "duplicate", "source": label,
                "sample_count": len(values),
                "note": "Two independent, unrelated requests received the identical token value.",
            }
            self.log_poc_event(
                "Weak_Randomness_Duplicate",
                {"url": self.target, "method": "GET"},
                f"'{label}' reused the identical value across independent requests (sampled {len(values)})",
                severity="Critical"
            )
            return finding

        seq = _check_sequential(values)
        if seq is not None:
            finding = {
                "type": "sequential", "source": label,
                "sample_count": len(values), "range": seq,
            }
            self.log_poc_event(
                "Weak_Randomness_Sequential",
                {"url": self.target, "method": "GET"},
                f"'{label}' values are sequential/counter-like across {len(values)} samples "
                f"(range {seq['min']}–{seq['max']}, gaps {seq['gaps']})",
                severity="Critical"
            )
            return finding

        ts_fraction = _check_timestamp_correlation(samples_with_time)
        if ts_fraction >= 0.7:
            finding = {
                "type": "timestamp_correlated", "source": label,
                "sample_count": len(values), "correlated_fraction": round(ts_fraction, 2),
            }
            self.log_poc_event(
                "Weak_Randomness_Timestamp",
                {"url": self.target, "method": "GET"},
                f"'{label}' contains a digit run matching its own request time in "
                f"{round(ts_fraction * 100)}% of {len(values)} samples — token appears time-seeded",
                severity="High"
            )
            return finding

        bits = _positional_entropy_bits(values)
        if bits is not None:
            # With N samples, the best a position's observed entropy can
            # reach is log2(N) bits, however random the real generator is —
            # thresholds are set relative to that ceiling, not an absolute
            # cryptographic bar, which is why this check is reported as a
            # probabilistic signal (see cvss_scorer._PROBABILISTIC_NAMES).
            ceiling = len(values[0]) * math.log2(len(values)) if values and len(values) > 1 else 0
            if ceiling > 0 and bits < ceiling * 0.5:
                severity = "High" if bits < ceiling * 0.25 else "Medium"
                finding = {
                    "type": "low_entropy", "source": label,
                    "sample_count": len(values),
                    "observed_entropy_bits": round(bits, 1),
                    "sample_size_ceiling_bits": round(ceiling, 1),
                }
                self.log_poc_event(
                    "Weak_Randomness_Low_Entropy",
                    {"url": self.target, "method": "GET"},
                    f"'{label}' shows only {round(bits, 1)} bits of observed entropy across "
                    f"{len(values)} samples (sample-size ceiling {round(ceiling, 1)} bits) — "
                    f"several character positions barely vary",
                    severity=severity
                )
                return finding
        return None

    def run(self):
        print(f"    [Weak Randomness Tester] Collecting {self.sample_count} independent samples "
              f"per token source on {self.target}...")

        all_findings = {
            "cookie_findings": [],
            "csrf_findings": [],
            "summary": "",
        }

        cookie_samples = self._collect_cookie_samples(self.target)
        for cookie_name, samples in cookie_samples.items():
            finding = self._analyze(f"cookie:{cookie_name}", samples)
            if finding:
                all_findings["cookie_findings"].append(finding)

        csrf_samples = self._collect_csrf_samples(self.target)
        for field_name, samples in csrf_samples.items():
            finding = self._analyze(f"csrf_field:{field_name}", samples)
            if finding:
                all_findings["csrf_findings"].append(finding)

        print(f"    [Weak Randomness Tester] Analyzed {len(cookie_samples)} cookie source(s) and "
              f"{len(csrf_samples)} CSRF field source(s).")

        total = len(all_findings["cookie_findings"]) + len(all_findings["csrf_findings"])
        if total > 0:
            all_findings["summary"] = f"Found {total} weak/predictable token source(s)"
            all_findings["vulnerable"] = True
        else:
            all_findings["summary"] = "No weak randomness detected in sampled tokens"
            all_findings["vulnerable"] = False

        self.results = all_findings
        return self.results
