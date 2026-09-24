"""
Module 4: Breaking Point Analyzer.

This is deliberately NOT a standalone attack module you tick a checkbox for
— it doesn't send any requests of its own. It's a post-scan analysis pass
over the raw results *other* modules already collected during this scan
(api_abuse_tester's rate-limit stress test, credential_stuffer's/
dictionary_attack's timed login attempts), looking for the exact point
where a defense mechanism started reacting (a "breaking point") and
whatever knock-on effects show up in the same data (a "cascading effect").

Earlier in this codebase, "Breaking Point Analyzer" was a checkbox in the
dashboard UI that was silently wired to run the rainbow-table hash-cracking
module instead — completely unrelated, and a real integrity bug (the report
claimed a breaking-point analysis ran when it hadn't). This module replaces
that mapping with something that actually does what the name says, using
only data genuinely available from a scan.

Scope/honesty note: this is intentionally a *conservative* implementation.
It reports a breaking point only when the underlying module data gives an
actual, attributable signal (e.g. a 429 appeared after N requests, or a
RATE_LIMITED entry appeared in a timed attempt log). It does not invent
timing/threshold numbers when the data doesn't support them — in that case
it says so explicitly rather than guessing.
"""
from typing import Any, Dict, List, Optional


def _analyze_api_abuse(mod_name: str, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """api_abuse_tester.py's execute_stress_test() records volume, rps,
    duration_sec, and status_distribution (a Counter of HTTP status -> count)
    for a burst of concurrent requests. If 429s appear, we know rate
    limiting activated somewhere in that burst; if we also have a
    first-bypass PoC event timestamp-equivalent (completed_requests), we can
    give an approximate "N requests in" figure."""
    rl = result.get("rate_limit_test")
    if not isinstance(rl, dict):
        return None
    dist = rl.get("status_distribution", {})
    volume = rl.get("volume", 0)
    rps = rl.get("rps", 0)
    count_429 = dist.get(429, dist.get("429", 0))
    count_403 = dist.get(403, dist.get("403", 0))
    count_5xx = sum(v for k, v in dist.items() if str(k).isdigit() and int(k) >= 500)

    if count_429 or count_403 or count_5xx:
        what = "Rate limiter (HTTP 429)" if count_429 else (
            "WAF/access control (HTTP 403)" if count_403 else "Backend (5xx errors under load)")
        cascading = []
        if count_5xx and (count_429 or count_403):
            cascading.append("blocking responses (429/403) observed alongside 5xx server errors — "
                              "the defense layer and the backend both showed strain under the same burst")
        if rps:
            cascading.append(f"sustained throughput during the burst: ~{rps} req/s across {volume} requests")
        return {
            "what_broke": what,
            "module": mod_name,
            "threshold": f"somewhere within {volume} requests at ~{rps} req/s (exact request-by-request "
                         f"ordering isn't recorded by this module, so this is a burst-level bound, not a "
                         f"precise Nth-request figure)",
            "status_distribution": dist,
            "cascading_effects": cascading or ["no additional signal recorded"],
        }

    return {
        "what_broke": None,
        "module": mod_name,
        "threshold": f"no blocking response (429/403/5xx) seen across {volume} requests at ~{rps} req/s — "
                     f"either no rate limiting exists, or its threshold is higher than this test's volume",
        "cascading_effects": [],
    }


def _analyze_timed_attempts(mod_name: str, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """credential_stuffer_wrapper.py / dictionary_attack_wrapper.py both
    expose a per-attempt log. credential_stuffer's entries carry an HTTP
    status (and, since the fix that made 429s visible, a RATE_LIMITED
    result); dictionary_attack's entries are just (password, status_str)
    pairs with no HTTP status, so we can only report on the former."""
    details = result.get("details")
    if not isinstance(details, list) or not details:
        return None

    first_block_index = None
    first_block_status = None
    for i, entry in enumerate(details, start=1):
        if not isinstance(entry, dict):
            continue
        status = entry.get("status")
        res = entry.get("result", "")
        if res == "RATE_LIMITED" or status in (429, 403):
            first_block_index = i
            first_block_status = status or "blocked"
            break

    if first_block_index is None:
        return {
            "what_broke": None,
            "module": mod_name,
            "threshold": f"no rate-limit/blocking response seen across {len(details)} timed login attempts",
            "cascading_effects": [],
        }

    return {
        "what_broke": f"Authentication rate limiter (HTTP {first_block_status})",
        "module": mod_name,
        "threshold": f"{first_block_index} attempts",
        "cascading_effects": [f"remaining {len(details) - first_block_index} attempts occurred after the "
                               f"first block signal — check module logs for whether the attack backed off "
                               f"or kept hammering a defense that had already activated"],
    }


# Which modules we know how to read, and how. Anything not listed here is
# skipped — we do not guess at breaking points from data shapes we haven't
# actually verified.
_ANALYZERS = {
    "API Abuse Tester": _analyze_api_abuse,
    "Credential Stuffer": _analyze_timed_attempts,
    "Dictionary Attack": _analyze_timed_attempts,
}


def analyze_breaking_points(all_results: Dict[str, Any]) -> Dict[str, Any]:
    """Run every applicable analyzer over this scan's already-collected
    module results. Returns a dict suitable for inclusion directly in the
    scan's all_results (under the "Breaking Point Analyzer" key) so it
    flows through the existing JSON/PDF report pipeline like any other
    module's output."""
    findings: List[Dict[str, Any]] = []
    for mod_name, analyzer in _ANALYZERS.items():
        result = all_results.get(mod_name)
        if not isinstance(result, dict):
            continue
        analysis = analyzer(mod_name, result)
        if analysis:
            findings.append(analysis)

    breaking_points = [f for f in findings if f.get("what_broke")]

    if not findings:
        summary = ("No source data was available from this scan to analyze (Breaking Point Analyzer "
                    "currently reads output from API Abuse Tester, Credential Stuffer, and Dictionary "
                    "Attack — none of those ran, or none produced usable per-attempt data).")
    elif not breaking_points:
        summary = ("Ran analysis against " + ", ".join(f["module"] for f in findings) +
                    " — no defense activation (rate limiting / blocking) was observed in any of them "
                    "within the volume this scan tested.")
    else:
        summary = (f"Identified {len(breaking_points)} breaking point(s) across "
                   + ", ".join(f["module"] for f in breaking_points) + ".")

    return {
        "summary": summary,
        "breaking_points": breaking_points,
        "all_module_analysis": findings,
    }
