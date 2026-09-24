"""
BASReporter — Bot Attack Simulation Report Generator
Produces:
  - BAS_REPORT.json       : Machine-readable full event log + statistics
  - BAS_ASSESSMENT.md     : Human-readable defense assessment with recommendations
"""

import json
import datetime
from pathlib import Path


# ─── Recommendation Templates ─────────────────────────────────────────────────
# Per detection event type — concrete recommendation for the target's defenders

RECOMMENDATIONS = {
    "BLOCKED": {
        "title": "IP / Rule-Based Blocking",
        "finding": "The server is applying static block rules (IP blacklists or WAF rules).",
        "recommendation": (
            "Static blocking is effective but insufficient alone. "
            "A sophisticated attacker can rotate IPs via residential proxies. "
            "Pair IP blocking with behavioral scoring (request pattern analysis, JA3 fingerprinting) "
            "so that even fresh IPs are scored and blocked based on behavior, not just origin."
        ),
    },
    "RATE_LIMITED": {
        "title": "Rate Limiting",
        "finding": "The server triggered HTTP 429 rate limiting during the test.",
        "recommendation": (
            "Rate limiting was detected and triggered. However, the scraper adapted by "
            "reducing request frequency and bypassed it. "
            "Recommendation: Implement a token bucket algorithm with burst tolerance of ≤5 requests, "
            "combined with sliding window rate limiting (e.g. 10 req/min per IP). "
            "Also consider progressive delays before blocking — add CAPTCHAs at intermediate thresholds "
            "rather than jumping straight to a hard 429."
        ),
    },
    "WAF_CHALLENGE": {
        "title": "WAF / Bot Challenge",
        "finding": "A WAF challenge page (CAPTCHA or JavaScript challenge) was served.",
        "recommendation": (
            "WAF challenges are one of the strongest defenses. "
            "If bypassed in this test, it indicates the challenge is solvable by a headless browser "
            "with stealth injection (playwright-stealth). "
            "Recommendation: Use invisible CAPTCHA providers that score behavior over time (e.g. Cloudflare Turnstile, "
            "hCaptcha Enterprise) rather than visible image-based CAPTCHAs. "
            "Also implement mouse-movement and scroll analysis before presenting challenges."
        ),
    },
    "BOT_SCORE_TRIGGERED": {
        "title": "Behavioral Bot Scoring",
        "finding": "A bot score header was detected in the response (Datadome, PerimeterX, or Kasada).",
        "recommendation": (
            "Bot scoring is active and working — the system identified this scraper as suspicious. "
            "This is a strong defense layer. "
            "Recommendation: Ensure the bot score threshold for blocking is appropriately tuned. "
            "If the scraper was not blocked despite a high score, lower the block threshold. "
            "Additionally, feed bot scores into a centralized SIEM for trend analysis across IPs and sessions."
        ),
    },
    "SOFT_BLOCK": {
        "title": "Soft / Silent Block (HTTP 200)",
        "finding": "Content was silently replaced with a block page despite returning HTTP 200.",
        "recommendation": (
            "Silent blocking (serving fake content or error pages as HTTP 200) is a valid honeypot technique. "
            "However, our scraper detected this via body content analysis. "
            "Recommendation: Introduce data poisoning in silent blocks — serve plausible but slightly wrong data "
            "to waste the attacker's time rather than alerting them that blocking is occurring."
        ),
    },
    "SESSION_INVALIDATED": {
        "title": "Session Invalidation",
        "finding": "The server reset session tokens or cookies mid-crawl.",
        "recommendation": (
            "Session invalidation is effective at breaking long-running scraping sessions. "
            "Recommendation: Pair session invalidation with IP reputation scoring. "
            "When a session is invalidated due to suspicious behavior, flag the source IP for "
            "elevated scrutiny on any future sessions originating from the same subnet."
        ),
    },
}


class BASReporter:
    """
    Generates the BAS assessment report from DetectionTracker summary data.
    """

    def __init__(self, mission_folder: str):
        self.mission_folder = Path(mission_folder)

    def generate(self, tracker_summary: dict, evasion_stats: dict, target_url: str):
        """Write BAS_REPORT.json and BAS_ASSESSMENT.md."""
        self._write_json(tracker_summary, evasion_stats, target_url)
        self._write_markdown(tracker_summary, evasion_stats, target_url)

    # ── JSON ──────────────────────────────────────────────────────────────────

    def _write_json(self, summary: dict, evasion: dict, target_url: str):
        report = {
            "bas_mission": {
                "target":    target_url,
                "generated": str(datetime.datetime.now()),
                "mode":      "BAS (Bot Attack Simulation)",
            },
            "evasion_stats":  evasion,
            "detection_stats": {k: v for k, v in summary.items() if k != "all_events"},
            "events":          summary.get("all_events", []),
        }
        path = self.mission_folder / "BAS_REPORT.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4, ensure_ascii=False)
        print(f"[BASReporter] JSON report → {path}")

    # ── Markdown ──────────────────────────────────────────────────────────────

    def _write_markdown(self, summary: dict, evasion: dict, target_url: str):
        lines = []
        now   = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")

        pages_before = summary.get("pages_before_first_detection")
        total_pages  = summary.get("total_pages_processed", 0)
        total_events = summary.get("total_detection_events", 0)
        bypass_rate  = summary.get("bypass_success_rate_pct", 100.0)
        events       = summary.get("all_events", [])
        by_type      = summary.get("events_by_type", {})
        strategies   = summary.get("bypass_strategies", {})

        # ── Header
        lines += [
            f"# APEX-COLLECTOR — BAS Defense Assessment",
            f"",
            f"**Target**: `{target_url}`  ",
            f"**Generated**: {now}  ",
            f"**Mode**: Bot Attack Simulation (auto-escalating: AGGRESSIVE → STEALTH)",
            f"",
            f"---",
            f"",
        ]

        # ── 1. Executive Summary
        lines += ["## 1. Executive Summary", ""]
        if pages_before is None or total_events == 0:
            lines.append(f"✅ **No detection events recorded** across all {total_pages} pages scraped.")
            lines.append("The target has **no effective anti-bot defenses** detectable by this test.")
        else:
            lines += [
                f"| Metric | Value |",
                f"|--------|-------|",
                f"| Pages scraped total | {total_pages} |",
                f"| Pages before **first** detection | {pages_before} |",
                f"| Total detection events | {total_events} |",
                f"| Successful bypasses | {summary.get('bypassed_count', 0)} / {total_events} |",
                f"| Bypass success rate | **{bypass_rate}%** |",
                f"| Hard blocks (could not bypass) | {summary.get('hard_block_count', 0)} |",
                f"| UA rotations performed | {evasion.get('session_rotations', 0)} |",
                f"| Final evasion phase | {evasion.get('final_profile', 'N/A')} |",
                f"",
            ]
        lines.append("")

        # ── 2. Defense Mechanisms Detected
        lines += ["## 2. Defense Mechanisms Detected", ""]
        if not by_type:
            lines.append("No active defense mechanisms were triggered during this test.")
        else:
            lines.append("| Defense Type | Times Triggered |")
            lines.append("|---|---|")
            for evt_type, count in by_type.items():
                lines.append(f"| {evt_type} | {count} |")
        lines.append("")

        # ── 3. Successful Bypass Strategies
        lines += ["## 3. Successful Bypass Strategies", ""]
        successful = {k: v for k, v in strategies.items() if v.get("successes", 0) > 0}
        if not successful:
            lines.append("No bypasses were successfully performed during this test.")
        else:
            for strategy, data in successful.items():
                lines.append(f"- **{strategy}**: {data['successes']}/{data['attempts']} attempts succeeded")
        lines.append("")

        # ── 4. Failed Bypass Attempts
        lines += ["## 4. Failed Bypass Attempts / Hard Blocks", ""]
        failed = {k: v for k, v in strategies.items() if v.get("successes", 0) == 0 and v.get("attempts", 0) > 0}
        hard   = [e for e in events if e.get("bypass_attempted") == "HARD_BLOCK"]
        if not failed and not hard:
            lines.append("All bypass attempts were successful.")
        else:
            for strategy, data in failed.items():
                lines.append(f"- **{strategy}**: 0/{data['attempts']} attempts succeeded")
            for e in hard:
                lines.append(f"- Hard block on page {e['page_number']}: `{e['url']}`")
        lines.append("")

        # ── 5. Vulnerability Assessment
        lines += ["## 5. Vulnerability Assessment", ""]
        if not by_type:
            lines.append("> ⚠️  **CRITICAL**: No bot defenses detected. The target is entirely open to automated scraping.")
        else:
            bypassed_types = {
                e["event_type"] for e in events if e.get("bypass_succeeded")
            }
            hard_types = {
                e["event_type"] for e in events if e.get("bypass_attempted") == "HARD_BLOCK"
            }
            lines.append("| Defense | Status |")
            lines.append("|---------|--------|")
            for evt_type in by_type:
                if evt_type in hard_types:
                    lines.append(f"| {evt_type} | 🔴 Could not bypass — STRONG |")
                elif evt_type in bypassed_types:
                    lines.append(f"| {evt_type} | 🟡 Bypassable — NEEDS IMPROVEMENT |")
                else:
                    lines.append(f"| {evt_type} | 🟠 Detected but bypass not attempted |")
        lines.append("")

        # ── 6. Recommendations
        lines += ["## 6. Recommendations", ""]
        if not by_type:
            lines += [
                "### Immediate Action Required",
                "",
                "The target currently has **no detectable anti-bot protections**. "
                "We recommend implementing:",
                "",
                "1. **Rate Limiting**: Implement token-bucket rate limiting (≤10 req/min per IP)",
                "2. **WAF Integration**: Deploy Cloudflare, AWS WAF, or Akamai in front of the application",
                "3. **Bot Management**: Integrate a bot management platform (Datadome, PerimeterX, Kasada)",
                "4. **JA3 Fingerprinting**: Validate TLS fingerprints to block non-browser HTTP clients",
                "5. **Behavioral Analysis**: Track scroll patterns, mouse movement, and timing entropy",
            ]
        else:
            for evt_type in by_type:
                rec = RECOMMENDATIONS.get(evt_type)
                if rec:
                    lines += [
                        f"### {rec['title']}",
                        "",
                        f"**Finding**: {rec['finding']}",
                        "",
                        f"**Recommendation**: {rec['recommendation']}",
                        "",
                    ]
        lines += ["", "---", "", "_Report generated by APEX-COLLECTOR v4.0 BAS Mode_"]

        path = self.mission_folder / "BAS_ASSESSMENT.md"
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(f"[BASReporter] Assessment report → {path}")
