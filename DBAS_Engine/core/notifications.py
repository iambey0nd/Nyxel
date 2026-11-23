"""
Sends a scan-completion notification to every active NotificationIntegration
whose min_severity threshold the scan's actual result meets. Two payload
shapes: 'slack' (Slack incoming-webhook blocks) and 'webhook' (a plain JSON
body for anything else). See core/auth/models.py's NotificationIntegration
docstring for why these two, not more, exist right now.
"""
import requests

_REQUEST_TIMEOUT = 10

_SEVERITY_EMOJI = {"Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Info": "⚪"}


class NotificationError(Exception):
    pass


def _slack_payload(target: str, scan_id: str, summary: dict, dashboard_url: str) -> dict:
    risk = summary.get("risk_rating", "INFO")
    total = summary.get("total_findings", 0)
    emoji = _SEVERITY_EMOJI.get(risk.capitalize(), "⚪")
    counts_line = " · ".join(
        f"{summary.get(k, 0)} {k}" for k in ("critical", "high", "medium", "low") if summary.get(k, 0) > 0
    ) or "no findings"
    return {
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"{emoji} *Nyxel scan complete* — `{target}`\n"
                            f"Risk: *{risk}* · {total} finding(s) ({counts_line})",
                },
            },
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f"<{dashboard_url}/scan/{scan_id}/report|View full report>"}],
            },
        ]
    }


def _webhook_payload(target: str, scan_id: str, summary: dict, dashboard_url: str) -> dict:
    return {
        "event": "scan.completed",
        "target": target,
        "scan_id": scan_id,
        "risk_rating": summary.get("risk_rating"),
        "total_findings": summary.get("total_findings", 0),
        "critical": summary.get("critical", 0),
        "high": summary.get("high", 0),
        "medium": summary.get("medium", 0),
        "low": summary.get("low", 0),
        "report_url": f"{dashboard_url}/scan/{scan_id}/report",
    }


def build_payload(integration_type: str, target: str, scan_id: str, summary: dict, dashboard_url: str) -> dict:
    if integration_type == "slack":
        return _slack_payload(target, scan_id, summary, dashboard_url)
    return _webhook_payload(target, scan_id, summary, dashboard_url)


def send(integration_type: str, url: str, target: str, scan_id: str, summary: dict, dashboard_url: str) -> None:
    """POSTs the notification. Raises NotificationError on any failure
    (bad URL, non-2xx response, timeout) -- the caller is responsible for
    recording that on the integration row (last_status/last_error) rather
    than this function silently swallowing it, so a broken webhook is
    visible in the Integrations page instead of just quietly never firing."""
    check_destination(url)
    payload = build_payload(integration_type, target, scan_id, summary, dashboard_url)
    try:
        # No redirects: a 3xx to an internal address would bypass check_destination.
        resp = requests.post(url, json=payload, timeout=_REQUEST_TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        # The exception text includes the full URL; a webhook URL's path
        # is its secret, and this message is stored and shown in the UI.
        raise NotificationError(f"Request failed ({type(e).__name__}).")
    if not resp.ok:
        raise NotificationError(f"Webhook returned HTTP {resp.status_code} {resp.reason}.")


def check_destination(url: str) -> None:
    """Webhook URLs are user-supplied and POSTed to from the server, so they
    get the same destination policy as scan targets (core/target_policy.py):
    no link-local/metadata, and no internal addresses unless allowed."""
    from urllib.parse import urlparse
    from core.target_policy import check_target_host, TargetPolicyError
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise NotificationError("Webhook URL must be an http(s) URL with a host.")
    try:
        check_target_host(parsed.hostname)
    except TargetPolicyError as e:
        raise NotificationError(str(e))
