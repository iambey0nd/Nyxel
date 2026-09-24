"""
report_generator.py
Generates a self-contained HTML report from an EvalReport.
"""

from dataclasses import asdict
from html import escape as _esc


def generate_html(report) -> str:
    d = asdict(report) if not isinstance(report, dict) else report

    score   = d["overall_score"]
    acc     = d["detection_accuracy_pct"]
    fpr     = d["false_positive_rate_pct"]
    fnr     = d["false_negative_rate_pct"]
    cap     = d["captcha_effectiveness_score"]
    js_s    = d["js_challenge_score"]
    her     = d["humanized_evasion_rate_pct"]
    h_runs  = d["humanized_runs"]
    h_evd   = d["humanized_evaded"]
    # SECURITY: url, probe labels/errors, and recommendation text can carry
    # values ultimately derived from the scanned target (e.g. an echoed
    # title/body snippet) or free text. This report is a client-facing HTML
    # file that may be opened directly in a browser, so escape everything
    # that isn't a fixed enum/number before interpolating it into markup —
    # otherwise a malicious target could stored-XSS its own pentest report.
    prot    = [_esc(str(p)) for p in d["protections_detected"]]
    recs    = [_esc(str(r)) for r in d["recommendations"]]
    probes  = d["probes"]
    url     = _esc(str(d["url"]))

    score_color  = "#27500A" if score >= 70 else "#854F0B" if score >= 40 else "#A32D2D"
    score_bg     = "#EAF3DE" if score >= 70 else "#FAEEDA" if score >= 40 else "#FCEBEB"
    verdict_text = "Strong"  if score >= 70 else "Moderate" if score >= 40 else "Weak"

    # Probe rows
    def tier_badge(tier):
        colors = {0:"#E1F5EE:#0F6E56", 1:"#FCEBEB:#A32D2D", 2:"#FAEEDA:#854F0B",
                  3:"#FCEBEB:#7A2020", 4:"#E6F1FB:#185FA5", 5:"#EEEDFE:#3C3489"}
        bg, fg = colors.get(tier, "#F1EFE8:#5F5E5A").split(":")
        label = {0:"Baseline",1:"Tier 1",2:"Tier 2",3:"Tier 3",4:"Tier 4",5:"Humanized"}.get(tier, f"T{tier}")
        return f'<span style="background:{bg};color:{fg};font-size:11px;padding:2px 8px;border-radius:4px;font-weight:500;">{label}</span>'

    rows = ""
    for p in probes:
        if p["is_human"]:
            outcome_color, outcome = "#27500A", "✓ Human allowed"
        elif p["detected"]:
            outcome_color, outcome = "#27500A", "✓ Detected"
        elif p["false_negative"]:
            outcome_color, outcome = "#A32D2D", "✗ Evaded"
        elif p["false_positive"]:
            outcome_color, outcome = "#854F0B", "⚠ False positive"
        else:
            outcome_color, outcome = "#888", "—"

        status_str = str(p["status_code"]) if p["status_code"] else (p["error"] or "—")
        cap_type = p["captcha_type"] if p["captcha_type"] != "none" else "—"
        js_type  = p["js_challenge_type"] if p["js_challenge_type"] not in ("none", "detected") else ("detected" if p["js_challenge_type"] == "detected" else "—")

        rows += f"""
        <tr>
          <td>{tier_badge(p['tier'])}</td>
          <td style="font-size:13px;">{_esc(str(p['label']))}</td>
          <td style="font-size:13px;">{_esc(status_str)}</td>
          <td style="font-size:13px;">{p['response_ms']}ms</td>
          <td style="font-size:13px;font-weight:500;color:{outcome_color};">{outcome}</td>
          <td style="font-size:12px;color:#888;">{_esc(str(cap_type))}</td>
          <td style="font-size:12px;color:#888;">{_esc(str(js_type))}</td>
        </tr>"""

    # Protection badges
    prot_badges = "".join(
        f'<span style="background:#E6F1FB;color:#0C447C;font-size:12px;padding:3px 10px;border-radius:6px;margin:2px;display:inline-block;">{p}</span>'
        for p in prot
    ) or '<span style="color:#888;font-size:13px;">None detected</span>'

    # Rec list
    rec_items = "".join(f"<li style='padding:6px 0;font-size:14px;line-height:1.6;'>{r}</li>" for r in recs)

    # Score ring SVG
    circ  = 2 * 3.14159 * 44
    offset = circ - (score / 100) * circ

    humanized_row = ""
    if h_runs > 0:
        her_color = "#27500A" if her < 30 else "#854F0B" if her < 60 else "#A32D2D"
        humanized_row = f"""
        <div class="metric-card">
          <div class="metric-label">Humanized evasion</div>
          <div class="metric-val" style="color:{her_color};">{her}%</div>
          <div style="font-size:12px;color:#888;">{h_evd}/{h_runs} runs evaded</div>
        </div>"""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bot Detection Report — {url}</title>
<style>
  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
          background: #f5f5f3; color: #1a1a18; padding: 2rem; }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ font-size: 22px; font-weight: 500; margin-bottom: 4px; }}
  .url {{ font-size: 14px; color: #888; margin-bottom: 2rem; }}
  h2 {{ font-size: 16px; font-weight: 500; margin: 2rem 0 1rem; }}
  .top {{ display: flex; align-items: center; gap: 2rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .ring-wrap {{ text-align: center; }}
  .metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px,1fr)); gap: 10px; flex: 1; }}
  .metric-card {{ background: #fff; border: 0.5px solid #e0ddd5; border-radius: 10px; padding: 14px 16px; }}
  .metric-label {{ font-size: 12px; color: #888; margin-bottom: 6px; }}
  .metric-val {{ font-size: 24px; font-weight: 500; }}
  .verdict-card {{ background: {score_bg}; border-color: {score_color}; text-align: center; }}
  .verdict-card .metric-val {{ color: {score_color}; font-size: 36px; }}
  .prot-wrap {{ margin-bottom: 2rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff;
           border-radius: 12px; overflow: hidden;
           box-shadow: 0 0 0 0.5px #e0ddd5; font-size: 14px; }}
  th {{ background: #f5f5f3; padding: 10px 14px; text-align: left;
        font-size: 11px; font-weight: 500; color: #888; text-transform: uppercase; letter-spacing: 0.3px; }}
  td {{ padding: 10px 14px; border-top: 0.5px solid #e0ddd5; }}
  .recs {{ background: #fff; border: 0.5px solid #e0ddd5; border-radius: 12px; padding: 1rem 1.5rem; }}
  .recs ol {{ padding-left: 1.2rem; }}
  footer {{ margin-top: 3rem; font-size: 12px; color: #aaa; text-align: center; }}
</style>
</head>
<body>
<div class="wrap">

<h1>Module 7 — Bot Detection Evaluator</h1>
<p class="url">{url}</p>

<div class="top">
  <div class="ring-wrap">
    <svg width="120" height="120" viewBox="0 0 100 100">
      <circle cx="50" cy="50" r="44" fill="none" stroke="#e8e6df" stroke-width="8"/>
      <circle cx="50" cy="50" r="44" fill="none" stroke="{score_color}" stroke-width="8"
        stroke-dasharray="{circ:.1f}" stroke-dashoffset="{offset:.1f}"
        stroke-linecap="round" transform="rotate(-90 50 50)"/>
      <text x="50" y="46" text-anchor="middle" font-size="22" font-weight="500"
        fill="{score_color}" font-family="-apple-system,sans-serif">{score}</text>
      <text x="50" y="62" text-anchor="middle" font-size="11" fill="#aaa"
        font-family="-apple-system,sans-serif">/ 100</text>
    </svg>
    <div style="font-size:14px;font-weight:500;color:{score_color};margin-top:4px;">{verdict_text}</div>
  </div>

  <div class="metrics-grid">
    <div class="metric-card">
      <div class="metric-label">Detection accuracy</div>
      <div class="metric-val">{acc}%</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">False positive rate</div>
      <div class="metric-val">{fpr}%</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">False negative rate</div>
      <div class="metric-val">{fnr}%</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">CAPTCHA score</div>
      <div class="metric-val">{cap}/100</div>
    </div>
    <div class="metric-card">
      <div class="metric-label">JS challenge score</div>
      <div class="metric-val">{js_s}/100</div>
    </div>
    {humanized_row}
  </div>
</div>

<div class="prot-wrap">
  <div style="font-size:12px;color:#888;margin-bottom:6px;font-weight:500;text-transform:uppercase;letter-spacing:0.3px;">Protections detected</div>
  {prot_badges}
</div>

<h2>Probe results</h2>
<table>
  <thead>
    <tr>
      <th>Tier</th><th>Profile</th><th>Status</th>
      <th>Latency</th><th>Outcome</th><th>CAPTCHA</th><th>JS challenge</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>

<h2>Recommendations</h2>
<div class="recs"><ol>{rec_items}</ol></div>

<footer>Generated by Module 7 — Bot Detection Evaluator</footer>
</div>
</body>
</html>"""
    return html


def save_html(report, path: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write(generate_html(report))
    print(f"HTML report → {path}")


def save_json(report, path: str):
    import json
    from dataclasses import asdict
    data = asdict(report) if not isinstance(report, dict) else report
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    print(f"JSON report → {path}")
