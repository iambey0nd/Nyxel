from core.remediation_db import get_remediation
from core.cvss_scorer import get_cvss, classify_score
from core.compliance_mapper import get_compliance_mappings, summarize_compliance_coverage
from core.suppression_store import compute_fingerprint, load_suppressed_fingerprints
import json
import html
import os
import re
from datetime import datetime
from urllib.parse import urlparse
from xml.sax.saxutils import escape as _xml_escape
import sys
import uuid
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from jinja2 import Template
    from markupsafe import Markup
    JINJA_AVAILABLE = True
except ImportError:
    JINJA_AVAILABLE = False


def _pdf_safe(value) -> str:
    """
    BUG FIX: reportlab's Paragraph() parses its input as a small XML-like
    markup language (it recognizes tags like <b>, <i>, <font>). Every PDF
    report builder below interpolates finding/target/evidence data (target
    URL, PoC 'metric'/evidence text, vulnerability names, remediation
    titles) directly into Paragraph() strings alongside literal <b>/<i>
    tags we intend as markup. Two concrete failure modes were verified:
      1. Silent data loss: a raw '<script>...</script>' snippet in a
         finding's evidence (e.g. reflected-XSS evidence, which legitimately
         contains the attacker payload the scan captured) is treated as an
         unrecognized tag and silently dropped from the rendered PDF text —
         the exact proof text a client needs to see disappears without any
         warning.
      2. Hard crash: an unbalanced '<' (e.g. a truncated HTML fragment in
         evidence, or any value containing a bare '<') raises a parse
         exception from inside reportlab and aborts PDF generation entirely
         for that report. This also fires for nearly every finding's
         remediation title, since most of them contain a literal '&'
         (e.g. "... & Rate Limiting") which is invalid bare XML content.
    Fix: escape only the *dynamic* values (never the literal <b>/<i>
    markup we write ourselves) with proper XML text-escaping before they
    reach Paragraph(), so untrusted/target-derived content always renders
    as literal visible text instead of being parsed as markup.
    """
    if value is None:
        return ""
    return _xml_escape(_to_pdf_glyphs(str(value)))


# Unicode punctuation the LLM/report text often contains that the PDF's base
# Helvetica font can't draw (it renders them as a "box" / tofu). Map the common
# ones to ASCII look-alikes; drop anything else outside Latin-1.
_GLYPH_MAP = {
    "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-",
    "―": "-", "−": "-",            # hyphens / dashes / minus
    "‘": "'", "’": "'", "‚": "'", "‛": "'",
    "“": '"', "”": '"', "„": '"', "‟": '"',
    "…": "...", "•": "*", " ": " ", " ": " ", " ": " ",
    "→": "->", "←": "<-", "⇒": "=>",
}


def _to_pdf_glyphs(text: str) -> str:
    out = []
    for ch in text:
        if ch in _GLYPH_MAP:
            out.append(_GLYPH_MAP[ch])
        elif ch in "\n\t" or 0x20 <= ord(ch) <= 0xFF:
            out.append(ch)
        else:
            # Unsupported glyph (would render as a box): best-effort ASCII, else drop.
            import unicodedata
            norm = unicodedata.normalize("NFKD", ch).encode("ascii", "ignore").decode("ascii")
            out.append(norm)
    return "".join(out)

def _class_to_display_name(class_name: str) -> str:
    """
    Convert internal class names like 'APIAbuseTesterModule' or
    'CredentialStufferWrapperModule' to human-readable display names
    like 'API Abuse Tester' or 'Credential Stuffer'.
    """
    name = class_name
    # Remove trailing 'Module' or 'WrapperModule'
    name = re.sub(r'(Wrapper)?Module$', '', name)
    # Handle Timed* prefix (e.g. TimedFairness -> Fairness)
    name = re.sub(r'^Timed', '', name)
    # Insert spaces before uppercase letters (handle acronyms like API, XSS)
    name = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', name)
    name = re.sub(r'([a-z])([A-Z])', r'\1 \2', name)
    # "SQLi" is an irregular acronym -- the trailing lowercase 'i' is part
    # of the acronym itself ("SQL injection"), not the start of a new
    # capitalized word, which is what the generic splitting above assumes.
    # It reads "SQLiScanner" as "SQL" + new-word "LiScanner" and produces
    # "SQ Li Scanner" instead of "SQLi Scanner" -- merge that specific
    # mis-split back together (the space it left before the next word,
    # e.g. "Scanner", is correct and stays).
    name = name.replace('SQ Li', 'SQLi')
    return name.strip()


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nyxel Security Assessment Report</title>
    <style>
        :root {
            {% if metadata.custom_theme == 'light' %}
            --bg: #f8f9fa;
            --bg-card: #ffffff;
            --text: #212529;
            --text-dim: #6c757d;
            --border: #dee2e6;
            --accent: #0d6efd;
            --accent-glow: rgba(13,110,253,0.1);
            --critical: #dc3545;
            --critical-bg: rgba(220,53,69,0.1);
            --high: #fd7e14;
            --high-bg: rgba(253,126,20,0.1);
            --medium: #ffc107;
            --medium-bg: rgba(255,193,7,0.15);
            --low: #198754;
            --low-bg: rgba(25,135,84,0.1);
            --info: #0dcaf0;
            --info-bg: rgba(13,202,240,0.1);
            {% elif metadata.custom_theme == 'dark' %}
            {# BUG FIX: this block previously started with a second
               {% else %} for the SAME {% if %} above, which is invalid
               Jinja2 (two 'else' clauses on one 'if') and made
               Template(HTML_TEMPLATE, ...) raise TemplateSyntaxError on
               every call — generate_html_report() could never produce a
               report at all. There were also dead --bg/--bg-card/etc
               declarations here (immediately overwritten two lines later
               by the actual 'matrix' theme values below) left over from
               an earlier edit; removed since they never took effect. #}
            --bg: #080a0f;
            --bg-card: #0e131f;
            --bg-card-hover: #131b2e;
            --text: #00ff66;
            --text-dim: #00aa44;
            --border: #004411;
            --accent: #00ff66;
            --accent-glow: rgba(0,255,102,0.25);
            --critical: #ff3333;
            --critical-bg: rgba(255,51,51,0.15);
            --high: #ff9900;
            --high-bg: rgba(255,153,0,0.15);
            --medium: #ffff00;
            --medium-bg: rgba(255,255,0,0.15);
            --low: #33ccff;
            --low-bg: rgba(51,204,255,0.15);
            --info: #00ff66;
            --info-bg: rgba(0,255,102,0.15);
            {% else %}
            --bg: #0f1117;
            --bg-card: #1a1d27;
            --bg-card-hover: #22263a;
            --text: #e0e4ec;
            --text-dim: #8b91a5;
            --border: #2a2e3e;
            --accent: #6c63ff;
            --accent-glow: rgba(108,99,255,0.25);
            --critical: #ff4757;
            --critical-bg: rgba(255,71,87,0.12);
            --high: #ff8c42;
            --high-bg: rgba(255,140,66,0.12);
            --medium: #ffc312;
            --medium-bg: rgba(255,195,18,0.12);
            --low: #3dc1d3;
            --low-bg: rgba(61,193,211,0.12);
            --info: #7f8fa6;
            --info-bg: rgba(127,143,166,0.12);
            {% endif %}
        }
        /* ── Base ─────────────────────────────────────────── */
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, 'Helvetica Neue', sans-serif;
            background: var(--bg);
            color: var(--text);
            line-height: 1.6;
        }
        /* ── Header ───────────────────────────────────────── */
        header {
            background: linear-gradient(135deg, #1a1d27 0%, #2a1f5e 50%, #1a1d27 100%);
            border-bottom: 1px solid var(--border);
            padding: 28px 40px;
        }
        header h1 {
            font-size: 22px;
            font-weight: 700;
            letter-spacing: -0.3px;
            margin-bottom: 6px;
        }
        header .subtitle {
            color: var(--text-dim);
            font-size: 13px;
        }
        header .subtitle span { margin-right: 18px; }
        /* ── Layout ───────────────────────────────────────── */
        .container { display: flex; max-width: 1440px; margin: 0 auto; padding: 24px; gap: 24px; }
        /* ── Sidebar ──────────────────────────────────────── */
        .sidebar {
            width: 220px;
            flex-shrink: 0;
        }
        .sidebar ul {
            list-style: none;
            position: sticky;
            top: 24px;
        }
        .sidebar li { margin-bottom: 4px; }
        .sidebar a {
            display: block;
            padding: 8px 14px;
            border-radius: 6px;
            text-decoration: none;
            color: var(--text-dim);
            font-size: 13px;
            font-weight: 500;
            transition: all 0.15s ease;
        }
        .sidebar a:hover {
            background: var(--bg-card);
            color: var(--accent);
        }
        /* ── Main ─────────────────────────────────────────── */
        .main-content { flex: 1; min-width: 0; }
        section { margin-bottom: 32px; }
        section > h2 {
            font-size: 18px;
            font-weight: 700;
            margin-bottom: 16px;
            padding-bottom: 8px;
            border-bottom: 1px solid var(--border);
        }
        /* ── Cards ────────────────────────────────────────── */
        .card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 16px;
            transition: border-color 0.2s ease;
        }
        .card:hover { border-color: #3a3f55; }
        /* ── Stat boxes ───────────────────────────────────── */
        .summary-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin-bottom: 20px; }
        .stat-box {
            border-radius: 10px;
            padding: 18px;
            text-align: center;
            border: 1px solid var(--border);
        }
        .stat-box .count { font-size: 32px; font-weight: 800; line-height: 1; }
        .stat-box .label { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; margin-top: 6px; }
        .stat-critical { background: var(--critical-bg); border-color: var(--critical); }
        .stat-critical .count { color: var(--critical); }
        .stat-high     { background: var(--high-bg);     border-color: var(--high); }
        .stat-high .count { color: var(--high); }
        .stat-medium   { background: var(--medium-bg);   border-color: var(--medium); }
        .stat-medium .count { color: var(--medium); }
        .stat-low      { background: var(--low-bg);      border-color: var(--low); }
        .stat-low .count { color: var(--low); }
        /* ── Severity chart ───────────────────────────────── */
        .severity-chart { margin: 16px 0; }
        .chart-row { display: flex; align-items: center; margin-bottom: 6px; }
        .chart-label { width: 70px; font-size: 12px; font-weight: 600; text-transform: uppercase; }
        .chart-bar-bg {
            flex: 1;
            height: 22px;
            background: rgba(255,255,255,0.04);
            border-radius: 4px;
            overflow: hidden;
        }
        .chart-bar {
            height: 100%;
            border-radius: 4px;
            transition: width 0.6s ease;
            min-width: 2px;
        }
        .chart-count { width: 36px; text-align: right; font-size: 12px; font-weight: 700; margin-left: 8px; }
        .bar-critical { background: var(--critical); }
        .bar-high     { background: var(--high); }
        .bar-medium   { background: var(--medium); }
        .bar-low      { background: var(--low); }
        .bar-info     { background: var(--info); }
        /* ── Findings ─────────────────────────────────────── */
        .finding {
            border-left: 4px solid var(--info);
        }
        .finding.Critical { border-left-color: var(--critical); }
        .finding.High     { border-left-color: var(--high); }
        .finding.Medium   { border-left-color: var(--medium); }
        .finding.Low      { border-left-color: var(--low); }
        .finding h3 { margin-top: 0; font-size: 16px; display: flex; align-items: center; gap: 10px; }
        .badge {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .badge.Critical { background: var(--critical); color: #fff; }
        .badge.High     { background: var(--high);     color: #fff; }
        .badge.Medium   { background: var(--medium);   color: #1a1d27; }
        .badge.Low      { background: var(--low);      color: #1a1d27; }
        .badge.Info     { background: var(--info);     color: #fff; }
        .finding-meta {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 8px;
            margin: 12px 0;
            font-size: 13px;
        }
        .finding-meta strong { color: var(--text-dim); font-weight: 600; }
        /* ── Remediation ──────────────────────────────────── */
        .remediation {
            background: rgba(108,99,255,0.06);
            border: 1px solid rgba(108,99,255,0.2);
            border-radius: 8px;
            padding: 16px;
            margin-top: 14px;
        }
        .remediation h4 { margin-top: 0; color: var(--accent); font-size: 14px; margin-bottom: 8px; }
        .remediation ul { margin: 0; padding-left: 20px; }
        .remediation li { margin-bottom: 4px; font-size: 13px; color: var(--text); }
        .remediation .refs { margin-top: 10px; font-size: 12px; color: var(--text-dim); }
        /* ── Code blocks ──────────────────────────────────── */
        pre {
            background: #0d0f14;
            color: #abb2bf;
            padding: 16px;
            border-radius: 8px;
            overflow-x: auto;
            font-size: 12px;
            font-family: 'SF Mono', 'Fira Code', 'Cascadia Code', monospace;
            border: 1px solid var(--border);
        }
        /* ── Tables ───────────────────────────────────────── */
        table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
        th { text-align: left; padding: 10px 12px; background: rgba(255,255,255,0.03); border-bottom: 1px solid var(--border); color: var(--text-dim); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
        td { padding: 10px 12px; border-bottom: 1px solid var(--border); }
        /* ── Risk badge (large) ────────────────────────────── */
        .risk-rating {
            display: inline-block;
            padding: 6px 18px;
            border-radius: 6px;
            font-weight: 700;
            font-size: 14px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        .risk-CRITICAL { background: var(--critical-bg); color: var(--critical); border: 1px solid var(--critical); }
        .risk-HIGH     { background: var(--high-bg);     color: var(--high);     border: 1px solid var(--high); }
        .risk-MEDIUM   { background: var(--medium-bg);   color: var(--medium);   border: 1px solid var(--medium); }
        .risk-LOW      { background: var(--low-bg);      color: var(--low);      border: 1px solid var(--low); }
        .risk-INFO     { background: var(--info-bg);     color: var(--info);     border: 1px solid var(--info); }
        /* ── Footer ───────────────────────────────────────── */
        footer {
            text-align: center;
            padding: 24px;
            color: var(--text-dim);
            font-size: 12px;
            border-top: 1px solid var(--border);
            margin-top: 40px;
        }
        /* ── Print styles ─────────────────────────────────── */
        @media print {
            :root { --bg: #fff; --bg-card: #fff; --text: #1a1d27; --text-dim: #555; --border: #ddd; }
            body { background: #fff; color: #1a1d27; font-size: 11pt; }
            header { background: #1a1d27 !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            .sidebar { display: none; }
            .container { display: block; padding: 0; }
            .card { box-shadow: none; border: 1px solid #ddd; page-break-inside: avoid; }
            .stat-box { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            .badge { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            .chart-bar { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
            pre { font-size: 9pt; white-space: pre-wrap; }
            footer { page-break-before: always; }
        }
    </style>
</head>
<body>
    <header>
        <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 16px; width: 100%;">
            <div>
                <h1>Nyxel Security Audit Report</h1>
                <div class="subtitle">
                    <span>Target: <strong>{{ metadata.target }}</strong></span>
                    <span>Date: {{ metadata.timestamp }}</span>
                    <span>Duration: {{ metadata.scan_metadata.scan_duration_seconds }}s</span>
                    {% if metadata.scan_metadata.operator %}
                    <span>Operator: {{ metadata.scan_metadata.operator }}</span>
                    {% endif %}
                </div>
            </div>
            {% if metadata.custom_logo %}
            <div class="logo-container">
                <img src="{{ metadata.custom_logo }}" alt="Custom Logo" style="max-height: 48px; width: auto; object-fit: contain; border-radius: 4px;" />
            </div>
            {% endif %}
        </div>
    </header>
    <div class="container">
        <nav class="sidebar">
            <ul>
                <li><a href="#executive-summary">Executive Summary</a></li>
                <li><a href="#scan-metadata">Scan Information</a></li>
                <li><a href="#severity-overview">Severity Overview</a></li>
                <li><a href="#vulnerabilities">Vulnerabilities</a></li>
                <li><a href="#module-details">Module Details</a></li>
                <li><a href="#appendix-pocs">Proof of Concepts</a></li>
            </ul>
        </nav>
        <main class="main-content">
            <!-- ── Executive Summary ──────────────────────── -->
            <section id="executive-summary">
                <h2>Executive Summary</h2>
                <div class="card">
                    <div class="summary-stats">
                        <div class="stat-box stat-critical">
                            <div class="count">{{ summary.critical }}</div>
                            <div class="label">Critical</div>
                        </div>
                        <div class="stat-box stat-high">
                            <div class="count">{{ summary.high }}</div>
                            <div class="label">High</div>
                        </div>
                        <div class="stat-box stat-medium">
                            <div class="count">{{ summary.medium }}</div>
                            <div class="label">Medium</div>
                        </div>
                        <div class="stat-box stat-low">
                            <div class="count">{{ summary.low }}</div>
                            <div class="label">Low</div>
                        </div>
                    </div>
                    <p style="margin-bottom: 12px;">
                        <strong>Overall Risk Rating:</strong>
                        <span class="risk-rating risk-{{ summary.risk_rating }}">{{ summary.risk_rating }}</span>
                    </p>
                    <p style="color: var(--text-dim); font-size: 14px;">{{ summary.summary_text }}</p>
                    {% if metadata.scan_caveats %}
                    <div style="margin-top: 14px; padding: 12px 14px; background: #fef3c7; border: 1px solid #f59e0b; border-radius: 6px; color: #92400e;">
                        <strong>Scan Coverage Notice</strong>
                        <ul style="margin: 6px 0 0 18px; padding: 0;">
                            {% for note in metadata.scan_caveats %}
                            <li>{{ note }}</li>
                            {% endfor %}
                        </ul>
                    </div>
                    {% endif %}
                </div>
            </section>
            <!-- ── Scan Metadata ──────────────────────────── -->
            <section id="scan-metadata">
                <h2>Scan Information</h2>
                <div class="card">
                    <table>
                        <tr><th style="width:200px;">Property</th><th>Value</th></tr>
                        <tr><td>Target URL</td><td>{{ metadata.target }}</td></tr>
                        <tr><td>Scan Date</td><td>{{ metadata.timestamp }}</td></tr>
                        <tr><td>Engine Version</td><td>{{ metadata.scan_metadata.engine_version | default('N/A') }}</td></tr>
                        <tr><td>Operator</td><td>{{ metadata.scan_metadata.operator | default('Nyxel Automated') }}</td></tr>
                        <tr><td>Scope</td><td>{{ metadata.scan_metadata.scope | default('Full Scan') }}</td></tr>
                        <tr><td>Duration</td><td>{{ metadata.scan_metadata.scan_duration_seconds }}s</td></tr>
                        {% if metadata.scan_metadata.modules_run %}
                        <tr><td>Modules Executed</td><td>{{ metadata.scan_metadata.modules_run | join(', ') }}</td></tr>
                        {% endif %}
                        <tr><td>Total Findings</td><td>{{ summary.total_findings }}</td></tr>
                    </table>
                </div>
            </section>
            <!-- ── Severity Overview Chart ────────────────── -->
            <section id="severity-overview">
                <h2>Severity Distribution</h2>
                <div class="card">
                    <div class="severity-chart">
                        {% set max_count = [summary.critical, summary.high, summary.medium, summary.low, summary.info] | max %}
                        {% set max_val = max_count if max_count > 0 else 1 %}
                        <div class="chart-row">
                            <div class="chart-label" style="color:var(--critical)">Critical</div>
                            <div class="chart-bar-bg"><div class="chart-bar bar-critical" style="width: {{ (summary.critical / max_val * 100) | int }}%"></div></div>
                            <div class="chart-count" style="color:var(--critical)">{{ summary.critical }}</div>
                        </div>
                        <div class="chart-row">
                            <div class="chart-label" style="color:var(--high)">High</div>
                            <div class="chart-bar-bg"><div class="chart-bar bar-high" style="width: {{ (summary.high / max_val * 100) | int }}%"></div></div>
                            <div class="chart-count" style="color:var(--high)">{{ summary.high }}</div>
                        </div>
                        <div class="chart-row">
                            <div class="chart-label" style="color:var(--medium)">Medium</div>
                            <div class="chart-bar-bg"><div class="chart-bar bar-medium" style="width: {{ (summary.medium / max_val * 100) | int }}%"></div></div>
                            <div class="chart-count" style="color:var(--medium)">{{ summary.medium }}</div>
                        </div>
                        <div class="chart-row">
                            <div class="chart-label" style="color:var(--low)">Low</div>
                            <div class="chart-bar-bg"><div class="chart-bar bar-low" style="width: {{ (summary.low / max_val * 100) | int }}%"></div></div>
                            <div class="chart-count" style="color:var(--low)">{{ summary.low }}</div>
                        </div>
                        <div class="chart-row">
                            <div class="chart-label" style="color:var(--info)">Info</div>
                            <div class="chart-bar-bg"><div class="chart-bar bar-info" style="width: {{ (summary.info / max_val * 100) | int }}%"></div></div>
                            <div class="chart-count" style="color:var(--info)">{{ summary.info }}</div>
                        </div>
                    </div>
                </div>
            </section>
            <!-- ── Vulnerabilities ────────────────────────── -->
            <section id="vulnerabilities">
                <h2>Vulnerabilities Identified</h2>
                {% if not findings %}
                    <div class="card"><p style="color: var(--text-dim);">No vulnerabilities detected during this scan.</p></div>
                {% endif %}
                {% for finding in findings %}
                <div class="card finding {{ finding.cvss.severity }}">
                    <h3>
                        <span class="badge {{ finding.cvss.severity }}">{{ finding.cvss.severity }}</span>
                        {{ finding.name.replace('_', ' ') }}
                    </h3>
                    <div class="finding-meta">
                        <div><strong>Module:</strong> {{ finding.module }}</div>
                        <div><strong>CWE:</strong> {{ finding.cvss.cwe | default('N/A') }}</div>
                        <div><strong>CVSS Score:</strong> {{ finding.cvss.score }} / 10.0</div>
                        <div><strong>Vector:</strong> <code style="font-size:11px; color:var(--text-dim)">{{ finding.cvss.vector }}</code></div>
                    </div>
                    <p style="margin: 8px 0;"><strong style="color:var(--text-dim)">Description:</strong> {{ finding.cvss.description }}</p>
                    <p style="margin: 8px 0;"><strong style="color:var(--text-dim)">Evidence:</strong> {{ finding.metric }}</p>
                    <div class="remediation">
                        <h4>🛡 Remediation: {{ finding.remediation.title }}</h4>
                        <ul>
                        {% for step in finding.remediation.steps %}
                            <li>{{ step }}</li>
                        {% endfor %}
                        </ul>
                        <p class="refs"><strong>References:</strong> {{ finding.remediation.references | join(' · ') }}</p>
                    </div>
                </div>
                {% endfor %}
            </section>
            <!-- ── Module Details ─────────────────────────── -->
            <section id="module-details">
                <h2>Module Details (Raw Data)</h2>
                {% for mod_name, res in results.items() %}
                <div class="card">
                    <h3 style="font-size:15px; margin-bottom:12px;">{{ mod_name }}</h3>
                    <pre>{{ res | tojson(indent=2) }}</pre>
                </div>
                {% endfor %}
            </section>
            <!-- ── PoC Appendix ───────────────────────────── -->
            <section id="appendix-pocs">
                <h2>Appendix: Proof of Concepts</h2>
                <div class="card">
                {% for mod_name, poc_list in pocs.items() %}
                    {% for poc in poc_list %}
                    <div style="margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px;">
                        <h4 style="font-size:14px; margin-bottom:8px;">
                            <span class="badge {{ poc.severity }}">{{ poc.severity }}</span>
                            {{ poc.vulnerability.replace('_', ' ') }}
                        </h4>
                        <p style="font-size:13px; color:var(--text-dim); margin-bottom:4px;"><strong>CVSS:</strong> {{ poc.cvss_score }}</p>
                        <p style="font-size:13px; color:var(--text-dim); margin-bottom:4px;"><strong>Bash:</strong> <code>{{ poc.sh_script }}</code></p>
                        <p style="font-size:13px; color:var(--text-dim);"><strong>Python:</strong> <code>{{ poc.py_script }}</code></p>
                    </div>
                    {% endfor %}
                {% endfor %}
                </div>
            </section>
        </main>
    </div>
    <footer>
        Nyxel — AI-Augmented Vulnerability Assessment & Penetration Testing Platform · Engine v{{ metadata.scan_metadata.engine_version | default('1.0.0') }} · Report generated {{ metadata.timestamp }}
    </footer>
</body>
</html>
"""
# Simple fallback HTML if Jinja2 is missing

class ReportManager:
    """
    Module 5: Comprehensive Analysis Engine
    Consolidates data from all run modules into Executive and Technical Reports.
    """

    def __init__(self, output_dir="reports", llm_validator=None, workspace_id=None):
        self.output_dir = output_dir
        self.workspace_id = workspace_id  # scopes finding suppressions
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)
        # Reports routinely contain operator-supplied secrets verbatim --
        # a PoC event proving session fixation or IDOR cross-session access
        # has to include the real session cookie it was demonstrated with,
        # and fairness_tester.py's false-positive-block PoC includes the
        # real test-account password. Restricting this directory (and every
        # file written into it, see _secure_file below) to owner-only is
        # the same protection this codebase already gives the JWT signing
        # key (core/auth/security.py) -- reports deserve no less, since
        # they're the one place these specific secrets land on disk in
        # plaintext by design.
        try:
            os.chmod(self.output_dir, 0o700)
        except OSError:
            pass
        # Optional LLMValidator instance (core/llm_validator.py). When set,
        # _compile_executive_summary() gets one AI-reviewed verdict per
        # GROUPED finding (not per raw occurrence -- a run with 236 instances
        # of the same CORS misconfiguration gets 1 AI call for that finding,
        # not 236). Cached by group key so the 5 different report formats
        # generated from the same scan (json/html/pdf/poc/remediation) all
        # show the identical verdict instead of 5 independent, possibly
        # inconsistent, API calls.
        self.llm_validator = llm_validator
        self._llm_validation_cache = {}

    @staticmethod
    def _secure_file(path):
        """Owner-only permissions for a just-written report/PDF file --
        see __init__'s comment on why these files need this."""
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _compile_executive_summary(self, all_pocs, target=None):
        """Aggregate PoCs to build severity counts and risk rating.

        Groups PoC events sharing the same (vulnerability name, module,
        severity) into ONE finding instead of one per occurrence. Without
        this, the same root cause detected on every endpoint of a
        multi-page crawl (a site-wide CORS/header misconfiguration being
        the clearest real example: 110 near-identical full-page entries,
        one per endpoint, in a report generated before this fix) produces
        a report that looks padded/repetitive rather than the single
        systemic issue it actually is -- not how a real pentest report
        presents "same finding, many affected assets." Full per-instance
        evidence is NOT lost: every individual PoC event is still present
        verbatim in the JSON report's separate "proof_of_concepts" section;
        only the executive-summary counts and the detailed-findings/PDF
        presentation are grouped.
        """
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        # Findings an operator already reviewed and marked false-positive/
        # accepted-risk for this exact target on a prior scan -- loaded
        # once per report rather than per-finding, since it's the same set
        # for the whole target.
        suppressed_fingerprints = (
            load_suppressed_fingerprints(target, self.workspace_id) if target else set())
        suppressed_count = 0

        # (vuln_name, module, severity) -> finding dict, built incrementally
        grouped = {}
        group_order = []

        for mod_name, pocs in all_pocs.items():
            for poc in pocs:
                # poc entries reaching this point have already been
                # enriched by core/poc_generator.py's process_events() (see
                # orchestrator.py), which renames the raw log_poc_event()
                # "name"/"success_metric" fields to "vulnerability"/"metric"
                # -- these are the correct keys for that enriched shape.
                vuln_name = poc.get("vulnerability")
                severity = poc.get("severity", "Info")
                # BUG FIX: counts[] only has critical/high/medium/low/info
                # keys. Any module that ever supplies a severity string
                # outside that exact set (a typo, a new severity label, or
                # a non-string value) made this raise KeyError and abort
                # report generation for the *entire* scan — one odd finding
                # could take down every report format. Normalize to a known
                # bucket and fall back to "info" (visibly, not by masking
                # the finding) instead of crashing on an unrecognized value.
                sev_key = severity.lower() if isinstance(severity, str) else "info"
                if sev_key not in counts:
                    sev_key = "info"

                group_key = (vuln_name, mod_name, sev_key)
                fingerprint = compute_fingerprint(target or "", vuln_name, mod_name, sev_key)
                if fingerprint in suppressed_fingerprints:
                    # An operator already reviewed and dismissed this exact
                    # finding (same vuln/module/severity) on this target in
                    # a prior scan -- the raw PoC event is still preserved
                    # verbatim in the report's separate proof_of_concepts
                    # section, so suppression hides it from the executive
                    # summary/findings list without silently destroying the
                    # evidence trail.
                    suppressed_count += 1
                    continue

                if group_key not in grouped:
                    cvss_data = get_cvss(vuln_name, severity_override=severity)
                    rem_data = get_remediation(vuln_name, target)
                    compliance_data = get_compliance_mappings(cvss_data.get("cwe"))
                    grouped[group_key] = {
                        "name": vuln_name,
                        "module": mod_name,
                        "severity": severity,
                        "fingerprint": fingerprint,
                        "cvss": cvss_data,
                        "remediation": rem_data,
                        "compliance": compliance_data,
                        "instances": [],
                    }
                    group_order.append(group_key)
                    counts[sev_key] += 1

                grouped[group_key]["instances"].append(poc.get("metric"))
                if "representative_url" not in grouped[group_key]:
                    # The specific endpoint THIS finding was observed on --
                    # not the overall scan target. Every finding's "Audited
                    # Target Endpoint" / "Affected Target" field previously
                    # showed the bare scan target (e.g. http://host:3000)
                    # for every single finding regardless of which actual
                    # endpoint (e.g. /api/analytics-health) it came from,
                    # even though the real per-instance URL was sitting
                    # right here in request_data all along.
                    instance_url = (poc.get("request_data") or {}).get("url")
                    if instance_url:
                        grouped[group_key]["representative_url"] = instance_url
                        grouped[group_key]["representative_request_data"] = poc.get("request_data")

        # Build the single representative "metric" text each finding shows:
        # the first instance's own evidence, plus an affected-count/sample
        # note when there's more than one so the report still communicates
        # blast radius without repeating a full page per occurrence.
        flat_findings = []
        for group_key in group_order:
            g = grouped[group_key]
            instances = g.pop("instances")
            metric = instances[0] if instances else ""
            representative_request = g.pop("representative_request_data", None)

            if self.llm_validator is not None:
                if group_key not in self._llm_validation_cache:
                    self._llm_validation_cache[group_key] = self.llm_validator.validate(
                        name=g["name"],
                        request_data=representative_request,
                        metric=metric,
                        severity=g["severity"],
                    )
                g["ai_validation"] = self._llm_validation_cache[group_key]

            if len(instances) > 1:
                sample = instances[1:6]
                sample_text = " | ".join(str(s) for s in sample)
                more = len(instances) - 1 - len(sample)
                metric = (
                    f"{metric}\n\nThis same finding was observed on {len(instances)} occurrence(s) total. "
                    f"Additional occurrence(s): {sample_text}"
                    + (f", and {more} more (see the JSON report's proof_of_concepts for the full list)." if more > 0 else ".")
                )
            g["metric"] = metric
            g["affected_count"] = len(instances)
            flat_findings.append(g)

        total = len(flat_findings)

        # Sort findings by score descending
        flat_findings.sort(key=lambda x: x["cvss"]["score"], reverse=True)

        risk = "INFO"
        if counts["critical"] > 0:
            risk = "CRITICAL"
        elif counts["high"] > 0:
            risk = "HIGH"
        elif counts["medium"] > 0:
            risk = "MEDIUM"
        elif counts["low"] > 0:
            risk = "LOW"

        summary = {
            "total_findings": total,
            "critical": counts["critical"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "info": counts["info"],
            "risk_rating": risk,
            "suppressed_findings": suppressed_count,
            "summary_text": f"Nyxel completed the security audit and identified {total} finding(s). "
            f"The maximum severity level detected is {risk}."
            + (f" {suppressed_count} additional finding(s) previously marked false-positive/accepted-risk "
               f"for this target were suppressed from this summary." if suppressed_count else "")
            + (" Critical and High findings should be remediated immediately."
               if counts["critical"] or counts["high"] else ""),
            # What this scan's actual findings imply for the client's compliance
            # obligations — built strictly from findings produced this run, not a
            # static claim of blanket framework coverage. See compliance_mapper.py.
            "compliance_coverage": summarize_compliance_coverage(flat_findings),
        }

        # Present only when AI review ran: how each finding was closed, so a
        # reader sees which ones are proven and which still need a human.
        reviewed = [f.get("ai_validation") for f in flat_findings if f.get("ai_validation")]
        if reviewed:
            def _count(*verdicts):
                return sum(1 for r in reviewed if r.get("verdict") in verdicts)
            summary["ai_review"] = {
                "confirmed": _count("CONFIRMED"),
                "ruled_out": _count("FALSE_POSITIVE"),
                "needs_follow_up": _count("NEEDS_FOLLOW_UP", "UNCERTAIN"),
                "not_reviewed": _count("UNVALIDATED"),
                "severity_disputed": sum(1 for r in reviewed if r.get("severity_disputed")),
            }
            r = summary["ai_review"]
            summary["summary_text"] += (
                f" AI review: {r['confirmed']} confirmed, {r['ruled_out']} ruled out with a named control, "
                f"{r['needs_follow_up']} need manual follow-up"
                + (f", {r['not_reviewed']} could not be reviewed" if r["not_reviewed"] else "") + "."
            )

        return summary, flat_findings

    def generate_json_report(self, target, all_results, poc_results, metadata=None):
        metadata = metadata or {}
        timestamp = metadata.get("timestamp") or (datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6])
        exec_summary, findings = self._compile_executive_summary(poc_results, target)
        # Serialize findings with full CVSS + remediation for each
        serialized_findings = []
        for f in findings:
            serialized_findings.append({
                "name": f["name"],
                "module": f["module"],
                "metric": f["metric"],
                "severity": f["severity"],
                "fingerprint": f.get("fingerprint"),
                "affected_count": f.get("affected_count", 1),
                "representative_url": f.get("representative_url", target),
                "cvss_score": f["cvss"]["score"],
                "cvss_vector": f["cvss"]["vector"],
                "cwe": f["cvss"].get("cwe", ""),
                "description": f["cvss"]["description"],
                # How this finding was actually established -- a confirmed
                # exploit/behavior observation, an authoritative external
                # CVE-database match, a probabilistic signal (service
                # fingerprinting, timing), or a static pattern match with no
                # dynamic confirmation. See cvss_scorer.py's
                # _default_confidence() for the full rationale; this is
                # never a flat constant across every finding.
                "confidence": f["cvss"].get("confidence", 75),
                "remediation": f["remediation"],
                "compliance": f.get("compliance", {}),
                "ai_validation": f.get("ai_validation"),
            })

        report_data = {
            "target": target,
            "timestamp": timestamp,
            "scan_metadata": metadata,
            "executive_summary": exec_summary,
            "findings": serialized_findings,
            "results": all_results,
            "proof_of_concepts": poc_results
        }

        file_path = os.path.join(
            self.output_dir, f"dbas_report_{timestamp}.json")
        with open(file_path, "w") as f:
            json.dump(report_data, f, indent=4)
        self._secure_file(file_path)

        # Append to historical scan database
        try:
            history_file = os.path.join(self.output_dir, "history_db.json")
            history_list = []
            if os.path.exists(history_file):
                with open(history_file, "r") as f:
                    history_list = json.load(f)

            history_list.append({
                # Reuse the REST API's own scan_id when this scan was
                # launched via server.py's dashboard flow (see
                # orchestrator.py's "dashboard_scan_id" metadata field) so
                # GET /api/scan/history/{scan_id} can actually find this
                # entry using the same id the frontend already has from
                # POST /api/scan/start. Falls back to a fresh UUID for
                # CLI-launched scans, which have no REST-level scan_id.
                "scan_id": metadata.get("dashboard_scan_id") or str(uuid.uuid4()),
                "target": target,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "scan_duration_seconds": metadata.get("scan_duration_seconds", 0),
                "summary": exec_summary,
                "findings": serialized_findings,
                "operator": metadata.get("operator", "Nyxel Automated"),
                "scope": metadata.get("scope", "Full Scan"),
                "modules_run": metadata.get("modules_run", []),
                "codebase_filename": metadata.get("codebase_filename"),
                # Why results may be incomplete (crawler failed, target blocked the scanner...).
                "scan_caveats": metadata.get("scan_caveats") or [],
                # Per-module coverage for the dashboard; endpoint lists are
                # trimmed here (the JSON report keeps them in full).
                "coverage": {
                    name: {**{k: v for k, v in c.items() if k != "endpoints"},
                           "endpoints": c.get("endpoints", [])[:50]}
                    for name, c in (metadata.get("coverage") or {}).items()
                },
                "report_pdf": f"dbas_report_{timestamp}.pdf",
                "poc_pdf": f"dbas_poc_report_{timestamp}.pdf",
                "remediation_pdf": f"dbas_remediation_report_{timestamp}.pdf"
            })

            with open(history_file, "w") as f:
                json.dump(history_list, f, indent=4)
            self._secure_file(history_file)
        except Exception as e:
            print(f"[!] Warning: Failed to save scan to history database: {e}")

        return file_path

    def generate_html_report(self, target, all_results, poc_results, metadata=None):
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        metadata = metadata or {}
        # A Code Review (SAST) scan's real target is a server-side upload-
        # extraction path (uploads/<uuid>/codebase) -- meaningless to a
        # human reading the report. Show the friendly repo/zip name instead
        # when one was recorded; the underlying `target` variable itself is
        # left untouched everywhere else (exec-summary/suppression
        # fingerprinting still needs the real path).
        display_target = metadata.get("codebase_filename") or target
        metadata["target"] = display_target
        metadata["timestamp"] = timestamp
        if "scan_metadata" not in metadata:
            # Orchestrator passes flat keys — promote operational keys into scan_metadata.
            # custom_theme and custom_logo stay at root level (accessed as metadata.custom_theme in template).
            scan_meta_keys = ["engine_version", "scan_duration_seconds", "operator", "scope",
                              "modules_run", "discovered_login_fields"]
            scan_metadata = {k: metadata.pop(
                k) for k in scan_meta_keys if k in metadata}
            scan_metadata.setdefault("scan_duration_seconds", 0)
            metadata["scan_metadata"] = scan_metadata

        exec_summary, findings = self._compile_executive_summary(poc_results)
        file_path = os.path.join(
            self.output_dir, f"dbas_report_{timestamp}.html")

        if JINJA_AVAILABLE:
            def tojson_filter(*args, **kwargs):
                # Jinja2 may pass Context/Environment/EvalContext as the first arg
                if args and hasattr(args[0], 'environment'):
                    args = args[1:]
                value = args[0] if args else None
                indent = kwargs.get(
                    'indent', args[1] if len(args) > 1 else None)
                # BUG FIX: this filter already HTML-escapes its output. With
                # autoescape now enabled below (see next fix), Jinja2 would
                # escape this filter's return value a second time, turning
                # every '&amp;' into '&amp;amp;' etc. Mark the already-escaped
                # string as safe so it is emitted verbatim, not double-escaped.
                return Markup(html.escape(json.dumps(value, indent=indent)))

            # BUG FIX: Template(HTML_TEMPLATE) previously had autoescape
            # disabled (jinja2.Template's default). Every {{ finding.name }},
            # {{ finding.metric }}, {{ metadata.target }}, {{ poc.* }}, etc.
            # in HTML_TEMPLATE renders raw scan/finding data — including
            # values that can contain attacker-supplied payload text
            # reflected back by the target (e.g. XSS PoC evidence) — directly
            # into the HTML document. Without autoescaping, a payload like
            # '<script>...</script>' captured as evidence would execute when
            # a client opens the generated report in a browser: the report
            # itself becomes exploitable. Enabling autoescape makes Jinja2
            # HTML-escape every interpolated value by default.
            template = Template(HTML_TEMPLATE, autoescape=True)
            template.environment.filters['tojson'] = tojson_filter

            html_content = template.render(
                metadata=metadata,
                summary=exec_summary,
                findings=findings,
                results=all_results,
                pocs=poc_results
            )
        else:
            # BUG FIX: this fallback path referenced a module-level
            # FALLBACK_HTML constant that was never defined anywhere in this
            # file — if jinja2 was ever unavailable, generate_html_report()
            # would raise NameError instead of degrading gracefully. Define
            # a minimal, safe (escaped) fallback template inline here.
            html_content = (
                "<!DOCTYPE html><html><head><meta charset='UTF-8'>"
                "<title>Nyxel Security Assessment Report</title></head><body>"
                "<h1>Nyxel Security Assessment Report</h1>"
                f"<p><strong>Target:</strong> {html.escape(str(display_target))}</p>"
                "<p><em>jinja2 is not installed — showing raw report data.</em></p>"
                f"<pre>{html.escape(json.dumps({'summary': exec_summary, 'results': all_results}, indent=2))}</pre>"
                "</body></html>"
            )

        with open(file_path, "w") as f:
            f.write(html_content)
        self._secure_file(file_path)

        return file_path


    def generate_pdf_report(self, target, all_results, poc_results, metadata=None):
        metadata = metadata or {}
        timestamp = metadata.get("timestamp") or (datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6])
        # See generate_html_report's identical comment: show the friendly
        # repo/zip name instead of a meaningless server-side upload path
        # for Code Review scans. `target` itself stays the real path for
        # _compile_executive_summary's suppression fingerprinting below.
        display_target = metadata.get("codebase_filename") or target
        metadata["target"] = target
        metadata["timestamp"] = timestamp
        exec_summary, findings = self._compile_executive_summary(poc_results, target)
        file_path = os.path.join(self.output_dir, f"dbas_report_{timestamp}.pdf")
        

        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.units import inch
        
        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=54, leftMargin=54,
            topMargin=92, bottomMargin=54
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        # Color palette
        c_primary = colors.HexColor('#0f172a')   # Slate 900
        c_secondary = colors.HexColor('#1e293b') # Slate 800
        c_accent = colors.HexColor('#3b82f6')    # Blue 500
        c_border = colors.HexColor('#e2e8f0')    # Slate 200
        
        # Styles
        style_title = ParagraphStyle(
            'CoverTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=26,
            leading=32,
            textColor=c_primary,
            spaceAfter=15
        )
        
        style_subtitle = ParagraphStyle(
            'CoverSubtitle',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=14,
            leading=18,
            textColor=colors.HexColor('#64748b'),
            spaceAfter=40
        )
        
        style_meta_label = ParagraphStyle(
            'MetaLabel',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=10,
            leading=14,
            textColor=colors.HexColor('#475569')
        )
        
        style_meta_val = ParagraphStyle(
            'MetaValue',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            leading=14,
            textColor=colors.HexColor('#0f172a')
        )
        
        style_h1 = ParagraphStyle(
            'Heading1_Custom',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=16,
            leading=20,
            textColor=c_primary,
            spaceBefore=20,
            spaceAfter=12,
            keepWithNext=True
        )

        style_h2 = ParagraphStyle(
            'Heading2_Custom',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=12,
            leading=16,
            textColor=c_secondary,
            spaceBefore=14,
            spaceAfter=8,
            keepWithNext=True
        )
        
        style_body = ParagraphStyle(
            'Body_Custom',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9.5,
            leading=14,
            textColor=colors.HexColor('#334155'),
            spaceAfter=8
        )
        
        style_body_bold = ParagraphStyle(
            'Body_Bold_Custom',
            parent=style_body,
            fontName='Helvetica-Bold'
        )
        
        # --- COVER PAGE ---
        story.append(Spacer(1, 1.5 * inch))
        story.append(Paragraph("SECURITY VULNERABILITY DISCLOSURE REPORT", style_title))
        story.append(Paragraph("Vulnerability Assessment & Penetration Test (VAPT)", style_subtitle))
        
        story.append(HRFlowable(width="100%", thickness=3, color=c_accent, spaceBefore=10, spaceAfter=30))
        
        # Metadata block table
        # BUG FIX: target/scope/operator are user-/config-supplied strings
        # passed straight into reportlab Paragraph() below — see _pdf_safe()
        # docstring for why unescaped values here can silently drop content
        # or crash PDF generation.
        meta_data = [
            [Paragraph("Target Organization:", style_meta_label), Paragraph(_pdf_safe(display_target), style_meta_val)],
            [Paragraph("Assessment Scope:", style_meta_label), Paragraph(_pdf_safe(metadata.get("scope", "Full Scan")), style_meta_val)],
            [Paragraph("Reported By:", style_meta_label), Paragraph(_pdf_safe(metadata.get("operator", "Nyxel Automated")), style_meta_val)],
            [Paragraph("Date of Report:", style_meta_label), Paragraph(datetime.now().strftime("%B %d, %Y"), style_meta_val)],
            [Paragraph("Engine Version:", style_meta_label), Paragraph(_pdf_safe(metadata.get("engine_version", "v2.0.0")), style_meta_val)],
        ]
        t_meta = Table(meta_data, colWidths=[2.0*inch, 4.0*inch])
        t_meta.setStyle(TableStyle([
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 8),
            ('TOPPADDING', (0,0), (-1,-1), 8),
        ]))
        story.append(t_meta)
        
        story.append(Spacer(1, 2 * inch))
        
        # Footer notice on cover
        style_notice = ParagraphStyle(
            'Notice',
            parent=style_body,
            fontSize=8,
            leading=11,
            textColor=colors.HexColor('#94a3b8'),
            alignment=1 # Centered
        )
        story.append(Paragraph("CONFIDENTIAL — FOR INTERNAL USE ONLY", style_notice))
        story.append(PageBreak())
        
        # --- EXECUTIVE SUMMARY ---
        story.append(Paragraph("1. Executive Summary", style_h1))
        story.append(Paragraph(
            f"This security assessment presents the findings identified across the target architecture: <b>{_pdf_safe(display_target)}</b>. "
            "The assessment was run by the Nyxel engine's automated test modules.",
            style_body
        ))
        
        story.append(Spacer(1, 10))
        story.append(Paragraph(exec_summary["summary_text"], style_body))

        if metadata.get("blocked_ratio", 0) >= 0.9:
            story.append(Spacer(1, 8))
            story.append(Paragraph(
                "<b>This scan was blocked.</b> The target's firewall or bot protection refused almost all of "
                "the test traffic, so these results do not reflect how secure the application is. Allowlist "
                "the scanner (or test a deployment without bot protection) and run the scan again.",
                style_body))

        scan_caveats = metadata.get("scan_caveats") or []
        if scan_caveats:
            style_caveat = ParagraphStyle(
                'ScanCaveat',
                parent=style_body,
                textColor=colors.HexColor('#92400e'),
                backColor=colors.HexColor('#fef3c7'),
                borderColor=colors.HexColor('#f59e0b'),
                borderWidth=1,
                borderPadding=8,
            )
            story.append(Spacer(1, 12))
            story.append(Paragraph("<b>Scan Coverage Notice</b>", style_caveat))
            for note in scan_caveats:
                story.append(Paragraph(f"&bull; {_pdf_safe(note)}", style_caveat))

        story.append(Spacer(1, 15))
        story.append(Paragraph("Vulnerability Severity Breakdown", style_h2))
        
        # Severity Table
        sev_headers = [
            Paragraph("<b>Severity</b>", style_meta_label),
            Paragraph("<b>Findings Count</b>", style_meta_label),
            Paragraph("<b>Action Required</b>", style_meta_label)
        ]
        
        sev_rows = [
            [
                Paragraph("<font color='#ef4444'><b>Critical</b></font>", style_body_bold),
                Paragraph(str(exec_summary["critical"]), style_body),
                Paragraph("Immediate remediation required; systems at risk of compromise.", style_body)
            ],
            [
                Paragraph("<font color='#f97316'><b>High</b></font>", style_body_bold),
                Paragraph(str(exec_summary["high"]), style_body),
                Paragraph("Remediate within 7 days; direct exploit vectors identified.", style_body)
            ],
            [
                Paragraph("<font color='#eab308'><b>Medium</b></font>", style_body_bold),
                Paragraph(str(exec_summary["medium"]), style_body),
                Paragraph("Address in next patch cycle; moderate risk exposure.", style_body)
            ],
            [
                Paragraph("<font color='#06b6d4'><b>Low</b></font>", style_body_bold),
                Paragraph(str(exec_summary["low"]), style_body),
                Paragraph("Review and fix as resources permit; low exploit potential.", style_body)
            ],
            [
                Paragraph("<font color='#64748b'><b>Info</b></font>", style_body_bold),
                Paragraph(str(exec_summary["info"]), style_body),
                Paragraph("Remediation recommended to improve defense posture.", style_body)
            ],
        ]
        
        t_sev_data = [sev_headers] + sev_rows
        t_sev = Table(t_sev_data, colWidths=[1.5*inch, 1.2*inch, 3.8*inch])
        t_sev.setStyle(TableStyle([
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
            ('GRID', (0,0), (-1,-1), 0.5, c_border),
            ('TOPPADDING', (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(t_sev)

        story.append(PageBreak())
        story.append(Paragraph("2. Compliance Coverage", style_h1))
        story.append(Paragraph(
            "The findings below map to specific controls in commonly required compliance frameworks, "
            "based strictly on what this scan actually detected. This is audit-supporting evidence for "
            "the controls exercised during this assessment — it is not a certification of compliance "
            "and does not substitute for a certified assessor's formal sign-off.",
            style_body
        ))
        story.append(Spacer(1, 12))

        compliance_data = exec_summary.get("compliance_coverage", {})
        if not compliance_data:
            story.append(Paragraph(
                "No findings from this scan mapped to a tracked compliance control.", style_body
            ))
        else:
            _comp_sev_color = {
                "Critical": "#ef4444", "High": "#f97316", "Medium": "#eab308",
                "Low": "#06b6d4", "Info": "#64748b",
            }
            for _fw_data in compliance_data.values():
                story.append(Paragraph(_pdf_safe(_fw_data["label"]), style_h2))
                comp_rows = [[
                    Paragraph("<b>Control</b>", style_meta_label),
                    Paragraph("<b>Max Severity</b>", style_meta_label),
                    Paragraph("<b>Findings</b>", style_meta_label),
                ]]
                for control_id, control_data in sorted(_fw_data["controls"].items()):
                    color = _comp_sev_color.get(control_data["max_severity"], "#64748b")
                    comp_rows.append([
                        Paragraph(_pdf_safe(control_id), style_body),
                        Paragraph(f"<font color='{color}'><b>{control_data['max_severity']}</b></font>", style_body_bold),
                        Paragraph(str(control_data["finding_count"]), style_body),
                    ])
                t_comp = Table(comp_rows, colWidths=[3.7 * inch, 1.3 * inch, 1.5 * inch])
                t_comp.setStyle(TableStyle([
                    ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
                    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f1f5f9')),
                    ('GRID', (0, 0), (-1, -1), 0.5, c_border),
                    ('TOPPADDING', (0, 0), (-1, -1), 5),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
                ]))
                story.append(t_comp)
                story.append(Spacer(1, 14))

        story.append(PageBreak())
        story.append(Paragraph("3. Scope of Assessment", style_h1))
        story.append(Paragraph(
            f"Target: <b>{_pdf_safe(display_target)}</b>. "
            + ("The assessment analysed the submitted source code and its dependencies."
               if metadata.get("codebase_filename") or str(target).startswith(("/", "uploads"))
               else "The assessment sent live test traffic to the running application and the pages "
                    "and endpoints discovered from it.")
            + (" Requests to the target carried the scanner allowlist header, so where the target's "
               "firewall trusts it, bot-protection and rate-limit results describe the application "
               "itself rather than the edge protection in front of it."
               if metadata.get("scan_header_used") else ""),
            style_body
        ))

        # Test coverage: what each module actually sent requests to, so
        # "no findings" can be read as "tested and clean", not "untested".
        coverage = metadata.get("coverage") or {}
        if coverage:
            story.append(Spacer(1, 10))
            story.append(Paragraph("<b>Test Coverage</b>", style_meta_label))
            story.append(Paragraph(
                "Endpoints and parameters each module sent test requests to. \"Blocked\" counts 403/429/503 "
                "answers, usually a firewall or bot protection refusing the scanner. Modules that use a browser "
                "or their own network client aren't listed here.", style_body))
            story.append(Spacer(1, 6))
            cov_rows = [[
                Paragraph("<b>Module</b>", style_meta_label),
                Paragraph("<b>Endpoints</b>", style_meta_label),
                Paragraph("<b>Parameters</b>", style_meta_label),
                Paragraph("<b>Requests</b>", style_meta_label),
                Paragraph("<b>Blocked</b>", style_meta_label),
            ]]
            for mod_name in sorted(coverage):
                c = coverage[mod_name]
                cov_rows.append([
                    Paragraph(_pdf_safe(mod_name), style_body),
                    Paragraph(str(c.get("endpoint_count", 0)), style_body),
                    Paragraph(str(c.get("param_count", 0)), style_body),
                    Paragraph(str(c.get("request_count", 0)), style_body),
                    Paragraph(str(c.get("blocked_count", 0)), style_body),
                ])
            t_cov = Table(cov_rows, colWidths=[2.4*inch, 1.0*inch, 1.0*inch, 1.0*inch, 1.0*inch])
            t_cov.setStyle(TableStyle([
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
                ('GRID', (0,0), (-1,-1), 0.5, c_border),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ]))
            story.append(t_cov)

        story.append(PageBreak())
        
        # --- DETAILED FINDINGS ---
        story.append(Paragraph("4. Detailed Findings", style_h1))
        
        if not findings:
            story.append(Paragraph("No vulnerabilities were identified during this assessment cycle.", style_body))
        else:
            for idx, f in enumerate(findings, 1):
                f_elements = []
                
                # BUG FIX: name/severity/cwe/module/target all flow from scan
                # data (or user config) into Paragraph() below — escape the
                # dynamic parts so they can't be mis-parsed as markup.
                title_text = f"{idx}. {_pdf_safe(f['name'].replace('_', ' '))} ({_pdf_safe(f['severity'].capitalize())})"
                f_elements.append(Paragraph(title_text, style_h1))

                cvss_score = f["cvss"]["score"]
                cvss_vector = f["cvss"]["vector"]
                cwe = f["cvss"].get("cwe", "N/A")
                description = f["cvss"]["description"]

                affected_count = f.get("affected_count", 1)
                details_data = [
                    [Paragraph("<b>Severity / CVSS:</b>", style_meta_label),
                     Paragraph(f"{_pdf_safe(f['severity'].upper())} ({cvss_score}) — <i>{_pdf_safe(cvss_vector)}</i>", style_meta_val)],
                    [Paragraph("<b>CWE Classification:</b>", style_meta_label),
                     Paragraph(_pdf_safe(cwe), style_meta_val)],
                    [Paragraph("<b>Audited Target Endpoint:</b>", style_meta_label),
                     Paragraph(_pdf_safe(f.get("representative_url") or display_target), style_meta_val)],
                    [Paragraph("<b>Detection Module:</b>", style_meta_label),
                     Paragraph(_pdf_safe(f["module"]), style_meta_val)],
                    [Paragraph("<b>Affected Occurrences:</b>", style_meta_label),
                     Paragraph(str(affected_count), style_meta_val)]
                ]
                
                t_details = Table(details_data, colWidths=[1.8*inch, 4.7*inch])
                t_details.setStyle(TableStyle([
                    ('VALIGN', (0,0), (-1,-1), 'TOP'),
                    ('GRID', (0,0), (-1,-1), 0.5, c_border),
                    ('TOPPADDING', (0,0), (-1,-1), 5),
                    ('BOTTOMPADDING', (0,0), (-1,-1), 5),
                    ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#f8fafc')),
                ]))
                f_elements.append(t_details)
                f_elements.append(Spacer(1, 8))
                
                # Description
                # BUG FIX: rendered raw, unlike every other dynamic text
                # field in this function (metric/remediation steps all go
                # through _pdf_safe). description ordinarily comes from the
                # static CVSS_DATABASE table, not attacker-controlled scan
                # data, so this isn't an injection risk in practice today --
                # but it crashed PDF generation outright the moment a
                # description contained a literal '<' (confirmed: adding a
                # new CVSS_DATABASE entry whose description mentioned
                # "<script>" as plain text made reportlab's markup parser
                # choke on it as an unclosed tag, taking down the whole
                # report). Escaping it costs nothing for the normal case and
                # removes this whole class of bug.
                f_elements.append(Paragraph("<b>Vulnerability Description:</b>", style_meta_label))
                f_elements.append(Paragraph(_pdf_safe(description), style_body))
                f_elements.append(Spacer(1, 5))
                
                # Evidence
                # BUG FIX: 'metric' is the scan's raw observed evidence text —
                # it can literally contain the target's reflected response
                # (e.g. an XSS PoC's actual payload/markup). Passed unescaped
                # to Paragraph() this either vanishes (unknown tags are
                # silently dropped) or crashes the whole PDF build (unbalanced
                # '<'), losing exactly the proof a client needs. Escape it.
                f_elements.append(Paragraph("<b>Exploitation / Observed Details:</b>", style_meta_label))
                f_elements.append(Paragraph(_pdf_safe(f["metric"]), style_body))
                f_elements.append(Spacer(1, 5))

                # AI Validation -- an independent LLM-reviewed verdict on this
                # finding's evidence, only present when --llm-validate was
                # used for this scan (see core/llm_validator.py).
                ai = f.get("ai_validation")
                if ai:
                    f_elements.append(Paragraph("<b>AI Validation:</b>", style_meta_label))
                    verdict_label = {
                        "CONFIRMED": "Confirmed",
                        "FALSE_POSITIVE": "Ruled out",
                        "NEEDS_FOLLOW_UP": "Needs follow-up",
                        "UNCERTAIN": "Needs follow-up",
                        "UNVALIDATED": "Not reviewed",
                    }.get(ai.get("verdict"), ai.get("verdict", "Needs follow-up"))
                    ai_text = f"<b>{_pdf_safe(verdict_label)}</b> — {_pdf_safe(ai.get('reasoning', ''))}"
                    if ai.get("blocking_control"):
                        ai_text += f"<br/><i>Protected by: {_pdf_safe(ai['blocking_control'])}</i>"
                    if ai.get("severity_disputed") and ai.get("suggested_severity"):
                        ai_text += (f"<br/><i>Reviewer would rate this {_pdf_safe(ai['suggested_severity'])}"
                                    f"{': ' + _pdf_safe(ai['severity_rationale']) if ai.get('severity_rationale') else ''}</i>")
                    if ai.get("next_step"):
                        ai_text += f"<br/><i>Suggested next step: {_pdf_safe(ai['next_step'])}</i>"
                    f_elements.append(Paragraph(ai_text, style_body))
                    f_elements.append(Spacer(1, 5))

                # Remediation
                f_elements.append(Paragraph("<b>Remediation Guidance:</b>", style_meta_label))

                rem_text = f"<b>Fix Action Steps:</b><br/>"
                for step in f['remediation']['steps']:
                    rem_text += f"• {_pdf_safe(step)}<br/>"
                if f['remediation'].get('references'):
                    rem_text += f"<br/><b>References:</b><br/>"
                    for ref in f['remediation']['references']:
                        rem_text += f"• {_pdf_safe(ref)}<br/>"
                
                f_elements.append(Paragraph(rem_text, style_body))

                # Keep a finding's title, details table and description on
                # one page, and let the rest flow. Keeping the whole finding
                # together pushed long findings past the section heading
                # (leaving it alone on a page) and spilled their trailing
                # space onto an otherwise blank page.
                head = 5 if len(f_elements) > 5 else len(f_elements)
                story.append(KeepTogether(f_elements[:head]))
                story.extend(f_elements[head:])
                if idx < len(findings):
                    story.append(Spacer(1, 20))
        
        # --- VULNERABILITY SUMMARY INDEX ---
        story.append(PageBreak())
        story.append(Paragraph("5. Vulnerability Summary Index", style_h1))
        story.append(Paragraph(
            "Below is a consolidated summary index of all vulnerability findings identified during the assessment. "
            "Refer to Section 4 for technical details and remediation steps for each finding.",
            style_body
        ))
        story.append(Spacer(1, 12))
        
        if not findings:
            story.append(Paragraph("No vulnerabilities were identified during this assessment cycle.", style_body))
        else:
            sum_headers = [
                Paragraph("<b>ID</b>", style_meta_label),
                Paragraph("<b>Vulnerability</b>", style_meta_label),
                Paragraph("<b>Detection Module</b>", style_meta_label),
                Paragraph("<b>Severity</b>", style_meta_label),
                Paragraph("<b>CVSS Score</b>", style_meta_label),
            ]
            
            sum_rows = []
            for idx, f in enumerate(findings, 1):
                sev_text = f["severity"].upper()
                if sev_text == "CRITICAL":
                    sev_color = "#ef4444"
                elif sev_text == "HIGH":
                    sev_color = "#f97316"
                elif sev_text == "MEDIUM":
                    sev_color = "#eab308"
                elif sev_text == "LOW":
                    sev_color = "#06b6d4"
                else:
                    sev_color = "#64748b"
                    
                sum_rows.append([
                    Paragraph(str(idx), style_body),
                    Paragraph(_pdf_safe(f["name"].replace('_', ' ')), style_body_bold),
                    Paragraph(_pdf_safe(f["module"]), style_body),
                    Paragraph(f"<font color='{sev_color}'><b>{_pdf_safe(sev_text)}</b></font>", style_body),
                    Paragraph(str(f["cvss"]["score"]), style_body),
                ])
                
            t_sum_data = [sum_headers] + sum_rows
            t_sum = Table(t_sum_data, colWidths=[0.5*inch, 2.3*inch, 1.8*inch, 1.0*inch, 0.9*inch])
            t_sum.setStyle(TableStyle([
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
                ('GRID', (0,0), (-1,-1), 0.5, c_border),
                ('TOPPADDING', (0,0), (-1,-1), 5),
                ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ]))
            story.append(t_sum)
        
        # --- RISK EVALUATION & DISCLOSURE ---
        story.append(PageBreak())
        story.append(Paragraph("6. Risk Assessment & Responsible Disclosure", style_h1))
        story.append(Paragraph(
            "This report has been compiled in good faith to help improve the target's security posture. "
            "Each finding includes the evidence the scanner recorded; findings without a working proof of concept "
            "should be confirmed manually. Automated testing does not find every vulnerability, so a clean "
            "result is not a guarantee of security.",
            style_body
        ))
        
        story.append(Spacer(1, 20))
        story.append(Paragraph("Disclaimer:", style_meta_label))
        story.append(Paragraph(
            "This document is proprietary and confidential. It contains sensitive security findings that could be exploited if public. "
            "Ensure access is limited to internal technical stakeholders and authorized administrators.",
            style_body
        ))
        
        # Build document
        def add_page_number(canvas, doc):
            canvas.saveState()
            canvas.setFont('Helvetica', 8)
            canvas.setFillColor(colors.HexColor('#64748b'))
            
            # Centralized header logo on every page (stretched to fit printable width)
            current_dir = os.path.dirname(os.path.abspath(__file__))
            logo_path = None
            for cand in [
                os.path.abspath("PPT-HEADER.png"),
                os.path.join(current_dir, "PPT-HEADER.png"),
                os.path.join(current_dir, "..", "PPT-HEADER.png"),
                os.path.join(current_dir, "..", "..", "PPT-HEADER.png"),
            ]:
                if os.path.exists(cand):
                    logo_path = cand
                    break
            if logo_path and os.path.exists(logo_path):
                canvas.drawImage(logo_path, 54, 792 - 76, width=504, height=70, mask='auto')
            
            # Separator line on pages > 1
            if doc.page > 1:
                canvas.setStrokeColor(colors.HexColor('#cbd5e1'))
                canvas.setLineWidth(0.5)
                canvas.line(54, 792 - 80, 8.5 * 72 - 54, 792 - 80)
            
            # Running Footer
            page_num = canvas.getPageNumber()
            canvas.drawString(54, 36, "CONFIDENTIAL — INTERNAL AUDIT")
            canvas.drawRightString(8.5 * 72 - 54, 36, f"Page {page_num}")
            canvas.setStrokeColor(colors.HexColor('#cbd5e1'))
            canvas.setLineWidth(0.5)
            canvas.line(54, 45, 8.5 * 72 - 54, 45)
            
            canvas.restoreState()
            
        doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
        self._secure_file(file_path)
        return file_path

    def generate_poc_pdf_report(self, target, all_pocs, metadata=None):
        """
        Generate a detailed Proof of Concept (PoC) PDF report.
        Strictly follows the 12-section structured template:
        1. Cover Page
        2. Executive Summary
        3. Vulnerability Information
        4. Vulnerability Description
        5. Test Environment & Scope
        6. Proof of Concept
        7. Evidence
        8. Result
        9. Security Impact
        10. Remediation
        11. References
        12. Disclosure / Authorization Statement
        """
        metadata = metadata or {}
        timestamp = metadata.get("timestamp") or (datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6])
        # See generate_html_report's identical comment: show the friendly
        # repo/zip name instead of a meaningless server-side upload path
        # for Code Review scans. `target` itself stays the real path for
        # _compile_executive_summary's suppression fingerprinting below.
        display_target = metadata.get("codebase_filename") or target
        metadata["target"] = target
        metadata["timestamp"] = timestamp
        exec_summary, findings = self._compile_executive_summary(all_pocs, target)
        file_path = os.path.join(self.output_dir, f"dbas_poc_report_{timestamp}.pdf")
        
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether, HRFlowable
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.units import inch
        
        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=54, leftMargin=54,
            topMargin=92, bottomMargin=54
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        # Color palette
        c_primary = colors.HexColor('#0f172a')   # Slate 900
        c_secondary = colors.HexColor('#1e293b') # Slate 800
        c_accent = colors.HexColor('#e85e2a')    # Orange 500
        c_border = colors.HexColor('#cbd5e1')    # Slate 300
        
        # Style definitions
        style_title = ParagraphStyle(
            'PocTitle', parent=styles['Normal'],
            fontName='Helvetica-Bold', fontSize=24, leading=28, textColor=c_primary, spaceAfter=12
        )
        style_subtitle = ParagraphStyle(
            'PocSub', parent=styles['Normal'],
            fontName='Helvetica', fontSize=12, leading=16, textColor=colors.HexColor('#64748b'), spaceAfter=30
        )
        style_h1 = ParagraphStyle(
            'PocH1', parent=styles['Normal'],
            fontName='Helvetica-Bold', fontSize=14, leading=18, textColor=c_primary,
            spaceBefore=16, spaceAfter=8, keepWithNext=True
        )
        style_h2 = ParagraphStyle(
            'PocH2', parent=styles['Normal'],
            fontName='Helvetica-Bold', fontSize=11, leading=14, textColor=c_secondary,
            spaceBefore=10, spaceAfter=6, keepWithNext=True
        )
        style_body = ParagraphStyle(
            'PocBody', parent=styles['Normal'],
            fontName='Helvetica', fontSize=9.5, leading=13.5, textColor=colors.HexColor('#334155'), spaceAfter=6
        )
        style_code = ParagraphStyle(
            'PocCode', parent=styles['Normal'],
            fontName='Courier', fontSize=7.5, leading=10, textColor=colors.HexColor('#1e293b'),
            spaceAfter=4, backColor=colors.HexColor('#f8fafc'), borderColor=c_border, borderWidth=0.5, borderPadding=8
        )
        style_meta_label = ParagraphStyle(
            'PocMetaLabel', parent=styles['Normal'],
            fontName='Helvetica-Bold', fontSize=9.5, leading=13, textColor=colors.HexColor('#475569')
        )
        style_meta_val = ParagraphStyle(
            'PocMetaVal', parent=styles['Normal'],
            fontName='Helvetica', fontSize=9.5, leading=13, textColor=colors.HexColor('#0f172a')
        )

        # ─── 1. COVER PAGE ───
        story.append(Spacer(1, 1.5 * inch))
        story.append(Paragraph("PROOF OF CONCEPT (PoC) VERIFICATION REPORT", style_title))
        story.append(Paragraph("Vulnerability Reproduction & Exploitation Evidence", style_subtitle))
        story.append(HRFlowable(width="100%", thickness=3, color=c_accent, spaceBefore=5, spaceAfter=25))
        
        # BUG FIX: same reportlab markup-injection issue as generate_pdf_report
        # — see _pdf_safe() — target/scope/operator are user/scan data.
        meta_data = [
            [Paragraph("Target Environment:", style_meta_label), Paragraph(_pdf_safe(display_target), style_meta_val)],
            [Paragraph("Scope of Testing:", style_meta_label), Paragraph(_pdf_safe(metadata.get("scope", "Full Scan")), style_meta_val)],
            [Paragraph("Lead Operator:", style_meta_label), Paragraph(_pdf_safe(metadata.get("operator", "Nyxel Automated")), style_meta_val)],
            [Paragraph("Generation Date:", style_meta_label), Paragraph(datetime.now().strftime("%B %d, %Y"), style_meta_val)],
        ]
        t_meta = Table(meta_data, colWidths=[2.0*inch, 4.0*inch])
        t_meta.setStyle(TableStyle([
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('TOPPADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(t_meta)
        
        story.append(Spacer(1, 2.5 * inch))
        style_notice = ParagraphStyle(
            'PocNotice', parent=style_body, fontSize=8, leading=11, textColor=colors.HexColor('#94a3b8'), alignment=1
        )
        story.append(Paragraph("RESTRICTED ACCESS — FOR SECURITY AUDIT USE ONLY", style_notice))
        story.append(PageBreak())

        # ─── 2. EXECUTIVE SUMMARY ───
        story.append(Paragraph("2. Executive Summary", style_h1))
        summary_text = (
            f"During the security verification audit on target <b>{display_target}</b>, Nyxel successfully reproduced "
            f"and validated <b>{exec_summary['total_findings']}</b> vulnerability endpoints. This report contains "
            f"isolated step-by-step reproduction instructions and response evidence for each finding. "
            f"The overall security validation posture has been scored as <b>{exec_summary['risk_rating']}</b>."
        )
        story.append(Paragraph(summary_text, style_body))
        story.append(Spacer(1, 10))

        # Loop findings
        for idx, f in enumerate(findings, 1):
            vuln_name = f["name"]
            mod_name = f["module"]
            severity = f["severity"].upper()
            score = f["cvss"]["score"]
            cwe = f["cvss"].get("cwe", "N/A")
            desc = f["cvss"]["description"]
            metric = f["metric"]

            # Load actual files if they exist on disk
            sh_path = None
            py_path = None
            request_data = None
            for p_list in all_pocs.values():
                for p in p_list:
                    if p.get("vulnerability") == vuln_name:
                        sh_path = p.get("sh_script")
                        py_path = p.get("py_script")
                        request_data = p.get("request_data") or None
            
            # Resolve subfolders robustly
            if sh_path and not os.path.exists(sh_path) and os.path.exists(os.path.join("DBAS_Engine", sh_path)):
                sh_path = os.path.join("DBAS_Engine", sh_path)
            if py_path and not os.path.exists(py_path) and os.path.exists(os.path.join("DBAS_Engine", py_path)):
                py_path = os.path.join("DBAS_Engine", py_path)

            sh_content = "# No shell script available."
            if sh_path and os.path.exists(sh_path):
                try:
                    with open(sh_path, "r", encoding="utf-8") as file:
                        sh_content = file.read()
                except Exception:
                    pass

            py_content = "# No python script available."
            if py_path and os.path.exists(py_path):
                try:
                    with open(py_path, "r", encoding="utf-8") as file:
                        py_content = file.read()
                except Exception:
                    pass

            story.append(PageBreak())
            story.append(Paragraph(f"Finding #{idx}: {_pdf_safe(vuln_name.replace('_', ' '))}", style_title))
            story.append(HRFlowable(width="100%", thickness=1, color=c_border, spaceBefore=4, spaceAfter=10))

            # ─── 3. VULNERABILITY INFORMATION ───
            story.append(Paragraph("3. Vulnerability Information", style_h1))
            info_data = [
                [Paragraph("<b>Vulnerability Name:</b>", style_meta_label), Paragraph(_pdf_safe(vuln_name.replace('_', ' ')), style_meta_val)],
                [Paragraph("<b>Severity / CVSS Score:</b>", style_meta_label), Paragraph(f"{_pdf_safe(severity)} (CVSS {score})", style_meta_val)],
                [Paragraph("<b>CWE Classification:</b>", style_meta_label), Paragraph(_pdf_safe(cwe or "N/A"), style_meta_val)],
                [Paragraph("<b>Affected Target:</b>", style_meta_label), Paragraph(_pdf_safe(f.get("representative_url") or display_target), style_meta_val)],
                [Paragraph("<b>Status:</b>", style_meta_label), Paragraph("Successfully Reproduced", style_meta_val)],
            ]
            t_info = Table(info_data, colWidths=[2.0*inch, 4.5*inch])
            t_info.setStyle(TableStyle([
                ('VALIGN', (0,0), (-1,-1), 'TOP'),
                ('GRID', (0,0), (-1,-1), 0.5, c_border),
                ('TOPPADDING', (0,0), (-1,-1), 4),
                ('BOTTOMPADDING', (0,0), (-1,-1), 4),
                ('BACKGROUND', (0,0), (0,-1), colors.HexColor('#f8fafc')),
            ]))
            story.append(t_info)
            story.append(Spacer(1, 10))

            # ─── 4. VULNERABILITY DESCRIPTION ───
            # BUG FIX: same unescaped-description crash as generate_pdf_report
            # (see its comment) -- a CVSS_DATABASE description containing a
            # literal '<' takes down the whole PoC report, not just the main
            # one, since both read the same f["cvss"]["description"].
            story.append(Paragraph("4. Vulnerability Description", style_h1))
            story.append(Paragraph(_pdf_safe(desc), style_body))
            story.append(Spacer(1, 10))

            # ─── 5. TEST ENVIRONMENT & SCOPE ───
            story.append(Paragraph("5. Test Environment & Scope", style_h1))
            # BUG FIX: this used to unconditionally say "loopback endpoints"
            # even when the actual target was a real remote host, which is
            # misleading in a report meant to document what was actually
            # tested. Describe the real target instead.
            scope_text = (
                f"Verification testing was conducted against <b>{_pdf_safe(display_target)}</b> using dynamic "
                f"request payloads issued by the Nyxel scanning engine. Scope was limited to the "
                f"authorized target and modules selected for this assessment; testing did not extend "
                f"beyond the finding's specific reproduction path."
            )
            story.append(Paragraph(scope_text, style_body))
            story.append(Spacer(1, 10))

            # ─── 6. PROOF OF CONCEPT ───
            story.append(Paragraph("6. Proof of Concept Steps", style_h1))
            
            # BUG FIX: Steps 1/2/4 previously used fixed wording written for
            # one specific finding shape (credential/injection testing --
            # "breach files", "signature reflection or session
            # authentication bypass", "capture cookie headers") but were
            # printed for EVERY finding regardless of module. For a CORS,
            # Bot Evaluator, or Rate Limit finding (none of which inject a
            # payload, check credentials, or involve session auth at all)
            # this read as inaccurate boilerplate rather than a real
            # description of what was tested -- confirmed in practice: the
            # generated Playwright Headless Bypass and CORS Misconfiguration
            # PoC pages both claimed testing "matching breach files" and
            # verification "confirming signature reflection or session
            # authentication bypass," neither of which happened. Reworded to
            # describe what genuinely happens for every module (baseline
            # comparison, a crafted request, its recorded evidence) without
            # asserting a specific mechanism that may not apply.
            story.append(Paragraph("<b>Step 1: Initial State</b>", style_h2))
            story.append(Paragraph("The target service is running and accessible. Nyxel establishes a baseline request/response for this endpoint before sending any crafted test input, per this module's own baseline-differential detection logic.", style_body))

            story.append(Paragraph("<b>Step 2: Testing Action</b>", style_h2))
            story.append(Paragraph(f"Nyxel triggers the <b>{_pdf_safe(mod_name)}</b> module, which sends the crafted request shown in the evidence below to the target endpoint.", style_body))

            story.append(Paragraph("<b>Step 3: Vulnerable Behavior</b>", style_h2))
            # BUG FIX: 'metric' is scan evidence and can contain the target's
            # raw reflected response (e.g. actual XSS payload markup). See
            # _pdf_safe() — unescaped this silently drops the proof text or
            # crashes PDF generation outright.
            story.append(Paragraph(f"The server processes the payload and returns the following observed behavior: <i>{_pdf_safe(metric)}</i>.", style_body))

            story.append(Paragraph("<b>Step 4: Verification</b>", style_h2))
            story.append(Paragraph("The response above is compared against this module's baseline/differential check (Step 1) and its detection criteria for this vulnerability class before being confirmed and included in this report.", style_body))
            story.append(Spacer(1, 10))

            # ─── 7. EVIDENCE ───
            story.append(Paragraph("7. Exploitation Evidence", style_h1))
            
            story.append(Paragraph("<b>Figure 1: Exploit Script Output</b>", style_h2))
            # Escape XML entities for safety inside report lab paragraph
            escaped_sh = sh_content.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            story.append(Paragraph(f"<font face='Courier' size='7'>{escaped_sh}</font>", style_code))
            story.append(Spacer(1, 8))

            # BUG FIX: this block used to render a hardcoded, fabricated
            # "GET {target} / Host: ... / User-Agent: Nyxel Verification
            # Client" request regardless of what was actually sent -- even
            # though the real request (method, URL, headers, cookies, body)
            # that produced this finding was already captured in
            # request_data and just wasn't being used here. A report meant
            # to serve as exploitation evidence must show the request that
            # was actually issued, not a plausible-looking reconstruction.
            story.append(Paragraph("<b>Figure 2: Captured Request</b>", style_h2))
            if request_data:
                req_method = request_data.get("method", "GET")
                req_url = request_data.get("url", target)
                req_lines = [f"{req_method} {req_url}"]
                for hk, hv in (request_data.get("headers") or {}).items():
                    req_lines.append(f"{hk}: {hv}")
                if request_data.get("cookies"):
                    cookie_str = "; ".join(f"{k}={v}" for k, v in request_data["cookies"].items())
                    req_lines.append(f"Cookie: {cookie_str}")
                if request_data.get("data"):
                    req_lines.append("")
                    req_lines.append(str(request_data["data"]))
                req_headers_real = "\n".join(req_lines)
                story.append(Paragraph(_pdf_safe(req_headers_real), style_code))
            else:
                story.append(Paragraph(
                    "No structured request capture is available for this finding — see the exploit "
                    "script above (Figure 1) for the exact request that was issued.", style_body
                ))
            story.append(Spacer(1, 8))

            # BUG FIX: same issue as Figure 2 -- this rendered a fabricated
            # "HTTP/1.1 200 OK" response block for every finding regardless
            # of what the target actually returned. Nyxel doesn't capture a
            # full raw response object per finding, so rather than keep
            # fabricating one, show the real observed evidence string
            # (`metric`) that the module actually captured and used to
            # confirm this finding -- that's real, not synthesized.
            story.append(Paragraph("<b>Figure 3: Observed Evidence</b>", style_h2))
            story.append(Paragraph(_pdf_safe(metric), style_code))
            story.append(Spacer(1, 10))

            # ─── 8. RESULT ───
            story.append(Paragraph("8. Reproduction Result", style_h1))
            story.append(Paragraph("<b>Result Status:</b> <font color='#16a34a'><b>Successfully Reproduced</b></font>", style_body))
            story.append(Spacer(1, 10))

            # ─── 9. SECURITY IMPACT ───
            story.append(Paragraph("9. Security Impact", style_h1))
            impact_text = _pdf_safe(
                f["remediation"].get(
                    "business_impact",
                    "Successful exploitation of this finding allows attackers to compromise security "
                    "integrity, resulting in unauthorized actions, data leakage, or service denial.",
                )
            )
            story.append(Paragraph(impact_text, style_body))
            story.append(Spacer(1, 10))

            # ─── 10. REMEDIATION ───
            story.append(Paragraph("10. Remediation Guidance", style_h1))
            rem_text = f"<b>Fix Steps:</b><br/>"
            for step in f['remediation']['steps']:
                rem_text += f"• {_pdf_safe(step)}<br/>"
            story.append(Paragraph(rem_text, style_body))
            story.append(Spacer(1, 10))

            # ─── 11. REFERENCES ───
            story.append(Paragraph("11. References", style_h1))
            ref_text = ""
            for ref in f['remediation']['references']:
                ref_text += f"• {_pdf_safe(ref)}<br/>"
            story.append(Paragraph(ref_text, style_body))
            story.append(Spacer(1, 10))

            # ─── 12. DISCLOSURE STATEMENT ───
            story.append(Paragraph("12. Disclosure / Authorization Statement", style_h1))
            disclosure = (
                "This verification test is conducted in full compliance with authorized testing scope. "
                "The findings are confidential and intended solely for security remediation purposes. "
                "Redistribution or public disclosure without authorization is strictly prohibited."
            )
            story.append(Paragraph(disclosure, style_body))

        # Doc build layout callback
        def add_page_number(canvas, doc):
            canvas.saveState()
            canvas.setFont('Helvetica', 8)
            canvas.setFillColor(colors.HexColor('#64748b'))
            
            # Centralized header logo on every page (stretched to fit printable width)
            current_dir = os.path.dirname(os.path.abspath(__file__))
            logo_path = None
            for cand in [
                os.path.abspath("PPT-HEADER.png"),
                os.path.join(current_dir, "PPT-HEADER.png"),
                os.path.join(current_dir, "..", "PPT-HEADER.png"),
                os.path.join(current_dir, "..", "..", "PPT-HEADER.png"),
            ]:
                if os.path.exists(cand):
                    logo_path = cand
                    break
            if logo_path and os.path.exists(logo_path):
                canvas.drawImage(logo_path, 54, 792 - 76, width=504, height=70, mask='auto')
            
            # Separator line on pages > 1
            if doc.page > 1:
                canvas.setStrokeColor(colors.HexColor('#cbd5e1'))
                canvas.setLineWidth(0.5)
                canvas.line(54, 792 - 80, 8.5 * 72 - 54, 792 - 80)
            
            # Running Footer
            page_num = canvas.getPageNumber()
            canvas.drawString(54, 36, "CONFIDENTIAL — PoC EVIDENCE")
            canvas.drawRightString(8.5 * 72 - 54, 36, f"Page {page_num}")
            canvas.setStrokeColor(colors.HexColor('#cbd5e1'))
            canvas.setLineWidth(0.5)
            canvas.line(54, 45, 8.5 * 72 - 54, 45)
            
            canvas.restoreState()

        doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
        self._secure_file(file_path)
        return file_path

    def generate_remediation_pdf_report(self, target, all_pocs, metadata=None):
        """
        Generate a dedicated Remediation Roadmap & Action Plan PDF report.
        """
        metadata = metadata or {}
        timestamp = metadata.get("timestamp") or (datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6])
        # See generate_html_report's identical comment: show the friendly
        # repo/zip name instead of a meaningless server-side upload path
        # for Code Review scans. `target` itself stays the real path for
        # _compile_executive_summary's suppression fingerprinting below.
        display_target = metadata.get("codebase_filename") or target
        metadata["target"] = target
        metadata["timestamp"] = timestamp
        exec_summary, findings = self._compile_executive_summary(all_pocs, target)
        file_path = os.path.join(self.output_dir, f"dbas_remediation_report_{timestamp}.pdf")
        
        from reportlab.lib.pagesizes import letter
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors

        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=54, leftMargin=54,
            topMargin=92, bottomMargin=54
        )
        
        story = []
        styles = getSampleStyleSheet()
        
        c_primary = colors.HexColor('#0f172a')
        c_accent = colors.HexColor('#2563eb')
        c_critical = colors.HexColor('#dc2626')
        c_high = colors.HexColor('#ea580c')
        c_medium = colors.HexColor('#d97706')
        c_low = colors.HexColor('#16a34a')

        style_title = ParagraphStyle(
            'RemTitle',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=22,
            leading=26,
            textColor=c_primary,
            spaceAfter=10
        )
        
        style_h1 = ParagraphStyle(
            'RemH1',
            parent=styles['Normal'],
            fontName='Helvetica-Bold',
            fontSize=13,
            leading=16,
            textColor=c_accent,
            spaceBefore=10,
            spaceAfter=6
        )

        style_body = ParagraphStyle(
            'RemBody',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=9.5,
            leading=13,
            textColor=colors.HexColor('#334155'),
            spaceAfter=5
        )

        style_tbl_header = ParagraphStyle('TH', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8.5, leading=10, textColor=colors.white)
        style_tbl_cell = ParagraphStyle('TC', parent=styles['Normal'], fontName='Helvetica', fontSize=8, leading=10, textColor=colors.HexColor('#1e293b'))
        style_tbl_code = ParagraphStyle('TCode', parent=styles['Normal'], fontName='Courier', fontSize=7.5, leading=9.5, textColor=colors.HexColor('#0f172a'))

        # Header / Title
        story.append(Paragraph("NYXEL REMEDIATION ROADMAP & ACTION PLAN", style_title))
        story.append(Paragraph(f"<b>Target Application:</b> {_pdf_safe(display_target)} &nbsp;|&nbsp; <b>Scan Date:</b> {timestamp}", style_body))
        story.append(Spacer(1, 10))

        # Executive Roadmap Overview Table
        story.append(Paragraph("1. Prioritized Fix Matrix", style_h1))
        
        matrix_data = [[
            Paragraph("Priority", style_tbl_header),
            Paragraph("Vulnerability / Finding", style_tbl_header),
            Paragraph("Affected Endpoint", style_tbl_header),
            Paragraph("CWE", style_tbl_header),
            Paragraph("Est. Effort", style_tbl_header)
        ]]
        for f in findings:
            sev = f.get('severity', 'Medium')
            prio = "P0 Critical" if sev == 'Critical' else "P1 High" if sev == 'High' else "P2 Medium" if sev == 'Medium' else "P3 Low"
            cwe = f.get('cvss', {}).get('cwe', 'CWE-200') if isinstance(f.get('cvss'), dict) else 'CWE-200'
            effort = "1-2 Days" if sev in ['Critical', 'High'] else "2-4 Hours"
            
            # BUG FIX: this column is headed "Affected Endpoint" but was
            # filling it with `metric` -- the raw evidence text, not an
            # endpoint. For a grouped finding with many occurrences, metric
            # is the multi-paragraph "This same finding was observed on N
            # occurrence(s)... Additional occurrence(s): ..." dump (see
            # _compile_executive_summary), turning a one-line table cell
            # meant to say which URL to go fix into a wall of text -- exactly
            # what representative_url (the same field the main PDF report
            # already uses for its "Audited Target Endpoint" row) exists to
            # avoid. name/cwe are still scan/finding data -- see _pdf_safe().
            matrix_data.append([
                Paragraph(prio, style_tbl_cell),
                Paragraph(_pdf_safe(f.get('name', 'Vulnerability')), style_tbl_cell),
                Paragraph(_pdf_safe(f.get('representative_url') or display_target), style_tbl_code),
                Paragraph(_pdf_safe(cwe), style_tbl_cell),
                Paragraph(effort, style_tbl_cell)
            ])

        if len(matrix_data) == 1:
            matrix_data.append([
                Paragraph("—", style_tbl_cell),
                Paragraph("No actionable vulnerabilities identified.", style_tbl_cell),
                Paragraph(_pdf_safe(display_target), style_tbl_code),
                Paragraph("N/A", style_tbl_cell),
                Paragraph("0 Hours", style_tbl_cell)
            ])

        t_matrix = Table(matrix_data, colWidths=[75, 160, 145, 60, 64])
        t_matrix.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#1e293b')),
            ('TEXTCOLOR', (0,0), (-1,0), colors.white),
            ('BOTTOMPADDING', (0,0), (-1,-1), 4),
            ('TOPPADDING', (0,0), (-1,-1), 4),
            ('LEFTPADDING', (0,0), (-1,-1), 4),
            ('RIGHTPADDING', (0,0), (-1,-1), 4),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        story.append(t_matrix)
        story.append(Spacer(1, 12))

        # Detailed Actionable Remediation Guidance
        story.append(Paragraph("2. Actionable Remediation Guidelines", style_h1))

        if not findings:
            story.append(Paragraph("All evaluated controls passed security audit. Maintain routine patching and baseline security monitoring.", style_body))
        else:
            for idx, f in enumerate(findings, 1):
                f_elements = []
                sev = f.get('severity', 'Medium')
                color = c_critical if sev == 'Critical' else c_high if sev == 'High' else c_medium if sev == 'Medium' else c_low
                
                # BUG FIX: sev/name/metric/remediation text are scan data —
                # escape the dynamic parts only, leaving our own literal
                # <b>/&nbsp;/&bull; markup untouched, per _pdf_safe().
                f_elements.append(Paragraph(f"<b>{idx}. [{_pdf_safe(sev.upper())}] {_pdf_safe(f.get('name', 'Finding'))}</b>", ParagraphStyle('FHead', parent=style_h1, textColor=color)))
                # BUG FIX: same "Endpoint" mislabeled with raw evidence text
                # bug as the Prioritized Fix Matrix above (see that comment)
                # -- this section printed "Endpoint: Evasion Rating: Perfect"
                # and "Endpoint: Static Access-Control-Allow-Origin value
                # does not match..." instead of an actual endpoint.
                f_elements.append(Paragraph(f"<b>Endpoint:</b> <font face='Courier'>{_pdf_safe(f.get('representative_url') or display_target)}</font>", style_body))

                rem = f.get('remediation', {})
                if isinstance(rem, dict):
                    if rem.get('title'):
                        f_elements.append(Paragraph(f"<b>Strategy:</b> {_pdf_safe(rem['title'])}", style_body))
                    if rem.get('steps'):
                        f_elements.append(Paragraph("<b>Implementation Steps:</b>", style_body))
                        steps = rem['steps'] if isinstance(rem['steps'], list) else [str(rem['steps'])]
                        for s_idx, step in enumerate(steps, 1):
                            f_elements.append(Paragraph(f"&nbsp;&nbsp;{s_idx}. {_pdf_safe(step)}", style_body))
                    if rem.get('references'):
                        refs = rem['references'] if isinstance(rem['references'], list) else [str(rem['references'])]
                        f_elements.append(Paragraph(f"<b>References:</b> {' &bull; '.join(_pdf_safe(r) for r in refs)}", style_body))
                elif isinstance(rem, str):
                    f_elements.append(Paragraph(f"<b>Recommended Action:</b> {_pdf_safe(rem)}", style_body))

                f_elements.append(Spacer(1, 8))
                story.append(KeepTogether(f_elements))

        def add_page_number(canvas, doc):
            canvas.saveState()
            canvas.setFont('Helvetica', 8)
            canvas.setFillColor(colors.HexColor('#64748b'))
            
            # Centralized header logo on every page
            current_dir = os.path.dirname(os.path.abspath(__file__))
            logo_path = None
            for cand in [
                os.path.abspath("PPT-HEADER.png"),
                os.path.join(current_dir, "PPT-HEADER.png"),
                os.path.join(current_dir, "..", "PPT-HEADER.png"),
                os.path.join(current_dir, "..", "..", "PPT-HEADER.png"),
            ]:
                if os.path.exists(cand):
                    logo_path = cand
                    break
            if logo_path and os.path.exists(logo_path):
                canvas.drawImage(logo_path, 54, 792 - 76, width=504, height=70, mask='auto')
            
            # Separator line on pages > 1
            if doc.page > 1:
                canvas.setStrokeColor(colors.HexColor('#cbd5e1'))
                canvas.setLineWidth(0.5)
                canvas.line(54, 792 - 80, 8.5 * 72 - 54, 792 - 80)

            # Running Footer
            page_num = canvas.getPageNumber()
            canvas.drawString(54, 36, "CONFIDENTIAL — NYXEL REMEDIATION ROADMAP")
            canvas.drawRightString(8.5 * 72 - 54, 36, f"Page {page_num}")
            canvas.setStrokeColor(colors.HexColor('#cbd5e1'))
            canvas.setLineWidth(0.5)
            canvas.line(54, 45, 8.5 * 72 - 54, 45)
            
            canvas.restoreState()

        doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
        self._secure_file(file_path)
        return file_path
