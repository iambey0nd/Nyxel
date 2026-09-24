# Module 7 — Bot Detection Evaluator

Tests how effectively any website detects and blocks bot traffic.
Simulates 13 bot profiles across 5 tiers plus a humanized Playwright browser.

---

## Install

```bash
pip install -r requirements.txt
python -m playwright install chromium
```

---

## Quick start

```bash
# Full evaluation (HTTP probes + humanized browser)
python main.py https://example.com

# Save HTML report
python main.py https://example.com --output report.html

# Save JSON report
python main.py https://example.com --output report.json

# 3 humanized browser runs
python main.py https://example.com --humanized-runs 3

# Skip humanized probes (faster, HTTP only)
python main.py https://example.com --no-humanized

# Watch the browser run (not headless)
python main.py https://example.com --show-browser
```

---

## File structure

```
main.py               CLI entry point
evaluator.py          Core engine — orchestrates all probes, computes metrics
bot_profiles.py       All bot profiles (Tier 1–4 + baseline)
human_behavior.py     Mouse curves, scroll, typing, device profiles
humanized_bot.py      Playwright bot with stealth patches + human behaviour
challenge_detector.py Detects CAPTCHA, JS challenges, HTTP blocks
report_generator.py   Generates HTML / JSON reports
requirements.txt      Dependencies
```

---

## Bot profiles

| Tier | Profiles | What they simulate |
|------|----------|--------------------|
| 1 | python-requests, curl, scrapy, httpx | Basic scripts — easiest to detect |
| 2 | Headless Chrome, PhantomJS, Selenium | Automated browsers |
| 3 | Disguised bot, Playwright stealth | Full Chrome headers, spoofed OS |
| 4 | UA rotation, referrer spoofing, cookie persistence, throttled | Human-mimicking headers + timing |
| 5 | Humanized Playwright | Real Chromium with stealth JS patches + human behaviour |
| 0 | Real human baseline | Verifies site allows legitimate users |

---

## Outputs

| Metric | What it means |
|--------|---------------|
| Detection accuracy | % of bots correctly detected / challenged |
| False positive rate | % of human-like requests wrongly blocked |
| False negative rate | % of bots that slipped through |
| CAPTCHA score | Strength of CAPTCHA (0–100) |
| JS challenge score | Strength of JS challenge (0–100) |
| Humanized evasion | % of humanized browser runs that evaded detection |
| Overall score | Weighted composite (0–100) |

---

## Humanized bot — what it patches

| Signal | Technique |
|--------|-----------|
| `navigator.webdriver` | Removed (set to `undefined`) |
| `navigator.plugins` | Fake Chrome plugin array |
| `window.chrome` | Added runtime object |
| WebGL vendor | Replaces SwiftShader with Intel Iris |
| Hardware | `hardwareConcurrency=8`, `deviceMemory=8` |
| Mouse movement | Cubic Bezier curves + micro-jitter + overshoot |
| Scroll | Variable chunks, backscroll, reading pauses |
| Typing | Log-normal rhythm, 4% typo + backspace |
| Device profile | 7 real configs weighted by market share |
| Timezone / locale | Consistent per device |

---

## Use in code

```python
from evaluator import BotDetectionEvaluator
from report_generator import save_html

e = BotDetectionEvaluator(humanized_runs=2)
report = e.evaluate("https://yoursite.com")
save_html(report, "report.html")
```
