"""
main.py — Module 7: Bot Detection Evaluator
CLI entry point.

Usage:
    python main.py https://example.com
    python main.py https://example.com --output report.html
    python main.py https://example.com --output report.json
    python main.py https://example.com --humanized-runs 3 --no-humanized
    python main.py https://example.com --show-browser --quiet
"""

import argparse
import sys
from .evaluator import BotDetectionEvaluator
from .report_generator import save_html, save_json


def main():
    parser = argparse.ArgumentParser(
        description="Module 7 — Bot Detection Evaluator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py https://example.com
  python main.py https://example.com --output report.html
  python main.py https://example.com --humanized-runs 3
  python main.py https://example.com --no-humanized --output report.json
  python main.py https://example.com --show-browser
        """,
    )

    parser.add_argument("url",               help="Target URL (e.g. https://example.com)")
    parser.add_argument("--output",  "-o",   help="Save report: .html or .json")
    parser.add_argument("--humanized-runs",  type=int, default=2,
                        help="Number of humanized Playwright runs (default: 2)")
    parser.add_argument("--no-humanized",    action="store_true",
                        help="Skip humanized browser probes (faster)")
    parser.add_argument("--show-browser",    action="store_true",
                        help="Show browser window during humanized probes")
    parser.add_argument("--timeout",         type=float, default=12.0,
                        help="HTTP timeout in seconds (default: 12)")
    parser.add_argument("--delay",           type=float, default=1.0,
                        help="Delay between HTTP probes in seconds (default: 1)")
    parser.add_argument("--quiet",           action="store_true",
                        help="Suppress live console output")
    args = parser.parse_args()

    url = args.url
    if not url.startswith("http"):
        url = "https://" + url

    evaluator = BotDetectionEvaluator(
        timeout=args.timeout,
        http_delay=args.delay,
        humanized_runs=args.humanized_runs,
        run_humanized=not args.no_humanized,
        headless=not args.show_browser,
        verbose=not args.quiet,
    )

    report = evaluator.evaluate(url)

    if args.output:
        if args.output.endswith(".html"):
            save_html(report, args.output)
        else:
            save_json(report, args.output)
    else:
        import json
        from dataclasses import asdict
        print(json.dumps(asdict(report), indent=2, default=str))


if __name__ == "__main__":
    main()
