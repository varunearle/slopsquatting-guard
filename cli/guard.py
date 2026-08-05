#!/usr/bin/env python3
"""
Slopsquatting Guard — command line check.

Scans a dependency manifest and exits non-zero if anything is blocked, so it can
sit in front of an install step or in CI.

    python cli/guard.py package.json
    python cli/guard.py requirements.txt --api https://your-app.onrender.com
    python cli/guard.py package.json --fail-on review

Exit codes:
    0  nothing to act on
    1  at least one dependency was blocked (or held, with --fail-on review)
    2  the scan could not be completed
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_API = "http://127.0.0.1:8000"

RESET = "\033[0m"
COLOURS = {
    "BLOCK": "\033[1;31m",
    "PHANTOM": "\033[1;35m",
    "REVIEW": "\033[1;33m",
    "CLEAR": "\033[0;32m",
    "UNKNOWN": "\033[0;37m",
}


def colour(verdict: str, text: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLOURS.get(verdict, '')}{text}{RESET}"


def request_scan(api: str, content: str, timeout: float) -> dict:
    payload = json.dumps({"content": content}).encode("utf-8")
    request = urllib.request.Request(
        f"{api.rstrip('/')}/api/scan",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check a dependency manifest for hallucinated and typosquatted packages."
    )
    parser.add_argument("manifest", help="path to package.json, requirements.txt, or a source file")
    parser.add_argument("--api", default=DEFAULT_API, help=f"scanner URL (default {DEFAULT_API})")
    parser.add_argument(
        "--fail-on",
        choices=("block", "review"),
        default="block",
        help="severity that should fail the run (default: block)",
    )
    parser.add_argument("--timeout", type=float, default=90.0, help="seconds to wait")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--json", action="store_true", help="emit raw JSON instead of a report")
    args = parser.parse_args()

    path = Path(args.manifest)
    if not path.is_file():
        print(f"error: no such file: {path}", file=sys.stderr)
        return 2

    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: could not read {path}: {exc}", file=sys.stderr)
        return 2

    if not content.strip():
        print(f"error: {path} is empty", file=sys.stderr)
        return 2

    try:
        data = request_scan(args.api, content, args.timeout)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        try:
            detail = json.loads(body).get("detail", body)
        except json.JSONDecodeError:
            detail = body
        print(f"error: scanner returned HTTP {exc.code}: {detail}", file=sys.stderr)
        return 2
    except urllib.error.URLError as exc:
        print(f"error: could not reach the scanner at {args.api}: {exc.reason}", file=sys.stderr)
        print("       start it locally with: uvicorn backend.app.main:app", file=sys.stderr)
        return 2
    except (TimeoutError, json.JSONDecodeError) as exc:
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        render_report(data, path, use_colour=not args.no_color)

    summary = data.get("summary", {})
    blocking = summary.get("blocked", 0) + summary.get("phantom", 0)
    if args.fail_on == "review":
        blocking += summary.get("review", 0)

    return 1 if blocking else 0


def render_report(data: dict, path: Path, use_colour: bool) -> None:
    summary = data.get("summary", {})
    results = data.get("results", [])

    print()
    print(f"  slopsquatting guard — {path.name}  ({data.get('ecosystem', '?')})")
    print("  " + "-" * 62)

    for item in results:
        verdict = item.get("verdict", "UNKNOWN")
        badge = colour(verdict, f"{verdict:<8}", use_colour)
        name = item.get("name", "")
        score = item.get("score_percent", 0)
        print(f"  {badge} {name[:34]:<36} {score:>5}%")
        if verdict in ("BLOCK", "PHANTOM", "REVIEW"):
            print(f"           {item.get('headline', '')}")

    print("  " + "-" * 62)
    print(
        f"  {summary.get('total', 0)} checked · "
        f"{summary.get('blocked', 0)} blocked · "
        f"{summary.get('phantom', 0)} nonexistent · "
        f"{summary.get('review', 0)} to review · "
        f"{summary.get('clear', 0)} clear"
    )

    if data.get("truncated"):
        print(f"  (only the first {data.get('limit')} dependencies were checked)")
    print()


if __name__ == "__main__":
    sys.exit(main())
