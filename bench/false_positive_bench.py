"""
False-positive benchmark.

A blocking tool that developers switch off is worth nothing, so the number that
matters is not "does it catch the bad package" — it is "how often does it stop a
legitimate one".

The hardest cases are packages published in the last few days: brand new, zero
adoption, frequently no repository link. Those are exactly the properties a
naive "new and unpopular means dangerous" filter punishes. This benchmark pulls
that population live from the PyPI newest-packages feed and from npm search, and
reports how many are blocked or held.

Usage:
    python bench/false_positive_bench.py [--limit 60] [--json out.json]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[0].parent))

import httpx  # noqa: E402

from backend.app import registries, scoring  # noqa: E402

PYPI_NEWEST_FEED = "https://pypi.org/rss/packages.xml"
NPM_SEARCH = "https://registry.npmjs.org/-/v1/search"

NPM_SEED_QUERIES = (
    "http client", "cli tool", "react hook", "date utility", "logger",
    "validation", "markdown parser", "test helper", "config loader", "queue",
)


async def collect_pypi_new(limit: int) -> list[str]:
    async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
        response = await client.get(PYPI_NEWEST_FEED)
        response.raise_for_status()
    titles = re.findall(r"<title>([^<]+)</title>", response.text)
    names: list[str] = []
    for title in titles:
        candidate = title.split(" ")[0].strip()
        if candidate and candidate.lower() != "pypi" and "newest" not in title.lower():
            names.append(candidate)
    return names[:limit]


async def collect_npm_real(limit: int) -> list[str]:
    names: list[str] = []
    async with httpx.AsyncClient(timeout=25.0, follow_redirects=True) as client:
        for query in NPM_SEED_QUERIES:
            if len(names) >= limit:
                break
            try:
                response = await client.get(NPM_SEARCH, params={"text": query, "size": 12})
                response.raise_for_status()
            except httpx.HTTPError:
                continue
            for obj in response.json().get("objects", []):
                package = obj.get("package") or {}
                name = package.get("name")
                if name and name not in names:
                    names.append(name)
    return names[:limit]


async def evaluate(ecosystem: str, names: list[str], concurrency: int = 6) -> list[dict]:
    semaphore = asyncio.Semaphore(concurrency)

    async def one(name: str) -> dict:
        async with semaphore:
            record = await registries.fetch(ecosystem, name)
            assessment = scoring.assess(record)
            return {
                "ecosystem": ecosystem,
                "name": name,
                "verdict": assessment.verdict,
                "score": assessment.score,
                "headline": assessment.headline,
                "age_days": int(record.age_days) if record.age_days is not None else None,
                "downloads": record.weekly_downloads,
            }

    return await asyncio.gather(*(one(n) for n in names))


def summarise(rows: list[dict], label: str) -> dict:
    considered = [r for r in rows if r["verdict"] != "PHANTOM"]
    total = len(considered)
    blocked = [r for r in considered if r["verdict"] == "BLOCK"]
    review = [r for r in considered if r["verdict"] == "REVIEW"]

    block_rate = (len(blocked) / total * 100) if total else 0.0
    friction_rate = ((len(blocked) + len(review)) / total * 100) if total else 0.0

    print(f"\n=== {label} ===")
    print(f"  legitimate packages evaluated : {total}")
    print(f"  blocked (hard false positive) : {len(blocked)}  ({block_rate:.1f}%)")
    print(f"  held for review (soft)        : {len(review)}  ({friction_rate - block_rate:.1f}%)")
    print(f"  total friction rate           : {friction_rate:.1f}%")

    if blocked:
        print("\n  blocked packages:")
        for row in blocked[:12]:
            print(
                f"    {row['name'][:34]:36} score={row['score']:.2f} "
                f"age={row['age_days']}d downloads={row['downloads']}"
            )

    return {
        "label": label,
        "total": total,
        "blocked": len(blocked),
        "review": len(review),
        "block_rate_percent": round(block_rate, 2),
        "friction_rate_percent": round(friction_rate, 2),
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description="Measure the false positive rate.")
    parser.add_argument("--limit", type=int, default=60, help="packages per ecosystem")
    parser.add_argument("--json", type=str, default="", help="write full results to this path")
    args = parser.parse_args()

    print("Collecting a live sample of legitimate packages…")
    pypi_names = await collect_pypi_new(args.limit)
    npm_names = await collect_npm_real(args.limit)
    print(f"  PyPI newest-published sample : {len(pypi_names)}")
    print(f"  npm search sample            : {len(npm_names)}")

    pypi_rows = await evaluate("pypi", pypi_names)
    npm_rows = await evaluate("npm", npm_names)
    await registries.close_client()

    summaries = [
        summarise(pypi_rows, "PyPI — packages published in the last few hours"),
        summarise(npm_rows, "npm — packages returned by registry search"),
    ]

    combined = pypi_rows + npm_rows
    considered = [r for r in combined if r["verdict"] != "PHANTOM"]
    blocked = sum(1 for r in considered if r["verdict"] == "BLOCK")
    review = sum(1 for r in considered if r["verdict"] == "REVIEW")
    total = len(considered)

    print("\n=== HEADLINE ===")
    if total:
        print(f"  False positive rate (blocked) : {blocked / total * 100:.1f}%  ({blocked}/{total})")
        print(f"  Friction rate (block + review): {(blocked + review) / total * 100:.1f}%")
    else:
        print("  No packages evaluated.")

    if args.json:
        Path(args.json).write_text(
            json.dumps({"summaries": summaries, "results": combined}, indent=2)
        )
        print(f"\n  full results written to {args.json}")


if __name__ == "__main__":
    asyncio.run(main())
