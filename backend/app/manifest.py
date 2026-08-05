"""Extract dependency names from the manifest formats developers actually paste in."""

from __future__ import annotations

import json
import re

REQUIREMENT_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
IMPORT_LINE = re.compile(r"^\s*(?:from\s+([A-Za-z0-9_.]+)|import\s+([A-Za-z0-9_.]+))")
JS_IMPORT = re.compile(
    r"""(?:require\(\s*['"]([^'"]+)['"]\s*\)|from\s+['"]([^'"]+)['"]|import\s+['"]([^'"]+)['"])"""
)

STDLIB_HINTS = {
    "os", "sys", "re", "json", "math", "time", "datetime", "typing", "pathlib",
    "collections", "itertools", "functools", "subprocess", "logging", "random",
    "asyncio", "dataclasses", "enum", "abc", "io", "csv", "sqlite3", "hashlib",
    "base64", "uuid", "unittest", "argparse", "shutil", "glob", "tempfile",
    "threading", "multiprocessing", "socket", "http", "urllib", "email", "copy",
    "string", "textwrap", "warnings", "traceback", "inspect", "pickle", "struct",
}

NODE_BUILTINS = {
    "fs", "path", "http", "https", "os", "crypto", "util", "events", "stream",
    "url", "querystring", "child_process", "cluster", "net", "dns", "zlib",
    "buffer", "assert", "readline", "worker_threads", "perf_hooks", "timers",
}


def detect_format(text: str) -> str:
    stripped = text.strip()
    if stripped.startswith("{"):
        return "package.json"
    if "require(" in stripped or re.search(r"^\s*import\s", stripped, re.M):
        if re.search(r"^\s*(from|import)\s+[A-Za-z0-9_.]+\s*$", stripped, re.M):
            return "python-source"
        if re.search(r"""['"]""", stripped):
            return "js-source"
    if re.search(r"^\s*(from|import)\s", stripped, re.M):
        return "python-source"
    return "requirements.txt"


def parse(text: str, fmt: str | None = None) -> tuple[str, list[str]]:
    """Return (ecosystem, [package names])."""
    fmt = fmt or detect_format(text)

    if fmt == "package.json":
        return "npm", _parse_package_json(text)
    if fmt == "js-source":
        return "npm", _parse_js_source(text)
    if fmt == "python-source":
        return "pypi", _parse_python_source(text)
    return "pypi", _parse_requirements(text)


def _dedupe(names: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for name in names:
        key = name.lower()
        if key not in seen and name:
            seen.add(key)
            ordered.append(name)
    return ordered


def _parse_package_json(text: str) -> list[str]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    names: list[str] = []
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(field)
        if isinstance(block, dict):
            names.extend(block.keys())
    return _dedupe(names)


def _parse_requirements(text: str) -> list[str]:
    names: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = REQUIREMENT_LINE.match(line)
        if match:
            names.append(match.group(1))
    return _dedupe(names)


def _parse_python_source(text: str) -> list[str]:
    names: list[str] = []
    for line in text.splitlines():
        match = IMPORT_LINE.match(line)
        if not match:
            continue
        module = match.group(1) or match.group(2) or ""
        root = module.split(".")[0].strip()
        if root and root not in STDLIB_HINTS and not root.startswith("_"):
            names.append(root)
    return _dedupe(names)


def _parse_js_source(text: str) -> list[str]:
    names: list[str] = []
    for match in JS_IMPORT.finditer(text):
        specifier = match.group(1) or match.group(2) or match.group(3) or ""
        if not specifier or specifier.startswith(".") or specifier.startswith("/"):
            continue
        specifier = specifier.replace("node:", "")
        if specifier.startswith("@"):
            root = "/".join(specifier.split("/")[:2])
        else:
            root = specifier.split("/")[0]
        if root and root not in NODE_BUILTINS:
            names.append(root)
    return _dedupe(names)
