"""
Read-only clients for the npm and PyPI registries.

Everything the scanner knows about a package comes from here. The rest of the
system treats a RegistryRecord as the single source of truth, which keeps the
scoring logic testable without network access.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx

NPM_REGISTRY = "https://registry.npmjs.org"
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week"
PYPI_JSON = "https://pypi.org/pypi"
PYPI_NEWEST_FEED = "https://pypi.org/rss/packages.xml"

CACHE_TTL_SECONDS = 900
REQUEST_TIMEOUT = 12.0


@dataclass
class RegistryRecord:
    """Normalised view of a package across ecosystems."""

    ecosystem: str
    name: str
    exists: bool
    first_published: datetime | None = None
    last_published: datetime | None = None
    version_count: int = 0
    latest_version: str | None = None
    weekly_downloads: int | None = None  # None means "could not be measured"
    repository_url: str | None = None
    homepage: str | None = None
    description: str | None = None
    readme_length: int = 0
    maintainer_count: int = 0
    maintainer_ids: list[str] = field(default_factory=list)
    has_install_scripts: bool = False
    install_script_names: list[str] = field(default_factory=list)
    license: str | None = None
    deprecated: bool = False
    security_holding: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def age_days(self) -> float | None:
        if self.first_published is None:
            return None
        delta = datetime.now(timezone.utc) - self.first_published
        return max(delta.total_seconds() / 86400.0, 0.0)


class _TTLCache:
    def __init__(self, ttl: float = CACHE_TTL_SECONDS) -> None:
        self._ttl = ttl
        self._data: dict[str, tuple[float, Any]] = {}
        self._lock = asyncio.Lock()

    async def get(self, key: str) -> Any | None:
        async with self._lock:
            hit = self._data.get(key)
            if hit is None:
                return None
            stored_at, value = hit
            if time.monotonic() - stored_at > self._ttl:
                self._data.pop(key, None)
                return None
            return value

    async def set(self, key: str, value: Any) -> None:
        async with self._lock:
            self._data[key] = (time.monotonic(), value)


_cache = _TTLCache()
_client: httpx.AsyncClient | None = None


def get_client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(
            timeout=REQUEST_TIMEOUT,
            follow_redirects=True,
            headers={"User-Agent": "slopsquatting-guard/1.0 (supply-chain scanner)"},
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        )
    return _client


async def close_client() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_repo_url(raw: Any) -> str | None:
    if not raw:
        return None
    if isinstance(raw, str):
        return raw.strip() or None
    if isinstance(raw, dict):
        url = raw.get("url")
        if isinstance(url, str):
            return url.strip() or None
    return None


async def fetch_npm(name: str) -> RegistryRecord:
    cache_key = f"npm:{name}"
    cached = await _cache.get(cache_key)
    if cached is not None:
        return cached

    client = get_client()
    record = RegistryRecord(ecosystem="npm", name=name, exists=False)

    try:
        response = await client.get(f"{NPM_REGISTRY}/{httpx.URL(name).path}")
    except httpx.HTTPError as exc:
        record.notes.append(f"registry unreachable: {type(exc).__name__}")
        return record

    if response.status_code == 404:
        await _cache.set(cache_key, record)
        return record
    if response.status_code >= 400:
        record.notes.append(f"registry returned HTTP {response.status_code}")
        return record

    try:
        payload = response.json()
    except ValueError:
        record.notes.append("registry returned malformed JSON")
        return record

    record.exists = True
    time_map = payload.get("time") or {}
    versions = payload.get("versions") or {}
    version_times = {k: v for k, v in time_map.items() if k not in ("created", "modified")}

    record.version_count = len(versions) or len(version_times)
    record.first_published = _parse_iso(time_map.get("created"))
    record.last_published = _parse_iso(time_map.get("modified"))

    dist_tags = payload.get("dist-tags") or {}
    latest = dist_tags.get("latest")
    record.latest_version = latest

    latest_manifest = versions.get(latest, {}) if isinstance(versions, dict) else {}
    if not isinstance(latest_manifest, dict):
        latest_manifest = {}

    record.description = payload.get("description") or latest_manifest.get("description")
    record.repository_url = _extract_repo_url(
        latest_manifest.get("repository") or payload.get("repository")
    )
    record.homepage = latest_manifest.get("homepage") or payload.get("homepage")
    record.license = latest_manifest.get("license") or payload.get("license")
    record.deprecated = bool(latest_manifest.get("deprecated"))

    readme = payload.get("readme") or latest_manifest.get("readme")
    record.readme_length = len(readme) if isinstance(readme, str) else 0
    if record.readme_length == 0:
        # npm omits readme text from the packument for many large packages.
        # Fall back to the description so the provenance signal does not
        # penalise a package for a registry quirk.
        record.readme_length = len(record.description or "") * 4

    maintainers = payload.get("maintainers") or []
    if isinstance(maintainers, list):
        record.maintainer_count = len(maintainers)
        record.maintainer_ids = [
            m.get("name", "") for m in maintainers if isinstance(m, dict)
        ]

    scripts = latest_manifest.get("scripts") or {}
    if isinstance(scripts, dict):
        lifecycle = [s for s in ("preinstall", "install", "postinstall") if scripts.get(s)]
        record.install_script_names = lifecycle
        record.has_install_scripts = bool(lifecycle)

    # npm replaces packages it removes for malware with a placeholder published
    # as <x>-security. The name surviving as a holding package is direct evidence
    # that something malicious already shipped under it.
    description_text = (record.description or "").strip().lower()
    latest_tag = (record.latest_version or "").lower()
    record.security_holding = (
        description_text == "security holding package" or latest_tag.endswith("-security")
    )

    record.weekly_downloads = await _fetch_npm_downloads(name)
    if record.weekly_downloads is None:
        record.notes.append("download counts unavailable from this host")

    await _cache.set(cache_key, record)
    return record


async def _fetch_npm_downloads(name: str) -> int | None:
    """Weekly downloads, from the counts API with the search API as a fallback.

    Some hosts cannot reach api.npmjs.org. The registry search endpoint carries
    the same weekly figure, so it is tried second rather than giving up and
    letting the adoption signal drop out.
    """
    client = get_client()

    try:
        response = await client.get(f"{NPM_DOWNLOADS}/{name}")
        if response.status_code == 200:
            return int(response.json().get("downloads", 0))
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        pass

    try:
        response = await client.get(
            f"{NPM_REGISTRY}/-/v1/search", params={"text": name, "size": 5}
        )
        if response.status_code != 200:
            return None
        for obj in response.json().get("objects", []):
            package = obj.get("package") or {}
            if package.get("name") == name:
                weekly = (obj.get("downloads") or {}).get("weekly")
                if weekly is not None:
                    return int(weekly)
    except (httpx.HTTPError, ValueError, TypeError, AttributeError):
        return None

    return None


def _pypi_people(info: dict) -> list[str]:
    """Display names only — PyPI packs these into RFC 5322 style email fields."""
    names: list[str] = []
    for key in ("author", "maintainer"):
        value = info.get(key)
        if isinstance(value, str) and value.strip():
            names.extend(p.strip() for p in value.split(",") if p.strip())
    for key in ("author_email", "maintainer_email"):
        value = info.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        for chunk in value.split(","):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "<" in chunk:
                display = chunk.split("<", 1)[0].strip().strip('"')
                if display:
                    names.append(display)
            elif "@" in chunk:
                names.append(chunk.split("@", 1)[0])
            else:
                names.append(chunk)
    deduped: list[str] = []
    for candidate in names:
        if candidate and candidate not in deduped:
            deduped.append(candidate)
    return deduped


async def fetch_pypi(name: str) -> RegistryRecord:
    cache_key = f"pypi:{name}"
    cached = await _cache.get(cache_key)
    if cached is not None:
        return cached

    client = get_client()
    record = RegistryRecord(ecosystem="pypi", name=name, exists=False)

    try:
        response = await client.get(f"{PYPI_JSON}/{name}/json")
    except httpx.HTTPError as exc:
        record.notes.append(f"registry unreachable: {type(exc).__name__}")
        return record

    if response.status_code == 404:
        await _cache.set(cache_key, record)
        return record
    if response.status_code >= 400:
        record.notes.append(f"registry returned HTTP {response.status_code}")
        return record

    try:
        payload = response.json()
    except ValueError:
        record.notes.append("registry returned malformed JSON")
        return record

    record.exists = True
    info = payload.get("info") or {}
    releases = payload.get("releases") or {}

    record.version_count = len(releases)
    record.latest_version = info.get("version")
    record.description = info.get("summary")
    record.license = info.get("license")
    record.homepage = info.get("home_page") or info.get("project_url")

    description_body = info.get("description")
    record.readme_length = len(description_body) if isinstance(description_body, str) else 0

    project_urls = info.get("project_urls") or {}
    if isinstance(project_urls, dict):
        for key in ("Source", "Source Code", "Repository", "Code", "GitHub", "Homepage"):
            candidate = project_urls.get(key)
            if isinstance(candidate, str) and "github" in candidate.lower():
                record.repository_url = candidate
                break
        if record.repository_url is None:
            for candidate in project_urls.values():
                if isinstance(candidate, str) and candidate.startswith("http"):
                    record.repository_url = candidate
                    break
    if record.repository_url is None and isinstance(record.homepage, str):
        if record.homepage.startswith("http"):
            record.repository_url = record.homepage

    record.maintainer_ids = _pypi_people(info)
    record.maintainer_count = len(record.maintainer_ids)

    upload_times: list[datetime] = []
    for files in releases.values():
        if not isinstance(files, list):
            continue
        for file_info in files:
            if isinstance(file_info, dict):
                parsed = _parse_iso(file_info.get("upload_time_iso_8601"))
                if parsed:
                    upload_times.append(parsed)
    if upload_times:
        record.first_published = min(upload_times)
        record.last_published = max(upload_times)

    # PyPI does not serve download counts on the JSON API. Recorded as
    # unmeasured rather than assumed-zero so the weight is redistributed.
    record.weekly_downloads = None
    record.notes.append("PyPI does not expose download counts on the JSON API")

    await _cache.set(cache_key, record)
    return record


async def fetch(ecosystem: str, name: str) -> RegistryRecord:
    if ecosystem == "npm":
        return await fetch_npm(name)
    if ecosystem == "pypi":
        return await fetch_pypi(name)
    raise ValueError(f"unsupported ecosystem: {ecosystem}")


async def fetch_pypi_newest(limit: int = 8) -> list[str]:
    """Names from the PyPI newest-packages feed.

    Powers the live feed: packages published minutes ago are the population a
    slopsquat lands in, and scoring them in public is the honest way to show
    what the false positive rate actually looks like.
    """
    import re

    client = get_client()
    try:
        response = await client.get(PYPI_NEWEST_FEED)
    except httpx.HTTPError:
        return []
    if response.status_code != 200:
        return []

    names: list[str] = []
    for title in re.findall(r"<title>([^<]+)</title>", response.text):
        candidate = title.split(" ")[0].strip()
        lowered = title.lower()
        if not candidate or lowered.startswith("pypi") or "newest" in lowered:
            continue
        if candidate not in names:
            names.append(candidate)
    return names[:limit]
