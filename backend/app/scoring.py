"""
Risk scoring for a package resolution.

Six independent signal families each produce a risk value in [0, 1] plus a
human-readable finding. A signal that cannot be measured on this host returns
``available=False`` and its weight is redistributed across the rest, so a
missing data source never silently reads as "safe".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .corpus import corpus_for
from .registries import RegistryRecord

BLOCK_THRESHOLD = 0.65
REVIEW_THRESHOLD = 0.40

WEIGHTS: dict[str, float] = {
    "name_similarity": 0.28,
    "footprint": 0.20,
    "adoption": 0.18,
    "provenance": 0.14,
    "install_execution": 0.12,
    "publisher": 0.08,
}

LABELS: dict[str, str] = {
    "name_similarity": "Name similarity",
    "footprint": "Registry footprint",
    "adoption": "Adoption",
    "provenance": "Provenance",
    "install_execution": "Install-time execution",
    "publisher": "Publisher history",
}


@dataclass
class Signal:
    key: str
    label: str
    risk: float
    weight: float
    available: bool
    finding: str
    detail: str = ""
    meta: dict = field(default_factory=dict)


@dataclass
class Assessment:
    ecosystem: str
    name: str
    exists: bool
    verdict: str
    score: float
    headline: str
    signals: list[Signal] = field(default_factory=list)
    nearest_popular: str | None = None
    nearest_distance: int | None = None
    registry_notes: list[str] = field(default_factory=list)


def damerau_levenshtein(a: str, b: str, cutoff: int = 4) -> int:
    """Optimal string alignment distance, bounded by ``cutoff`` for speed."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > cutoff:
        return cutoff + 1

    previous_previous: list[int] = []
    previous = list(range(len(b) + 1))

    for i, char_a in enumerate(a, start=1):
        current = [i] + [0] * len(b)
        row_min = current[0]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current[j] = min(
                current[j - 1] + 1,
                previous[j] + 1,
                previous[j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and char_a == b[j - 2]
                and a[i - 2] == char_b
            ):
                current[j] = min(current[j], previous_previous[j - 2] + cost)
            row_min = min(row_min, current[j])
        if row_min > cutoff:
            return cutoff + 1
        previous_previous = previous
        previous = current

    return previous[len(b)]


def _normalise(ecosystem: str, name: str) -> str:
    lowered = name.strip().lower()
    if ecosystem == "pypi":
        # PEP 503 normalisation: -, _ and . are equivalent separators.
        for sep in ("_", "."):
            lowered = lowered.replace(sep, "-")
    return lowered


def _signal_name_similarity(record: RegistryRecord) -> Signal:
    key = "name_similarity"
    candidate = _normalise(record.ecosystem, record.name)
    corpus = corpus_for(record.ecosystem)

    best_name: str | None = None
    best_distance = 99

    for popular in corpus:
        normalised_popular = _normalise(record.ecosystem, popular)
        if candidate == normalised_popular:
            return Signal(
                key=key,
                label=LABELS[key],
                risk=0.0,
                weight=WEIGHTS[key],
                available=True,
                finding="Exact match for a known reference package",
                detail=f"'{record.name}' is itself in the reference corpus.",
                meta={"nearest": popular, "distance": 0, "is_reference": True},
            )
        distance = damerau_levenshtein(candidate, normalised_popular)
        if distance < best_distance:
            best_distance = distance
            best_name = popular

    if best_name is None or best_distance > 3:
        return Signal(
            key=key,
            label=LABELS[key],
            risk=0.05,
            weight=WEIGHTS[key],
            available=True,
            finding="Name is not a near-miss of any reference package",
            detail=f"Closest reference name is {best_distance} edits away.",
            meta={"nearest": best_name, "distance": best_distance, "is_reference": False},
        )

    risk_by_distance = {1: 0.95, 2: 0.70, 3: 0.35}
    risk = risk_by_distance.get(best_distance, 0.05)

    # A short name is more likely to be an innocent coincidence at distance 1.
    if len(candidate) <= 4 and best_distance == 1:
        risk = min(risk, 0.55)

    return Signal(
        key=key,
        label=LABELS[key],
        risk=risk,
        weight=WEIGHTS[key],
        available=True,
        finding=f"{best_distance} edit(s) from '{best_name}'",
        detail=(
            f"Typosquat candidates sit 1-2 edits from a widely installed name. "
            f"Closest reference: '{best_name}'."
        ),
        meta={"nearest": best_name, "distance": best_distance, "is_reference": False},
    )


def _signal_footprint(record: RegistryRecord) -> Signal:
    key = "footprint"
    age = record.age_days

    if age is None:
        return Signal(
            key=key,
            label=LABELS[key],
            risk=0.0,
            weight=WEIGHTS[key],
            available=False,
            finding="Publication history unavailable",
        )

    if age < 14:
        risk = 0.90
    elif age < 45:
        risk = 0.70
    elif age < 120:
        risk = 0.45
    elif age < 365:
        risk = 0.20
    else:
        risk = 0.05

    if record.version_count <= 1 and age < 180:
        risk = min(1.0, risk + 0.10)

    return Signal(
        key=key,
        label=LABELS[key],
        risk=risk,
        weight=WEIGHTS[key],
        available=True,
        finding=f"First published {int(age)} days ago, {record.version_count} version(s)",
        detail=(
            "Slopsquat packages are registered after the hallucination is observed, "
            "so they are almost always young with a shallow release history."
        ),
    )


def _signal_adoption(record: RegistryRecord) -> Signal:
    key = "adoption"
    downloads = record.weekly_downloads

    if downloads is None:
        return Signal(
            key=key,
            label=LABELS[key],
            risk=0.0,
            weight=WEIGHTS[key],
            available=False,
            finding="Download counts not published for this ecosystem",
            detail="Weight redistributed across the remaining signals.",
        )

    if downloads < 50:
        risk = 0.85
    elif downloads < 500:
        risk = 0.60
    elif downloads < 5_000:
        risk = 0.30
    elif downloads < 50_000:
        risk = 0.10
    else:
        risk = 0.02

    return Signal(
        key=key,
        label=LABELS[key],
        risk=risk,
        weight=WEIGHTS[key],
        available=True,
        finding=f"{downloads:,} downloads in the last week",
        detail="Low adoption alone is normal for new work; it only matters combined with the other signals.",
    )


def _signal_provenance(record: RegistryRecord) -> Signal:
    key = "provenance"
    repo = (record.repository_url or "").strip()

    if not repo:
        risk = 0.80
        finding = "No source repository declared"
    else:
        lowered = repo.lower()
        known_host = any(
            host in lowered
            for host in ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sr.ht")
        )
        if not known_host:
            risk = 0.45
            finding = "Repository link does not point at a recognised code host"
        else:
            risk = 0.05
            finding = "Source repository declared on a recognised host"

    if record.readme_length < 200:
        risk = min(1.0, risk + 0.15)
        finding += "; documentation is minimal"

    return Signal(
        key=key,
        label=LABELS[key],
        risk=risk,
        weight=WEIGHTS[key],
        available=True,
        finding=finding,
        detail=repo or "No repository field present in the package metadata.",
    )


def _signal_install_execution(record: RegistryRecord) -> Signal:
    key = "install_execution"

    if record.ecosystem != "npm":
        return Signal(
            key=key,
            label=LABELS[key],
            risk=0.0,
            weight=WEIGHTS[key],
            available=False,
            finding="Lifecycle script inspection applies to npm packages only",
        )

    if record.has_install_scripts:
        names = ", ".join(record.install_script_names)
        return Signal(
            key=key,
            label=LABELS[key],
            risk=0.85,
            weight=WEIGHTS[key],
            available=True,
            finding=f"Runs code at install time ({names})",
            detail=(
                "Lifecycle scripts execute before any of your code does. This is the "
                "delivery mechanism for the majority of registry malware."
            ),
        )

    return Signal(
        key=key,
        label=LABELS[key],
        risk=0.02,
        weight=WEIGHTS[key],
        available=True,
        finding="No install-time lifecycle scripts",
    )


def _signal_publisher(record: RegistryRecord) -> Signal:
    key = "publisher"

    if record.maintainer_count == 0:
        return Signal(
            key=key,
            label=LABELS[key],
            risk=0.60,
            weight=WEIGHTS[key],
            available=True,
            finding="No maintainer attribution in the package metadata",
        )

    if record.maintainer_count == 1:
        risk = 0.35
        finding = "Single maintainer"
    else:
        risk = 0.10
        finding = f"{record.maintainer_count} maintainers listed"

    return Signal(
        key=key,
        label=LABELS[key],
        risk=risk,
        weight=WEIGHTS[key],
        available=True,
        finding=finding,
        detail=", ".join(record.maintainer_ids[:5]) or "",
    )


SIGNAL_BUILDERS = (
    _signal_name_similarity,
    _signal_footprint,
    _signal_adoption,
    _signal_provenance,
    _signal_install_execution,
    _signal_publisher,
)


def assess(record: RegistryRecord) -> Assessment:
    if not record.exists:
        nearest_signal = _signal_name_similarity(record)
        reachable = not any("unreachable" in n or "HTTP" in n for n in record.notes)
        if not reachable:
            return Assessment(
                ecosystem=record.ecosystem,
                name=record.name,
                exists=False,
                verdict="UNKNOWN",
                score=0.0,
                headline="Could not reach the registry to verify this package.",
                signals=[nearest_signal],
                registry_notes=record.notes,
            )
        return Assessment(
            ecosystem=record.ecosystem,
            name=record.name,
            exists=False,
            verdict="PHANTOM",
            score=0.0,
            headline=(
                "This package does not exist on the registry. If a model suggested it, "
                "the name is a hallucination — do not install a substitute."
            ),
            signals=[nearest_signal],
            registry_notes=record.notes,
        )

    if record.security_holding:
        # Not a heuristic: the registry itself has already acted on this name.
        return Assessment(
            ecosystem=record.ecosystem,
            name=record.name,
            exists=True,
            verdict="BLOCK",
            score=1.0,
            headline=(
                "The registry is holding this name after removing malware published "
                "under it. Whatever suggested this dependency was echoing a known "
                "malicious package name."
            ),
            signals=[
                Signal(
                    key="registry_action",
                    label="Registry enforcement",
                    risk=1.0,
                    weight=1.0,
                    available=True,
                    finding="Published as a security holding package",
                    detail=(
                        "npm replaces a package it takes down for malware with a "
                        "placeholder release. The name is quarantined, not available."
                    ),
                ),
                _signal_name_similarity(record),
            ],
            nearest_popular=_signal_name_similarity(record).meta.get("nearest"),
            nearest_distance=_signal_name_similarity(record).meta.get("distance"),
            registry_notes=record.notes,
        )

    signals = [build(record) for build in SIGNAL_BUILDERS]
    available = [s for s in signals if s.available]
    total_weight = sum(s.weight for s in available)

    if total_weight == 0:
        score = 0.0
    else:
        score = sum(s.risk * s.weight for s in available) / total_weight

    if record.deprecated:
        score = min(1.0, score + 0.05)

    score = round(min(max(score, 0.0), 1.0), 4)

    if score >= BLOCK_THRESHOLD:
        verdict = "BLOCK"
    elif score >= REVIEW_THRESHOLD:
        verdict = "REVIEW"
    else:
        verdict = "CLEAR"

    name_signal = next(s for s in signals if s.key == "name_similarity")
    nearest = name_signal.meta.get("nearest")
    nearest_distance = name_signal.meta.get("distance")
    is_reference = bool(name_signal.meta.get("is_reference"))

    # Escalation floor: a package sitting one edit from a widely installed
    # name is never auto-cleared, however clean the rest of its metadata looks.
    # This is the case the weighted average is worst at, because a patient
    # attacker can age the package and add a repository link.
    if not is_reference and nearest_distance == 1 and verdict == "CLEAR":
        verdict = "REVIEW"
        score = max(score, REVIEW_THRESHOLD)

    headline = _headline(verdict, record, signals)

    return Assessment(
        ecosystem=record.ecosystem,
        name=record.name,
        exists=True,
        verdict=verdict,
        score=score,
        headline=headline,
        signals=signals,
        nearest_popular=nearest,
        nearest_distance=nearest_distance,
        registry_notes=record.notes,
    )


def _headline(verdict: str, record: RegistryRecord, signals: list[Signal]) -> str:
    ranked = sorted(
        (s for s in signals if s.available),
        key=lambda s: s.risk * s.weight,
        reverse=True,
    )
    top = ranked[0] if ranked else None

    if verdict == "BLOCK":
        lead = "Blocked before resolution."
    elif verdict == "REVIEW":
        lead = "Held for review."
    else:
        lead = "Cleared."

    if top is None or top.risk < 0.2:
        return f"{lead} Nothing in the registry metadata stands out."
    return f"{lead} Strongest indicator: {top.label.lower()} — {top.finding}."
