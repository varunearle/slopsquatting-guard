"""
Offline tests. No network, so they run in CI and on a plane.

Registry responses are represented directly as RegistryRecord objects, which is
the seam the scoring engine was built around.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.app import manifest, scoring  # noqa: E402
from backend.app.registries import RegistryRecord  # noqa: E402


def days_ago(n: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=n)


def record(**overrides) -> RegistryRecord:
    base = dict(
        ecosystem="npm",
        name="example-package",
        exists=True,
        first_published=days_ago(1200),
        last_published=days_ago(30),
        version_count=40,
        latest_version="2.1.0",
        weekly_downloads=250_000,
        repository_url="https://github.com/example/example-package",
        description="A well established package with a long history.",
        readme_length=5000,
        maintainer_count=3,
        maintainer_ids=["alice", "bob", "carol"],
        has_install_scripts=False,
    )
    base.update(overrides)
    return RegistryRecord(**base)


# --- distance ----------------------------------------------------------------

def test_distance_identical():
    assert scoring.damerau_levenshtein("lodash", "lodash") == 0


def test_distance_single_substitution():
    assert scoring.damerau_levenshtein("lodahs", "lodash") == 1


def test_distance_transposition_counts_as_one():
    assert scoring.damerau_levenshtein("axois", "axios") == 1


def test_distance_bounded_by_cutoff():
    assert scoring.damerau_levenshtein("aaaaaaaa", "zzzzzzzz", cutoff=3) == 4


# --- verdicts ----------------------------------------------------------------

def test_established_package_is_cleared():
    assessment = scoring.assess(record(name="express"))
    assert assessment.verdict == "CLEAR"
    assert assessment.score < scoring.REVIEW_THRESHOLD


def test_nonexistent_package_is_phantom():
    assessment = scoring.assess(record(name="totally-made-up-pkg", exists=False))
    assert assessment.verdict == "PHANTOM"
    assert "does not exist" in assessment.headline


def test_security_holding_package_is_blocked_outright():
    assessment = scoring.assess(record(name="lodahs", security_holding=True))
    assert assessment.verdict == "BLOCK"
    assert assessment.score == 1.0


def test_fresh_typosquat_with_install_script_is_blocked():
    assessment = scoring.assess(
        record(
            name="expres",
            first_published=days_ago(3),
            version_count=1,
            weekly_downloads=8,
            repository_url=None,
            readme_length=40,
            maintainer_count=1,
            has_install_scripts=True,
            install_script_names=["postinstall"],
        )
    )
    assert assessment.verdict == "BLOCK"


def test_near_miss_is_never_auto_cleared():
    """A patient attacker ages the account and adds a repo. Still not clear."""
    assessment = scoring.assess(record(name="expres"))
    assert assessment.verdict == "REVIEW"
    assert assessment.nearest_popular == "express"
    assert assessment.nearest_distance == 1


def test_reference_package_is_not_flagged_against_itself():
    assessment = scoring.assess(record(name="lodash"))
    name_signal = next(s for s in assessment.signals if s.key == "name_similarity")
    assert name_signal.risk == 0.0
    assert name_signal.meta["is_reference"] is True


def test_new_legitimate_package_is_not_blocked():
    """The false positive case that decides whether anyone keeps the tool on."""
    assessment = scoring.assess(
        record(
            name="quietkite-schema-diff",
            first_published=days_ago(4),
            version_count=1,
            weekly_downloads=12,
            readme_length=3000,
            maintainer_count=1,
        )
    )
    assert assessment.verdict != "BLOCK"


def test_unavailable_signal_weight_is_redistributed():
    with_downloads = scoring.assess(record(name="example-package"))
    without = scoring.assess(record(name="example-package", weekly_downloads=None))
    adoption = next(s for s in without.signals if s.key == "adoption")
    assert adoption.available is False
    # A missing measurement must not make the package look safer than measured.
    assert without.score >= with_downloads.score - 0.02


def test_score_stays_in_range():
    for rec in (record(), record(exists=False), record(has_install_scripts=True)):
        assessment = scoring.assess(rec)
        assert 0.0 <= assessment.score <= 1.0


# --- manifest parsing --------------------------------------------------------

def test_parse_package_json():
    ecosystem, names = manifest.parse(
        '{"dependencies": {"express": "^4.0.0"}, "devDependencies": {"jest": "^29"}}'
    )
    assert ecosystem == "npm"
    assert set(names) == {"express", "jest"}


def test_parse_requirements_skips_comments_and_flags():
    ecosystem, names = manifest.parse(
        "requests==2.31.0\n# a comment\n-r other.txt\nnumpy>=1.24\n\n"
    )
    assert ecosystem == "pypi"
    assert names == ["requests", "numpy"]


def test_parse_python_source_drops_stdlib():
    ecosystem, names = manifest.parse("import os\nimport requests\nfrom pandas import DataFrame\n")
    assert ecosystem == "pypi"
    assert "os" not in names
    assert set(names) == {"requests", "pandas"}


def test_parse_js_source_drops_relative_and_builtin():
    ecosystem, names = manifest.parse(
        'const fs = require("fs");\nimport x from "./local";\nimport y from "axios";\n'
    )
    assert ecosystem == "npm"
    assert names == ["axios"]


def test_parse_scoped_npm_package():
    _, names = manifest.parse('import a from "@scope/pkg/sub";', fmt="js-source")
    assert names == ["@scope/pkg"]


def test_pypi_name_normalisation():
    assert scoring._normalise("pypi", "Python_Date.Util") == "python-date-util"
    assert scoring._normalise("npm", "Express") == "express"
