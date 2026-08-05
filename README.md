# Slopsquatting Guard

**Blocks hallucinated and typosquatted packages before they resolve.**

Ask a coding assistant for a dependency and it will sometimes invent a package
name that does not exist. Attackers now run the same prompts at scale, collect
the invented names, and register them on npm and PyPI with malware inside. The
install then succeeds, and the developer never finds out.

Slopsquatting Guard sits between the package manager and the registry. Before a
name resolves, it is scored on six families of registry signals and given a
verdict with the reasoning attached.

---

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `CLEAR` | Nothing in the registry metadata stands out. |
| `REVIEW` | Held for a human look. Score ≥ 0.40, or a single edit from a reference name. |
| `BLOCK` | Score ≥ 0.65, or the registry has already taken action on the name. |
| `PHANTOM` | The name does not exist on the registry at all. The model hallucinated it — do not install a substitute. |
| `UNKNOWN` | The registry could not be reached, so nothing was verified. |

`PHANTOM` and `BLOCK` are different failures and are reported separately.
A phantom is a name that was never real. A block is a name that is real and
should not be trusted.

---

## The six signals

| Signal | Weight | What it measures |
| --- | --- | --- |
| Name similarity | 28% | Damerau–Levenshtein distance to a vendored corpus of 682 widely installed package names. |
| Registry footprint | 20% | Age since first publication and depth of release history. |
| Adoption | 18% | Weekly downloads. |
| Provenance | 14% | Whether a source repository is declared on a recognised code host, and whether documentation exists. |
| Install-time execution | 12% | Presence of `preinstall` / `install` / `postinstall` lifecycle scripts (npm). |
| Publisher history | 8% | Maintainer attribution and count. |

The verdict is the weighted mean. **A signal that cannot be measured on a given
host is marked unavailable and its weight is redistributed across the rest**, so
a missing data source never quietly reads as safe.

### Two rules that override the mean

**Registry enforcement is not a heuristic.** npm replaces a package it removes
for malware with a placeholder published as `0.0.1-security` and described as a
security holding package. If a name is in that state, the registry has already
acted on it, and the verdict is `BLOCK` at score 1.0 regardless of everything
else.

**A near miss is never auto-cleared.** A package sitting a single edit from a
reference name floors at `REVIEW` even when the rest of its metadata is clean.
This is the case the weighted mean is worst at: a patient attacker can age the
account, publish several versions, and attach a real repository link. Name
distance is the one thing they cannot change without giving up the attack.

---

## Measured false positive rate

A security tool that developers switch off is worth nothing, so the number that
matters is how often it stops legitimate work.

Benchmarked against **85 genuinely legitimate packages**, including 40 pulled
live from the PyPI newest-published feed — brand new, near-zero adoption, often
no repository link, which is the hardest possible population for this kind of
scoring:

```
False positive rate (blocked)  :  0.0%   (0 / 85)
Friction rate (block + review) : 16.5%
```

Broken down:

| Sample | Evaluated | Blocked | Held for review |
| --- | --- | --- | --- |
| PyPI, published within hours | 40 | 0 (0.0%) | 13 (32.5%) |
| npm, returned by registry search | 45 | 0 (0.0%) | 1 (2.2%) |

No legitimate package was blocked. The review rate concentrates almost entirely
in packages published the same day, which is the intended behaviour: a brand new
package from an unknown publisher should get a look, not a block.

Reproduce it yourself — the benchmark pulls a fresh live sample each run:

```bash
python bench/false_positive_bench.py --limit 60 --json bench-results.json
```

---

## Running it locally

```bash
pip install -r backend/requirements.txt
uvicorn backend.app.main:app --reload
```

Open <http://127.0.0.1:8000>.

Scan a manifest from the command line:

```bash
python cli/guard.py examples/package.json
python cli/guard.py examples/requirements.txt --fail-on review
python cli/guard.py package.json --api https://your-app.onrender.com
```

Exit codes: `0` nothing to act on, `1` something was blocked, `2` the scan could
not complete. That makes it usable as a CI gate in front of an install step.

Run the tests:

```bash
pip install pytest
python -m pytest tests/ -q
```

19 tests, no network required.

---

## Deploying to Render

The repository contains a `render.yaml`, so Render can configure the service
itself.

1. Push this repository to GitHub.
2. In the Render dashboard choose **New → Blueprint** and point it at the repo.
   Render reads `render.yaml` and fills in the build and start commands.
3. Click **Apply**. First build takes two to three minutes.

If you would rather configure it by hand, choose **New → Web Service** and set:

| Field | Value |
| --- | --- |
| Runtime | Python 3 |
| Build command | `pip install -r backend/requirements.txt` |
| Start command | `uvicorn backend.app.main:app --host 0.0.0.0 --port $PORT` |
| Health check path | `/healthz` |

Do not hardcode a port. Render supplies `$PORT` and the service will fail to
bind without it.

Optional environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `MAX_PACKAGES_PER_SCAN` | `40` | Cap on dependencies per manifest scan. |
| `SCAN_CONCURRENCY` | `8` | Parallel registry lookups. |

**One note on the free plan.** Free Render services sleep after inactivity and
take roughly fifty seconds to wake. Open the deployed URL a few minutes before
you demo so the first request is not the slow one.

---

## API

### `POST /api/check`

```json
{ "name": "lodahs", "ecosystem": "npm" }
```

Returns the verdict, the score, and every signal with its finding, risk value,
weight, and availability.

### `POST /api/scan`

```json
{ "content": "<contents of package.json, requirements.txt, or a source file>" }
```

The ecosystem and format are detected automatically. Returns a summary plus one
assessment per dependency, ordered worst first.

### `GET /api/feed?limit=8`

Scores packages published to PyPI in the last few minutes. Powers the LIVE_FEED
view — the honest demo, since nothing in that population should be blocked.

### `GET /api/corpus`

Reference corpus size, thresholds, and signal weights — the values the
methodology panel reads at page load.

### `GET /healthz`

Liveness, for the Render health check.

---

## Layout

```
backend/app/
  main.py          FastAPI app, endpoints, static serving
  scoring.py       the six signals, thresholds, override rules
  registries.py    npm and PyPI clients, TTL cache, normalised records
  manifest.py      package.json / requirements.txt / source import parsing
  corpus.py        682 reference package names
frontend/
  index.html       single-page UI, four views, no build step
cli/
  guard.py         manifest scanner, non-zero exit on block
bench/
  false_positive_bench.py
tests/
  test_core.py     19 offline tests
examples/          demo manifests containing real removed-malware names
```

The design seam is `RegistryRecord`. Everything the scanner knows about a
package arrives as one of those, which is why the scoring engine can be tested
without touching the network.

---

## Known limits

Worth stating before someone asks.

- **The reference corpus is vendored, not fetched.** Neither registry exposes a
  stable top-packages endpoint, and a scanner that silently changes behaviour
  when an upstream list moves is not auditable. The cost is that a package that
  becomes popular after this list was written will not be protected against
  typosquats of its name until the corpus is updated.
- **PyPI does not publish download counts** on its JSON API, so the adoption
  signal is unavailable there and its weight is redistributed. This is why the
  PyPI review rate is higher than npm's.
- **Only registry metadata is inspected.** The package contents are never
  downloaded or executed. A malicious package with a long history, real
  maintainers, and a genuine repository would pass — this tool addresses
  slopsquatting and typosquatting, not a compromised legitimate package.
- **Scoped npm packages** are checked by their full `@scope/name`, and scope
  ownership is not verified.
