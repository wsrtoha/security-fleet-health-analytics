"""Report assembly: scores, coverage, cohorts, incidents, fleet totals and bounded serialization."""
import json

from . import __version__
from .contract import SCHEMA_VERSION, InvalidInput, semantic_digest, validate
from .rules import FAMILY, SEVERITIES, STATES, eligible_cohorts, evaluate_asset
from .strictjson import ParseError, parse

MAX_OUTPUT = 2097152
WEIGHT = {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}
EXIT = {"OK": 0, "INTERNAL_ERROR": 1, "INVALID_INPUT": 2, "OUTPUT_LIMIT": 3}


def dumps(obj):
    """Canonical form: sorted keys, compact separators, ASCII, one trailing LF."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def envelope(status, code=None, path=None):
    env = {"schema_version": SCHEMA_VERSION, "analyzer_version": __version__, "status": status}
    if status == "INVALID_INPUT":
        env.update(code=code, path=list(path or []))
    return env


def _score(results):
    """(evaluated, applicable, weight_sum) over results H02..H12; H01 is excluded."""
    evaluated = applicable = weight = 0
    for r in results[1:]:
        if r["state"] == "NOT_APPLICABLE":
            continue
        applicable += 1
        if r["state"] in ("CLEAR", "FINDING"):
            evaluated += 1
            weight += WEIGHT[r["severity"]]
    return evaluated, applicable, weight


def build(as_of, assets, by_asset, canonical):
    cohorts = eligible_cohorts(as_of, assets, by_asset)
    state_counts = dict.fromkeys(STATES, 0)
    severity_counts = dict.fromkeys(SEVERITIES, 0)
    coverage_counts = {"UNKNOWN": 0, "PARTIAL": 0, "COMPLETE": 0}
    freshness_counts = {"FRESH": 0, "STALE": 0, "MISSING": 0}
    fleet_n = fleet_app = fleet_w = 0
    out_assets = []
    groups = {}
    for a in assets:
        results, fresh = evaluate_asset(as_of, a, by_asset[a["id"]], cohorts)
        freshness_counts[fresh] += 1
        n, applicable, w = _score(results)
        fleet_n += n
        fleet_app += applicable
        fleet_w += w
        cov = "UNKNOWN" if n == 0 else "PARTIAL" if n < applicable else "COMPLETE"
        coverage_counts[cov] += 1
        for r in results:
            state_counts[r["state"]] += 1
            severity_counts[r["severity"]] += 1
            if r["state"] == "FINDING":
                key = (a["group"], FAMILY[r["rule_id"]])
                groups.setdefault(key, []).append((a["id"], r["rule_id"], r["severity"]))
        out_assets.append({
            "id": a["id"], "group": a["group"], "kind": a["kind"], "results": results,
            "score": None if n == 0 else (100 * (3 * n - w)) // (3 * n),
            "coverage": {"evaluated": n, "applicable": applicable, "state": cov},
        })
    incidents = []
    for (group, family), items in groups.items():
        members = sorted({i[0] for i in items})
        incidents.append({
            "key": [group, family], "group": group, "family": family,
            "severity": max((i[2] for i in items), key=WEIGHT.__getitem__),
            "members": members,
            "rules": sorted([i[0], i[1]] for i in items),
        })
    incidents.sort(key=lambda x: (-WEIGHT[x["severity"]], -len(x["members"]), x["group"], x["family"]))
    out_cohorts = [
        {"key": [g, k], "members": [[aid, fw] for aid, fw in members],
         "ordinals": sorted({fw for _, fw in members})}
        for (g, k), members in sorted(cohorts.items())
    ]
    numerator = 100 * (3 * fleet_n - fleet_w) if fleet_n else 0
    denominator = 3 * fleet_n
    fleet = {
        "state_counts": state_counts, "severity_counts": severity_counts,
        "coverage_counts": coverage_counts, "freshness_counts": freshness_counts,
        "score": numerator // denominator if denominator else None,
        "score_numerator": numerator, "score_denominator": denominator,
        "evaluated": fleet_n, "applicable": fleet_app,
    }
    return {
        "schema_version": SCHEMA_VERSION, "analyzer_version": __version__, "status": "OK", "as_of": as_of,
        "input_sha256": semantic_digest(canonical), "assets": out_assets, "cohorts": out_cohorts,
        "incidents": incidents, "fleet": fleet,
    }


def analyze(data, output_limit=MAX_OUTPUT):
    """Analyze raw input bytes. Returns (exit_code, output_bytes). Raises only on internal failure."""
    try:
        doc = parse(data)
        as_of, assets, by_asset, canonical = validate(doc)
    except ParseError as e:
        return EXIT["INVALID_INPUT"], dumps(envelope("INVALID_INPUT", e.code, []))
    except InvalidInput as e:
        return EXIT["INVALID_INPUT"], dumps(envelope("INVALID_INPUT", e.code, e.path))
    out = dumps(build(as_of, assets, by_asset, canonical))
    if len(out) > output_limit:
        return EXIT["OUTPUT_LIMIT"], dumps(envelope("OUTPUT_LIMIT"))
    return EXIT["OK"], out

