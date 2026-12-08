#!/usr/bin/env python3
"""Deterministic demonstrations on the three fictional fixtures.

Each check states its expected outcome and records what the analyzer actually returned. A check is
PASS when the outcome matches, LIMITATION when it shows a documented limit (the expected outcome is
the limited behavior), and FINDING when the analyzer disagrees with the check. Expected values come
from tests/oracle_expected.json or are literal, never from analyzer output.

The runner writes only results.json and summary.md. It creates each file exclusively, in an empty
directory the caller chooses (argument or RESULTS_DIR). It refuses a non-empty directory and a
symbolic link, and on failure removes only the files it created, including a partly written one.
The two files are not written as one atomic step: a crash of the interpreter itself can still leave
one of them behind.

Usage: python3 demo/run_demos.py [OUTPUT_DIR]      (default: a new directory named demo-results)
"""
import copy
import hashlib
import io
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import evaluation  # noqa: E402
import variants as V  # noqa: E402
from fleethealth import __version__, cli, report  # noqa: E402

ORACLE = json.loads((ROOT / "tests" / "oracle_expected.json").read_text(encoding="utf-8"))
FIXTURES = ("clean", "mixed", "sparse")
SENTINEL = "ZQXSENTINEL"


def run_cli(data, analyzer=report.analyze):
    out = io.BytesIO()
    code = cli.main([], stdin=io.BytesIO(data), stdout=out, stderr=io.BytesIO(), analyzer=analyzer)
    return code, out.getvalue()


def invalid(data):
    code, out = run_cli(data)
    env = json.loads(out)
    return {"exit": code, "status": env["status"], "code": env.get("code"), "path": env.get("path"),
            "keys": sorted(env), "echo": SENTINEL.encode() in out}


def listing(pairs):
    return sorted([k[0], k[1], v] for k, v in pairs.items())


def coverage(rep):
    return {a["id"]: [a["coverage"]["state"], a["coverage"]["evaluated"], a["coverage"]["applicable"]]
            for a in rep["assets"]}


def checks(reports):
    """Yield (id, kind, title, expected, observed). kind is PASS or LIMITATION."""
    clean, mixed, sparse = (reports[n] for n in FIXTURES)
    env_keys = ["analyzer_version", "code", "path", "schema_version", "status"]
    yield ("D-01", "PASS", "Clean fixture: no findings, no unknowns, full coverage, fleet score 100",
           {"findings": [], "unknown": [], "coverage_counts": ORACLE["clean"]["coverage_counts"], "score": 100},
           {"findings": listing(evaluation.findings(clean)), "unknown": listing(evaluation.unknowns(clean)),
            "coverage_counts": clean["fleet"]["coverage_counts"], "score": clean["fleet"]["score"]})
    exp = {(a, r): s for a, r, s in ORACLE["mixed"]["findings"]}
    yield ("D-02", "PASS", "Mixed fixture: the 22 seeded findings match the literal oracle by rule and severity",
           {"findings": sorted(ORACLE["mixed"]["findings"]), "metrics": ORACLE["mixed"]["metrics"]},
           {"findings": listing(evaluation.findings(mixed)),
            "metrics": evaluation.metrics(exp, evaluation.findings(mixed))})
    yield ("D-03", "PASS", "Mixed fixture: incidents per group and family, in the specified priority order",
           ORACLE["mixed"]["incidents"], [[i["key"], i["severity"], i["members"]] for i in mixed["incidents"]])
    yield ("D-04", "PASS", "Mixed fixture: offline, reset, capacity change and missing peers stay UNKNOWN",
           sorted(ORACLE["mixed"]["unknown"]), listing(evaluation.unknowns(mixed)))
    yield ("D-05", "PASS", "Sparse fixture: no findings, and every missing, stale or null input is an explicit UNKNOWN",
           {"findings": [], "unknown": sorted(ORACLE["sparse"]["unknown"])},
           {"findings": listing(evaluation.findings(sparse)), "unknown": listing(evaluation.unknowns(sparse))})
    yield ("D-06", "PASS", "Sparse fixture: freshness counts and partial coverage per asset",
           {"freshness": ORACLE["sparse"]["freshness_counts"], "coverage": ORACLE["sparse"]["coverage"]},
           {"freshness": sparse["fleet"]["freshness_counts"], "coverage": coverage(sparse)})

    base = V.load("mixed")
    perm = copy.deepcopy(base)
    perm["assets"].reverse()
    perm["samples"].reverse()
    perm["samples"].append(copy.deepcopy(base["samples"][0]))
    a, b = run_cli(V.dump(base)), run_cli(V.dump(perm))
    yield ("D-07", "PASS", "Reordered input with an identical duplicate gives the same report bytes and digest",
           {"same_bytes": True, "exit": [0, 0]},
           {"same_bytes": a[1] == b[1], "exit": [a[0], b[0]]})

    d = V.load("sparse")
    bad = copy.deepcopy(d["samples"][3])
    bad["clock_offset_s"] = 31
    d["samples"].append(bad)
    yield ("D-08", "PASS", "A conflicting duplicate rejects the whole request",
           {"exit": 2, "status": "INVALID_INPUT", "code": "CONFLICTING_DUPLICATE", "path": ["samples", 9],
            "keys": env_keys, "echo": False}, invalid(V.dump(d)))
    d = V.load("sparse")
    d["samples"][0]["t"] = d["as_of"] - 86401
    yield ("D-09", "PASS", "A sample older than the 24-hour window rejects the request instead of being dropped",
           {"exit": 2, "status": "INVALID_INPUT", "code": "SAMPLE_TOO_OLD", "path": ["samples", 0, "t"],
            "keys": env_keys, "echo": False}, invalid(V.dump(d)))
    d = V.load("sparse")
    d["samples"][0]["t"] = d["as_of"] + 1
    yield ("D-10", "PASS", "A sample after as_of is rejected",
           {"exit": 2, "status": "INVALID_INPUT", "code": "SAMPLE_IN_FUTURE", "path": ["samples", 0, "t"],
            "keys": env_keys, "echo": False}, invalid(V.dump(d)))
    yield ("D-11", "PASS", "A byte order mark is rejected before decoding",
           {"exit": 2, "status": "INVALID_INPUT", "code": "BOM_NOT_ALLOWED", "path": [], "keys": env_keys,
            "echo": False}, invalid(b"\xef\xbb\xbf" + V.dump(V.load("clean"))))
    raw = V.dump(V.load("clean")).replace(b'"as_of":500000', b'"as_of":500000,"as_of":500000')
    yield ("D-12", "PASS", "A duplicate key is rejected",
           {"exit": 2, "status": "INVALID_INPUT", "code": "DUPLICATE_KEY", "path": [], "keys": env_keys,
            "echo": False}, invalid(raw))
    d = V.load("clean")
    d["assets"][2][SENTINEL] = SENTINEL
    yield ("D-13", "PASS", "An unknown key is rejected; the path stops at its object and the key is not echoed",
           {"exit": 2, "status": "INVALID_INPUT", "code": "UNKNOWN_FIELD", "path": ["assets", 2], "keys": env_keys,
            "echo": False}, invalid(V.dump(d)))

    def bounded(data):
        return report.analyze(data, output_limit=4096)
    code, out = run_cli(V.dump(V.load("mixed")), analyzer=bounded)
    yield ("D-14", "PASS", "With the output bound lowered to 4096 bytes, the full report is withheld (exit 3)",
           {"exit": 3, "output": {"analyzer_version": __version__, "schema_version": "1.0", "status": "OUTPUT_LIMIT"}},
           {"exit": code, "output": json.loads(out)})
    again = {n: run_cli(V.dump(V.load(n)))[1] for n in FIXTURES}
    yield ("D-15", "PASS", "A second run of each fixture is byte-identical",
           {n: True for n in FIXTURES}, {n: again[n] == reports["_bytes"][n] for n in FIXTURES})
    vec = json.loads((ROOT / "contracts" / "digest-vector.json").read_text(encoding="utf-8"))
    code, out = run_cli((ROOT / "contracts" / "input.example.json").read_bytes())
    yield ("D-16", "PASS", "The contract example matches the committed report and the hand-computed digest vector",
           {"exit": 0, "report_matches": True, "input_sha256": vec["sha256"]},
           {"exit": code, "report_matches": out == (ROOT / "contracts" / "report.example.json").read_bytes(),
            "input_sha256": json.loads(out)["input_sha256"]})

    yield ("L-1", "LIMITATION",
           "The score covers evaluated rules only: the sparse fleet scores 100 with 27 of 62 applicable rules "
           "evaluated, so coverage must be read next to it",
           {"score": 100, "evaluated": 27, "applicable": 62},
           {"score": sparse["fleet"]["score"], "evaluated": sparse["fleet"]["evaluated"],
            "applicable": sparse["fleet"]["applicable"]})
    r = next(x for x in next(a for a in mixed["assets"] if a["id"] == "A102")["results"] if x["rule_id"] == "H04")
    yield ("L-2", "LIMITATION",
           "H04 projects from two samples only: one 760-second step on A102 is enough for HIGH, with no smoothing "
           "over longer history",
           {"severity": "HIGH", "previous_sample": ["A102", 799000], "sample": ["A102", 799760]},
           {"severity": r["severity"], "previous_sample": r["evidence"]["previous_sample"],
            "sample": r["evidence"]["sample"]})
    import test_fleethealth as T
    fit, over = V.dump(T.wide_document(3152)), V.dump(T.wide_document(3153))
    yield ("L-3", "LIMITATION",
           "The 4096-sample ceiling cannot be reached through the 1 MiB input limit: the widest legal scenario fits "
           "3152 samples, and 3153 are rejected as too large",
           {"fit_exit": 0, "over_code": "INPUT_TOO_LARGE"},
           {"fit_exit": run_cli(fit)[0], "over_code": invalid(over)["code"]})
    yield ("L-4", "LIMITATION",
           "H11 treats skew as a cohort property: in group G10 the two cameras on the majority ordinal get LOW "
           "together with the odd one",
           [["A104", "LOW"], ["A105", "LOW"], ["A106", "LOW"]],
           [[a["id"], next(x["severity"] for x in a["results"] if x["rule_id"] == "H11")]
            for a in mixed["assets"] if a["id"] in ("A104", "A105", "A106")])
    d = V.doc([V.asset(kind="camera", lifecycle_end=99999999)],
              [V.sample(kind="camera", t=9700, certificate_remaining_s=604801)], as_of=10000)
    rep = json.loads(run_cli(V.dump(d))[1])
    h09 = rep["assets"][0]["results"][8]
    yield ("L-5", "LIMITATION",
           "H09 reads certificate time at the sample, not at as_of: a value 300 seconds old stays CLEAR although it "
           "would be in the LOW range by as_of",
           {"rule_id": "H09", "severity": "NONE", "remaining_s": 604801},
           {"rule_id": h09["rule_id"], "severity": h09["severity"], "remaining_s": h09["operands"]["remaining_s"]})
    r = next(x for x in next(a for a in mixed["assets"] if a["id"] == "A121")["results"] if x["rule_id"] == "H05")
    yield ("L-6", "LIMITATION",
           "A decreasing media error counter is UNKNOWN, not a finding: a reset can hide new errors in the same "
           "interval",
           {"state": "UNKNOWN", "reason": "COUNTER_DECREASED", "operands": {"count": 4, "previous_count": 20,
                                                                           "elapsed_s": 760}},
           {"state": r["state"], "reason": r["reason"], "operands": r["operands"]})


def fixture_evidence(reports):
    out = {}
    for n in FIXTURES:
        raw = V.dump(V.load(n))
        rep = reports[n]
        out[n] = {
            "exit": reports["_exit"][n],
            "raw_input_sha256": hashlib.sha256((ROOT / "fixtures" / ("%s.json" % n)).read_bytes()).hexdigest(),
            "compact_input_sha256": hashlib.sha256(raw).hexdigest(),
            "semantic_input_sha256": rep["input_sha256"],
            "report_sha256": hashlib.sha256(reports["_bytes"][n]).hexdigest(),
            "report_bytes": len(reports["_bytes"][n]),
            "assets": len(rep["assets"]),
            "findings": rep["fleet"]["state_counts"]["FINDING"],
            "unknown": rep["fleet"]["state_counts"]["UNKNOWN"],
            "incidents": len(rep["incidents"]),
            "score": rep["fleet"]["score"],
            "evaluated": rep["fleet"]["evaluated"],
            "applicable": rep["fleet"]["applicable"],
        }
    return out


def run():
    reports = {"_bytes": {}, "_exit": {}}
    for n in FIXTURES:
        code, out = run_cli(V.dump(V.load(n)))
        reports[n] = json.loads(out)
        reports["_bytes"][n] = out
        reports["_exit"][n] = code
    out = []
    for cid, kind, title, expected, observed in checks(reports):
        out.append({"id": cid, "kind": kind, "title": title, "result": kind if observed == expected else "FINDING",
                    "expected": expected, "observed": observed})
    totals = {k: sum(1 for c in out if c["result"] == k) for k in ("PASS", "LIMITATION", "FINDING", "FAIL")}
    return {"analyzer_version": __version__, "checks": out, "totals": totals, "fixtures": fixture_evidence(reports),
            "reports": {n: reports[n] for n in FIXTURES}}


def summary(results):
    """Static Markdown built only from results: identifiers, enums and numbers, never input text."""
    t = results["totals"]
    lines = ["# Demonstration results", "",
             "Analyzer %s. %d checks: %d PASS, %d LIMITATION, %d FINDING, %d FAIL." % (
                 results["analyzer_version"], len(results["checks"]), t["PASS"], t["LIMITATION"], t["FINDING"],
                 t["FAIL"]),
             "", "| Check | Result | Title |", "|---|---|---|"]
    for c in results["checks"]:
        lines.append("| %s | %s | %s |" % (c["id"], c["result"], c["title"]))
    lines += ["", "## Fixtures", "",
              "| Fixture | Exit | Assets | Findings | Unknown | Incidents | Score | Evaluated / applicable |",
              "|---|---|---|---|---|---|---|---|"]
    for n, f in results["fixtures"].items():
        lines.append("| %s | %d | %d | %d | %d | %d | %s | %d / %d |" % (
            n, f["exit"], f["assets"], f["findings"], f["unknown"], f["incidents"],
            "null" if f["score"] is None else f["score"], f["evaluated"], f["applicable"]))
    for n in FIXTURES:
        rep = results["reports"][n]
        lines += ["", "## %s: incidents" % n, ""]
        if not rep["incidents"]:
            lines.append("None.")
            continue
        lines += ["| Group | Family | Severity | Assets | Rules |", "|---|---|---|---|---|"]
        for i in rep["incidents"]:
            lines.append("| %s | %s | %s | %s | %s |" % (i["group"], i["family"], i["severity"],
                                                         " ".join(i["members"]),
                                                         " ".join("%s/%s" % tuple(p) for p in i["rules"])))
    return "\n".join(lines) + "\n"


def prepare_output(path):
    """Return None when path is a usable empty directory, else a constant reason."""
    p = Path(path)
    if p.is_symlink():
        return "OUTPUT_IS_SYMLINK"
    if not p.exists():
        p.mkdir(parents=False)
        return None
    if not p.is_dir():
        return "OUTPUT_NOT_DIRECTORY"
    if any(p.iterdir()):
        return "OUTPUT_NOT_EMPTY"
    return None


def write_exclusive(directory, name, text, created):
    """Create one file; never overwrite and never follow a symbolic link at the target name.

    The path is added to created as soon as the exclusive open succeeds, before any byte is
    written, so a failed write or close leaves a file the caller knows it owns. A failed open
    adds nothing, so a file that someone else created is never claimed.
    """
    path = Path(directory) / name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o644)
    created.append(path)
    try:
        f = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
    except BaseException:
        os.close(fd)
        raise
    with f:
        f.write(text)


def main(argv):
    target = Path(argv[1] if len(argv) > 1 else os.environ.get("RESULTS_DIR", "demo-results"))
    reason = prepare_output(target)
    if reason:
        print("refusing output directory: %s" % reason)
        return 64
    results = run()
    created = []
    try:
        for name, text in (("results.json", json.dumps(results, indent=1, sort_keys=True) + "\n"),
                           ("summary.md", summary(results))):
            write_exclusive(target, name, text, created)
    except BaseException:
        for p in created:
            p.unlink(missing_ok=True)
        raise
    t = results["totals"]
    print("%d checks: %d PASS, %d LIMITATION, %d FINDING, %d FAIL" % (len(results["checks"]), t["PASS"],
                                                                    t["LIMITATION"], t["FINDING"], t["FAIL"]))
    return 1 if t["FINDING"] or t["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
