"""Acceptance groups T01-T30 for the fleet health analyzer. Synthetic data only.

Expected values are literal. They come from the specification and the hand-written oracle, never from
analyzer output.
"""
import ast
import copy
import functools
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import evaluation  # noqa: E402
import variants as V  # noqa: E402
from guard import GuardViolation, NoEffects  # noqa: E402
from fleethealth import __version__, cli, contract, report, rules, strictjson  # noqa: E402

ORACLE = json.loads((ROOT / "tests" / "oracle_expected.json").read_text(encoding="utf-8"))
SENTINEL = "ZQXSENTINEL"
ENV_KEYS = ["analyzer_version", "code", "path", "schema_version", "status"]


def analyze(doc, **kw):
    data = doc if isinstance(doc, (bytes, bytearray)) else V.dump(doc)
    code, out = report.analyze(data, **kw)
    return code, json.loads(out), out


def ok(doc):
    code, rep, _ = analyze(doc)
    assert code == 0, rep
    return rep


def err(doc):
    code, rep, out = analyze(doc)
    assert code == 2, rep
    assert sorted(rep) == ENV_KEYS, rep
    return rep["code"], rep["path"]


def result(rep, rule, aid="A001"):
    a = next(x for x in rep["assets"] if x["id"] == aid)
    return next(r for r in a["results"] if r["rule_id"] == rule)


def state(rep, rule, aid="A001"):
    r = result(rep, rule, aid)
    return r["state"], r["severity"], r["reason"]


class T01Encoding(unittest.TestCase):
    def test_invalid_utf8(self):
        self.assertEqual(err(b'{"schema_version":"1.0\xff"}'), ("INVALID_UTF8", []))

    def test_bom(self):
        self.assertEqual(err(b"\xef\xbb\xbf" + V.dump(V.single())), ("BOM_NOT_ALLOWED", []))

    def test_trailing_text(self):
        self.assertEqual(err(V.dump(V.single()) + b" x"), ("INVALID_JSON", []))
        self.assertEqual(err(V.dump(V.single()) + b"{}"), ("INVALID_JSON", []))

    def test_trailing_whitespace_accepted(self):
        code, _, _ = analyze(V.dump(V.single()) + b" \n\t\r\n")
        self.assertEqual(code, 0)

    def test_non_ascii_and_surrogate_tokens(self):
        d = V.single()
        d["assets"][0]["group"] = "G0١"
        self.assertEqual(err(d), ("INVALID_TOKEN", ["assets", 0, "group"]))
        raw = V.dump(V.single()).replace(b'"id":"A001"', b'"id":"A00\\ud800"')
        self.assertEqual(err(raw), ("INVALID_TOKEN", ["assets", 0, "id"]))

    def test_control_character_in_string(self):
        raw = V.dump(V.single()).replace(b'"kind":"recorder"', b'"kind":"rec\x01order"')
        self.assertEqual(err(raw), ("INVALID_JSON", []))


class T02Syntax(unittest.TestCase):
    def test_duplicate_keys_every_level(self):
        base = V.dump(V.single())
        for old, new in ((b'"as_of":1000', b'"as_of":1000,"as_of":1000'),
                         (b'"kind":"recorder"', b'"kind":"recorder","kind":"recorder"'),
                         (b'"firmware":5', b'"firmware":5,"firmware":5')):
            self.assertEqual(err(base.replace(old, new, 1)), ("DUPLICATE_KEY", []))

    def test_depth(self):
        self.assertIsInstance(strictjson.parse(b"[" * 8 + b"]" * 8), list)
        with self.assertRaises(strictjson.ParseError) as cm:
            strictjson.parse(b"[" * 9 + b"]" * 9)
        self.assertEqual(cm.exception.code, "DEPTH_LIMIT")
        deep = V.dump(V.single()).replace(b'"lifecycle_end":null', b'"lifecycle_end":' + b"[" * 6 + b"]" * 6)
        self.assertEqual(err(deep), ("DEPTH_LIMIT", []))

    def test_pathological_nesting_bounded(self):
        t0 = time.monotonic()
        self.assertEqual(err(b"[" * 500000), ("DEPTH_LIMIT", []))
        self.assertEqual(err(b'{"a":' * 200000), ("DEPTH_LIMIT", []))
        self.assertLess(time.monotonic() - t0, 5)

    def test_nonfinite(self):
        for tok in (b"NaN", b"Infinity", b"-Infinity"):
            raw = V.dump(V.single()).replace(b'"as_of":1000', b'"as_of":' + tok)
            self.assertEqual(err(raw), ("NONFINITE_NUMBER", []))

    def test_syntax_errors(self):
        for raw in (b"", b"{", b'{"a":}', b"[1,]", b'{"a":1,}', b"01", b"1.", b"1e", b"-", b"'x'", b"tru"):
            self.assertEqual(err(raw), ("INVALID_JSON", []), raw)


class T03Limits(unittest.TestCase):
    def test_byte_limit_boundary(self):
        base = V.dump(V.single())
        exact = base + b" " * (strictjson.MAX_BYTES - len(base))
        self.assertEqual(len(exact), 1048576)
        self.assertEqual(analyze(exact)[0], 0)
        self.assertEqual(err(exact + b" "), ("INPUT_TOO_LARGE", []))

    def test_cli_reads_at_most_limit_plus_one(self):
        class Counting(io.BytesIO):
            requested = []

            def read(self, n=-1):
                Counting.requested.append(n)
                return super().read(n)

        stream = Counting(b" " * (strictjson.MAX_BYTES + 100))
        out = io.BytesIO()
        code = cli.main([], stdin=stream, stdout=out, stderr=io.BytesIO())
        self.assertEqual(code, 2)
        self.assertEqual(Counting.requested, [strictjson.MAX_BYTES + 1])
        self.assertEqual(json.loads(out.getvalue())["code"], "INPUT_TOO_LARGE")

    def test_asset_count(self):
        def make(n):
            return V.doc([V.asset("A%03d" % i, kind="reader", firmware_expected=None) for i in range(n)], [])
        self.assertEqual(len(ok(make(128))["assets"]), 128)
        self.assertEqual(err(make(129)), ("COUNT_LIMIT", ["assets"]))
        self.assertEqual(err(make(0)), ("COUNT_LIMIT", ["assets"]))

    def test_sample_count_on_validator(self):
        # 4096 compact samples exceed 1 MiB, so this limit is reachable only below the byte gate.
        assets = [V.asset("A%03d" % i, kind="reader") for i in range(64)]
        samples = [V.sample("A%03d" % (i % 64), t=100000 - i // 64, kind="reader") for i in range(4096)]
        d = V.doc(assets, samples, as_of=100000)
        contract.validate(d)
        d["samples"].append(V.sample("A000", t=100000, kind="reader"))  # identical duplicate, raw count 4097
        with self.assertRaises(contract.InvalidInput) as cm:
            contract.validate(d)
        self.assertEqual((cm.exception.code, cm.exception.path), ("COUNT_LIMIT", ["samples"]))
        self.assertGreater(len(V.dump(d)), strictjson.MAX_BYTES)


class T04Numbers(unittest.TestCase):
    def test_types_and_ranges(self):
        cases = [
            (b'"as_of":1000', b'"as_of":true', "INVALID_TYPE", ["as_of"]),
            (b'"as_of":1000', b'"as_of":1000.0', "INVALID_TYPE", ["as_of"]),
            (b'"as_of":1000', b'"as_of":1e3', "INVALID_TYPE", ["as_of"]),
            (b'"as_of":1000', b'"as_of":"1000"', "INVALID_TYPE", ["as_of"]),
            (b'"as_of":1000', b'"as_of":' + b"9" * 40, "INTEGER_RANGE", ["as_of"]),
            (b'"as_of":1000', b'"as_of":1000000001', "INTEGER_RANGE", ["as_of"]),
            (b'"as_of":1000', b'"as_of":-1', "INTEGER_RANGE", ["as_of"]),
            (b'"firmware":5', b'"firmware":101', "INTEGER_RANGE", ["samples", 0, "firmware"]),
            (b'"firmware":5', b'"firmware":0', "INTEGER_RANGE", ["samples", 0, "firmware"]),
            (b'"firmware":5', b'"firmware":false', "INVALID_TYPE", ["samples", 0, "firmware"]),
            (b'"online":true', b'"online":1', "INVALID_TYPE", ["samples", 0, "online"]),
            (b'"t":1000', b'"t":null', "INVALID_TYPE", ["samples", 0, "t"]),
            (b'"clock_offset_s":0', b'"clock_offset_s":-86401', "INTEGER_RANGE", ["samples", 0, "clock_offset_s"]),
            (b'"storage_total_mib":1000', b'"storage_total_mib":0', "INTEGER_RANGE",
             ["samples", 0, "storage_total_mib"]),
        ]
        base = V.dump(V.single())
        for old, new, code, path in cases:
            self.assertIn(old, base)
            self.assertEqual(err(base.replace(old, new, 1)), (code, path), new)

    def test_extreme_legal_values(self):
        d = V.single(clock_offset_s=-86400, certificate_remaining_s=-10000000, firmware=100,
                     storage_used_mib=1000000000, storage_total_mib=1000000000, media_error_count=1000000)
        d["assets"][0]["firmware_expected"] = 100
        rep = ok(d)
        self.assertEqual(state(rep, "H08"), ("FINDING", "HIGH", None))
        self.assertEqual(result(rep, "H08")["operands"], {"offset_s": -86400, "absolute_s": 86400})


class T05Fields(unittest.TestCase):
    def test_unknown_fields_stop_at_container(self):
        d = V.single()
        d[SENTINEL] = 1
        self.assertEqual(err(d), ("UNKNOWN_FIELD", []))
        d = V.single()
        d["assets"][0][SENTINEL] = 1
        self.assertEqual(err(d), ("UNKNOWN_FIELD", ["assets", 0]))
        d = V.single()
        d["samples"][0][SENTINEL] = 1
        _, _, out = analyze(d)
        self.assertEqual(json.loads(out)["path"], ["samples", 0])
        self.assertNotIn(SENTINEL.encode(), out)

    def test_missing_fields(self):
        for key in contract.ROOT_FIELDS:
            d = V.single()
            del d[key]
            self.assertEqual(err(d), ("MISSING_FIELD", [key]))
        for key in contract.SAMPLE_FIELDS:
            d = V.single()
            del d["samples"][0][key]
            self.assertEqual(err(d), ("MISSING_FIELD", ["samples", 0, key]))

    def test_tokens(self):
        for bad in ("A12", "A0001", "a001", "B001", " A001", "A001\n", ""):
            d = V.single()
            d["assets"][0]["id"] = bad
            self.assertEqual(err(d), ("INVALID_TOKEN", ["assets", 0, "id"]), bad)
        d = V.single()
        d["assets"][0]["kind"] = "sensor"
        self.assertEqual(err(d), ("INVALID_TOKEN", ["assets", 0, "kind"]))
        d = V.single()
        d["assets"][0]["kind"] = 3
        self.assertEqual(err(d), ("INVALID_TYPE", ["assets", 0, "kind"]))

    def test_schema_version(self):
        d = V.single()
        d["schema_version"] = "1.1"
        self.assertEqual(err(d), ("INVALID_SCHEMA_VERSION", ["schema_version"]))
        raw = V.dump(V.single()).replace(b'"schema_version":"1.0"', b'"schema_version":1.0')
        self.assertEqual(err(raw), ("INVALID_TYPE", ["schema_version"]))

    def test_root_and_container_types(self):
        self.assertEqual(err(b"[]"), ("INVALID_TYPE", []))
        d = V.single()
        d["samples"] = {}
        self.assertEqual(err(d), ("INVALID_TYPE", ["samples"]))
        d = V.single()
        d["assets"][0] = []
        self.assertEqual(err(d), ("INVALID_TYPE", ["assets", 0]))


class T06References(unittest.TestCase):
    def test_duplicate_asset(self):
        d = V.single()
        d["assets"].append(V.asset(kind="camera"))
        self.assertEqual(err(d), ("DUPLICATE_ASSET", ["assets", 1, "id"]))

    def test_unknown_asset(self):
        d = V.single()
        d["samples"][0]["asset_id"] = "A999"
        self.assertEqual(err(d), ("UNKNOWN_ASSET", ["samples", 0, "asset_id"]))

    def test_every_kind_accepted(self):
        for kind in rules.ALL_KINDS:
            self.assertEqual(ok(V.single(kind=kind))["assets"][0]["kind"], kind)


class T07Timestamps(unittest.TestCase):
    def test_future_and_window(self):
        as_of = 200000
        self.assertEqual(analyze(V.single(as_of=as_of, t=as_of))[0], 0)
        self.assertEqual(err(V.single(as_of=as_of, t=as_of + 1)), ("SAMPLE_IN_FUTURE", ["samples", 0, "t"]))
        self.assertEqual(analyze(V.single(as_of=as_of, t=as_of - 86400))[0], 0)
        self.assertEqual(err(V.single(as_of=as_of, t=as_of - 86401)), ("SAMPLE_TOO_OLD", ["samples", 0, "t"]))

    def test_window_clamped_at_zero(self):
        self.assertEqual(analyze(V.single(as_of=500, t=0))[0], 0)

    def test_old_sample_invalidates_whole_request(self):
        d = V.single(as_of=200000, prev={"t": 100000})
        self.assertEqual(err(d), ("SAMPLE_TOO_OLD", ["samples", 0, "t"]))


class T08Duplicates(unittest.TestCase):
    def test_identical_duplicate_collapses(self):
        base = V.load("mixed")
        dup = copy.deepcopy(base)
        dup["samples"].append(copy.deepcopy(base["samples"][3]))
        self.assertEqual(analyze(dup)[2], analyze(base)[2])

    def test_conflicting_duplicate(self):
        d = V.load("sparse")
        bad = copy.deepcopy(d["samples"][3])
        bad["clock_offset_s"] += 1
        d["samples"].append(bad)
        self.assertEqual(err(d), ("CONFLICTING_DUPLICATE", ["samples", 9]))
        d = V.load("sparse")
        bad = copy.deepcopy(d["samples"][3])
        bad["online"] = None
        d["samples"].append(bad)
        self.assertEqual(err(d)[0], "CONFLICTING_DUPLICATE")

    def test_permutation_invariance(self):
        for name in ("clean", "mixed", "sparse"):
            base = V.load(name)
            perm = copy.deepcopy(base)
            perm["assets"].reverse()
            perm["samples"].reverse()
            perm["samples"] = perm["samples"][1::2] + perm["samples"][0::2]
            self.assertEqual(analyze(perm)[2], analyze(base)[2], name)

    def test_distinct_time_limit(self):
        def make(n, dup=0):
            samples = [V.sample(t=100000 - i, kind="reader") for i in range(n)]
            samples += [V.sample(t=100000, kind="reader") for _ in range(dup)]
            return V.doc([V.asset(kind="reader")], samples, as_of=100000)
        self.assertEqual(analyze(make(64, dup=5))[0], 0)
        self.assertEqual(err(make(65)), ("TOO_MANY_SAMPLE_TIMES", ["samples", 64]))


class T09Applicability(unittest.TestCase):
    def test_field_not_applicable(self):
        cases = [("camera", "storage_used_mib", 1), ("camera", "media_error_count", 1),
                 ("controller", "recording_expected_s", 1), ("camera", "retention_target_s", 1),
                 ("server", "retention_observed_s", 1), ("reader", "storage_total_mib", 1)]
        for kind, key, value in cases:
            d = V.single(kind=kind)
            d["samples"][0][key] = value
            self.assertEqual(err(d), ("FIELD_NOT_APPLICABLE", ["samples", 0, key]), (kind, key))

    def test_pairs_and_order(self):
        self.assertEqual(err(V.single(storage_used_mib=None)), ("UNPAIRED_FIELDS", ["samples", 0, "storage_used_mib"]))
        self.assertEqual(err(V.single(recording_expected_s=None)),
                         ("UNPAIRED_FIELDS", ["samples", 0, "recording_expected_s"]))
        self.assertEqual(err(V.single(retention_observed_s=None)),
                         ("UNPAIRED_FIELDS", ["samples", 0, "retention_target_s"]))
        self.assertEqual(err(V.single(storage_used_mib=1001)), ("USED_EXCEEDS_TOTAL", ["samples", 0, "storage_used_mib"]))
        self.assertEqual(err(V.single(recording_observed_s=601)),
                         ("OBSERVED_EXCEEDS_EXPECTED", ["samples", 0, "recording_observed_s"]))
        self.assertEqual(analyze(V.single(storage_used_mib=1000))[0], 0)
        self.assertEqual(analyze(V.single(media_error_count=None))[0], 0)

    def test_fixed_check_order(self):
        # Several faults in one sample: the documented order decides which one is reported.
        d = V.single(kind="camera", storage_used_mib=5, recording_observed_s=None, t=1001)
        self.assertEqual(err(d), ("SAMPLE_IN_FUTURE", ["samples", 0, "t"]))
        d = V.single(kind="camera", storage_used_mib=5, recording_observed_s=None)
        self.assertEqual(err(d), ("FIELD_NOT_APPLICABLE", ["samples", 0, "storage_used_mib"]))
        d = V.single(storage_used_mib=2000, recording_observed_s=None)
        self.assertEqual(err(d), ("UNPAIRED_FIELDS", ["samples", 0, "recording_expected_s"]))
        d = V.single()
        d["assets"].append(V.asset())
        d["samples"][0]["asset_id"] = "A999"
        self.assertEqual(err(d), ("DUPLICATE_ASSET", ["assets", 1, "id"]))
        d = V.single()
        d["samples"][0]["firmware"] = 0
        d["samples"][0]["asset_id"] = "A999"
        self.assertEqual(err(d), ("INTEGER_RANGE", ["samples", 0, "firmware"]))


class T10Freshness(unittest.TestCase):
    def test_boundary(self):
        rep = ok(V.single(as_of=10000, t=9700))
        self.assertEqual(state(rep, "H01"), ("CLEAR", "NONE", None))
        self.assertEqual(result(rep, "H01")["operands"], {"age_s": 300})
        rep = ok(V.single(as_of=10000, t=9699))
        self.assertEqual(state(rep, "H01"), ("UNKNOWN", "NONE", "STALE"))
        for rule in ("H02", "H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11"):
            self.assertEqual(state(rep, rule), ("UNKNOWN", "NONE", "STALE"), rule)
        self.assertEqual(rep["fleet"]["freshness_counts"], {"FRESH": 0, "STALE": 1, "MISSING": 0})

    def test_missing(self):
        rep = ok(V.doc([V.asset(lifecycle_end=999999)], []))
        for rule in rules.RULE_IDS[:-1]:
            self.assertEqual(state(rep, rule), ("UNKNOWN", "NONE", "NO_SAMPLE"), rule)
            self.assertIsNone(result(rep, rule)["evidence"]["sample"])
        self.assertEqual(state(rep, "H12"), ("CLEAR", "NONE", None))
        self.assertEqual(rep["fleet"]["freshness_counts"], {"FRESH": 0, "STALE": 0, "MISSING": 1})

    def test_latest_sample_decides(self):
        d = V.single(as_of=10000, t=9999, prev={"t": 9000, "online": False})
        self.assertEqual(state(ok(d), "H02"), ("CLEAR", "NONE", None))


class T11Online(unittest.TestCase):
    def test_offline_and_null_suppress(self):
        for online, h02, reason in ((False, ("FINDING", "HIGH", None), "OFFLINE"),
                                    (None, ("UNKNOWN", "NONE", "ONLINE_UNKNOWN"), "ONLINE_UNKNOWN")):
            rep = ok(V.single(online=online, storage_used_mib=990, certificate_remaining_s=-5))
            self.assertEqual(state(rep, "H02"), h02)
            for rule in ("H03", "H04", "H05", "H06", "H07", "H08", "H09", "H10", "H11"):
                self.assertEqual(state(rep, rule), ("UNKNOWN", "NONE", reason), rule)
                self.assertEqual(result(rep, rule)["operands"], {})
            self.assertEqual(state(rep, "H01"), ("CLEAR", "NONE", None))

    def test_lifecycle_still_evaluated_when_offline(self):
        d = V.single(online=False)
        d["assets"][0]["lifecycle_end"] = 500
        self.assertEqual(state(ok(d), "H12"), ("FINDING", "MEDIUM", None))


class T12Utilization(unittest.TestCase):
    def test_boundaries(self):
        for used, expect in ((8499, "NONE"), (8500, "MEDIUM"), (9499, "MEDIUM"), (9500, "HIGH"), (10000, "HIGH"),
                             (0, "NONE")):
            r = result(ok(V.single(storage_used_mib=used, storage_total_mib=10000)), "H03")
            self.assertEqual(r["severity"], expect, used)
            self.assertEqual(r["operands"], {"used_mib": used, "total_mib": 10000})
            self.assertEqual(r["thresholds"], {"high_pct": 95, "medium_pct": 85})

    def test_no_rounding(self):
        # 849999999/1000000000 is 84.9999999%: CLEAR, not rounded up to 85.
        r = result(ok(V.single(storage_used_mib=849999999, storage_total_mib=1000000000)), "H03")
        self.assertEqual(r["state"], "CLEAR")

    def test_kind_not_applicable(self):
        for kind in ("camera", "controller", "reader"):
            r = result(ok(V.single(kind=kind)), "H03")
            self.assertEqual(r, {"rule_id": "H03", "state": "NOT_APPLICABLE", "severity": "NONE",
                                 "reason": "KIND_NOT_APPLICABLE", "operands": {}, "thresholds": {},
                                 "evidence": {"sample": None, "previous_sample": None, "fields": [],
                                              "cohort_key": None}})


class T13Trend(unittest.TestCase):
    def h04(self, used, prev_used, elapsed=600, total=100000, prev_total=None, prev_online=True, as_of=10000):
        d = V.single(as_of=as_of, storage_used_mib=used, storage_total_mib=total,
                     prev={"t": as_of - elapsed, "storage_used_mib": prev_used,
                           "storage_total_mib": total if prev_total is None else prev_total, "online": prev_online})
        return result(ok(d), "H04")

    def test_exact_rational_boundaries(self):
        # remaining 60000, elapsed 600 -> numerator 36000000; HIGH iff 36000000 <= 3600*d, i.e. d >= 10000.
        r = self.h04(40000, 30000)
        self.assertEqual((r["state"], r["severity"]), ("FINDING", "HIGH"))
        self.assertEqual(r["operands"], {"used_mib": 40000, "previous_used_mib": 30000, "total_mib": 100000,
                                         "previous_total_mib": 100000, "elapsed_s": 600, "delta_mib": 10000,
                                         "remaining_mib": 60000, "horizon_numerator": 36000000,
                                         "horizon_denominator": 10000})
        r = self.h04(39999, 30000)  # d 9999, remaining 60001: 36000600 > 35996400, and <= 143985600
        self.assertEqual(r["severity"], "MEDIUM")
        r = self.h04(52000, 50000)  # d 2000, remaining 48000: 28800000 <= 28800000 -> MEDIUM
        self.assertEqual(r["severity"], "MEDIUM")
        r = self.h04(51999, 50000)  # d 1999, remaining 48001: 28800600 > 28785600 -> CLEAR
        self.assertEqual((r["state"], r["severity"]), ("CLEAR", "NONE"))
        self.assertEqual(r["operands"]["horizon_numerator"], 28800600)

    def test_full_and_nonpositive(self):
        r = self.h04(100000, 99999)
        self.assertEqual((r["severity"], r["operands"]["horizon_numerator"]), ("HIGH", 0))
        for used in (50000, 40000):
            r = self.h04(used, 50000)
            self.assertEqual((r["state"], r["severity"]), ("CLEAR", "NONE"))
            self.assertNotIn("horizon_numerator", r["operands"])
            self.assertNotIn("horizon_denominator", r["operands"])
            self.assertEqual(r["operands"]["delta_mib"], used - 50000)

    def test_ineligible(self):
        r = self.h04(50000, 40000, prev_total=90000)
        self.assertEqual((r["state"], r["reason"]), ("UNKNOWN", "CAPACITY_CHANGED"))
        self.assertNotIn("delta_mib", r["operands"])
        self.assertEqual(r["evidence"]["previous_sample"], ["A001", 9400])
        for elapsed, reason in ((59, "INTERVAL_OUT_OF_RANGE"), (3601, "INTERVAL_OUT_OF_RANGE")):
            r = self.h04(50000, 40000, elapsed=elapsed)
            self.assertEqual((r["state"], r["reason"], r["operands"]), ("UNKNOWN", reason, {"elapsed_s": elapsed}))
        for elapsed in (60, 3600):  # remaining 1000, delta 10000: numerator 60000 or 3600000, both <= 36000000
            r = self.h04(99000, 89000, elapsed=elapsed)
            self.assertEqual((r["state"], r["severity"], r["operands"]["elapsed_s"]), ("FINDING", "HIGH", elapsed))
        r = self.h04(50000, 40000, prev_online=None)
        self.assertEqual(r["reason"], "PREVIOUS_NOT_ONLINE")
        r = result(ok(V.single()), "H04")
        self.assertEqual((r["reason"], r["evidence"]["previous_sample"]), ("NO_PREVIOUS_SAMPLE", None))

    def test_previous_need_not_be_fresh_and_nearest_is_used(self):
        d = V.single(as_of=10000, storage_used_mib=500, storage_total_mib=1000,
                     prev={"t": 7000, "storage_used_mib": 100, "storage_total_mib": 1000})
        d["samples"].insert(0, V.sample(t=6900, storage_used_mib=1, storage_total_mib=1000))
        r = result(ok(d), "H04")
        self.assertEqual(r["evidence"]["previous_sample"], ["A001", 7000])
        self.assertEqual(r["operands"]["elapsed_s"], 3000)


class T14Media(unittest.TestCase):
    def h05(self, count, prev_count, **kw):
        return result(ok(V.single(media_error_count=count, prev=dict(media_error_count=prev_count, **kw))), "H05")

    def test_thresholds(self):
        for count, sev in ((10, "NONE"), (11, "MEDIUM"), (12, "MEDIUM"), (13, "HIGH"), (1000000, "HIGH")):
            r = self.h05(count, 10)
            self.assertEqual(r["severity"], sev, count)
            self.assertEqual(r["operands"]["delta"], count - 10)

    def test_reset_and_null(self):
        r = self.h05(9, 10)
        self.assertEqual((r["state"], r["reason"]), ("UNKNOWN", "COUNTER_DECREASED"))
        self.assertEqual(r["operands"], {"count": 9, "previous_count": 10, "elapsed_s": 600})
        r = self.h05(None, 10)
        self.assertEqual((r["reason"], r["operands"]), ("FIELD_NULL", {"previous_count": 10, "elapsed_s": 600}))

    def test_independent_of_capacity(self):
        r = self.h05(13, 10, storage_total_mib=5000, storage_used_mib=1)
        self.assertEqual(r["severity"], "HIGH")
        r = self.h05(13, 10, storage_total_mib=None, storage_used_mib=None)
        self.assertEqual(r["severity"], "HIGH")


class T15Recording(unittest.TestCase):
    def test_boundaries(self):
        for observed, sev in ((0, "HIGH"), (80, "HIGH"), (81, "MEDIUM"), (94, "MEDIUM"), (95, "NONE"), (100, "NONE")):
            r = result(ok(V.single(kind="camera", recording_expected_s=100, recording_observed_s=observed)), "H06")
            self.assertEqual(r["severity"], sev, observed)
            self.assertEqual(r["operands"], {"observed_s": observed, "expected_s": 100})


class T16Retention(unittest.TestCase):
    def test_boundaries(self):
        for observed, sev in ((0, "HIGH"), (74, "HIGH"), (75, "MEDIUM"), (99, "MEDIUM"), (100, "NONE"),
                              (10000000, "NONE")):
            r = result(ok(V.single(retention_target_s=100, retention_observed_s=observed)), "H07")
            self.assertEqual(r["severity"], sev, observed)
        self.assertEqual(result(ok(V.single(kind="server")), "H07")["state"], "NOT_APPLICABLE")


class T17Clock(unittest.TestCase):
    def test_signed(self):
        for offset, sev in ((0, "NONE"), (29, "NONE"), (-29, "NONE"), (30, "MEDIUM"), (-30, "MEDIUM"),
                            (119, "MEDIUM"), (-119, "MEDIUM"), (120, "HIGH"), (-120, "HIGH"), (86400, "HIGH")):
            r = result(ok(V.single(clock_offset_s=offset)), "H08")
            self.assertEqual(r["severity"], sev, offset)
            self.assertEqual(r["operands"], {"offset_s": offset, "absolute_s": abs(offset)})


class T18Certificate(unittest.TestCase):
    def test_thresholds(self):
        for rem, sev in ((-10000000, "HIGH"), (-1, "HIGH"), (0, "HIGH"), (1, "MEDIUM"), (86400, "MEDIUM"),
                         (86401, "LOW"), (604800, "LOW"), (604801, "NONE")):
            self.assertEqual(result(ok(V.single(certificate_remaining_s=rem)), "H09")["severity"], sev, rem)

    def test_no_age_adjustment(self):
        r = result(ok(V.single(as_of=10000, t=9750, certificate_remaining_s=604801)), "H09")
        self.assertEqual((r["severity"], r["operands"]), ("NONE", {"remaining_s": 604801}))


class T19Firmware(unittest.TestCase):
    def test_cases(self):
        self.assertEqual(state(ok(V.single(firmware=6)), "H10"), ("FINDING", "MEDIUM", None))
        self.assertEqual(state(ok(V.single(firmware=5)), "H10"), ("CLEAR", "NONE", None))
        r = result(ok(V.single(firmware=None)), "H10")
        self.assertEqual((r["reason"], r["operands"]), ("FIELD_NULL", {"expected": 5}))
        d = V.single(firmware=None)
        d["assets"][0]["firmware_expected"] = None
        r = result(ok(d), "H10")
        self.assertEqual((r["reason"], r["operands"]), ("EXPECTED_NULL", {}))
        self.assertEqual(r["evidence"]["fields"], ["as_of", "firmware_expected", "online", "t"])


class T20Skew(unittest.TestCase):
    def fleet(self, members, kind="camera"):
        assets, samples = [], []
        for aid, group, fw, extra in members:
            assets.append(V.asset(aid, group, kind))
            samples.append(V.sample(aid, kind=kind, firmware=fw, **extra))
        return ok(V.doc(assets, samples))

    def test_skew_marks_every_eligible_member(self):
        rep = self.fleet([("A001", "G01", 5, {}), ("A002", "G01", 5, {}), ("A003", "G01", 6, {})])
        for aid in ("A001", "A002", "A003"):
            r = result(rep, "H11", aid)
            self.assertEqual((r["state"], r["severity"]), ("FINDING", "LOW"))
            self.assertEqual(r["operands"], {"eligible_count": 3, "distinct_count": 2})
            self.assertEqual(r["evidence"]["cohort_key"], ["G01", "camera"])
        self.assertEqual(rep["cohorts"], [{"key": ["G01", "camera"], "members": [["A001", 5], ["A002", 5], ["A003", 6]],
                                           "ordinals": [5, 6]}])

    def test_exclusions(self):
        rep = self.fleet([("A001", "G01", 5, {}), ("A002", "G01", 6, {"online": False}),
                          ("A003", "G01", 7, {"t": 600}), ("A004", "G01", None, {}),
                          ("A005", "G02", 8, {}), ("A006", "G01", 5, {})])
        self.assertEqual(state(rep, "H11", "A001"), ("CLEAR", "NONE", None))
        self.assertEqual(state(rep, "H11", "A006"), ("CLEAR", "NONE", None))
        self.assertEqual(state(rep, "H11", "A002"), ("UNKNOWN", "NONE", "OFFLINE"))
        self.assertEqual(state(rep, "H11", "A003"), ("UNKNOWN", "NONE", "STALE"))
        self.assertEqual(state(rep, "H11", "A004"), ("UNKNOWN", "NONE", "FIELD_NULL"))
        self.assertIsNone(result(rep, "H11", "A004")["evidence"]["cohort_key"])
        self.assertEqual(state(rep, "H11", "A005"), ("UNKNOWN", "NONE", "INSUFFICIENT_PEERS"))
        self.assertEqual([c["key"] for c in rep["cohorts"]], [["G01", "camera"], ["G02", "camera"]])

    def test_kinds_do_not_mix(self):
        assets = [V.asset("A001", kind="camera"), V.asset("A002", kind="reader")]
        samples = [V.sample("A001", kind="camera", firmware=5), V.sample("A002", kind="reader", firmware=9)]
        rep = ok(V.doc(assets, samples))
        self.assertEqual(state(rep, "H11", "A001")[2], "INSUFFICIENT_PEERS")
        self.assertEqual(state(rep, "H11", "A002")[2], "INSUFFICIENT_PEERS")

    def test_peer_lists_not_repeated_in_results(self):
        rep = self.fleet([("A%03d" % i, "G01", 5 + i % 2, {}) for i in range(40)])
        text = json.dumps(rep["assets"])
        self.assertNotIn('"members"', text)
        self.assertEqual(len(rep["cohorts"][0]["members"]), 40)


class T21Lifecycle(unittest.TestCase):
    def test_thresholds_and_independence(self):
        as_of = 1000
        for end, sev in ((0, "MEDIUM"), (999, "MEDIUM"), (1000, "MEDIUM"), (1001, "LOW"), (605800, "LOW"),
                         (605801, "NONE")):
            rep = ok(V.doc([V.asset(lifecycle_end=end)], [], as_of=as_of))
            r = result(rep, "H12")
            self.assertEqual(r["severity"], sev, end)
            self.assertEqual(r["operands"], {"lifecycle_end": end, "as_of": as_of, "remaining_s": end - as_of})
            self.assertIsNone(r["evidence"]["sample"])
        r = result(ok(V.doc([V.asset()], [])), "H12")
        self.assertEqual((r["state"], r["reason"], r["operands"]), ("UNKNOWN", "LIFECYCLE_NULL", {}))
        self.assertEqual(r["thresholds"], {"medium_s": 0, "low_s": 604800})


class T22Score(unittest.TestCase):
    def test_formula(self):
        # Recorder: H02..H12 applicable (11). Unknown: H04, H05 (no previous), H11 (no peers), H12 (null).
        # Evaluated 7 with weights H08 HIGH 3 and H09 LOW 1: floor(100 * (21 - 4) / 21) = 80.
        rep = ok(V.single(clock_offset_s=200, certificate_remaining_s=600000))
        a = rep["assets"][0]
        self.assertEqual(a["coverage"], {"evaluated": 7, "applicable": 11, "state": "PARTIAL"})
        self.assertEqual(a["score"], 80)

    def test_null_score_and_unknown_coverage(self):
        rep = ok(V.doc([V.asset()], []))
        a = rep["assets"][0]
        self.assertIsNone(a["score"])
        self.assertEqual(a["coverage"], {"evaluated": 0, "applicable": 11, "state": "UNKNOWN"})
        self.assertEqual((rep["fleet"]["score"], rep["fleet"]["score_numerator"], rep["fleet"]["score_denominator"]),
                         (None, 0, 0))

    def test_fleet_is_not_mean_of_assets(self):
        assets = [V.asset("A001", kind="reader", lifecycle_end=99999999),
                  V.asset("A002", kind="recorder", lifecycle_end=99999999)]
        samples = [V.sample("A001", kind="reader", clock_offset_s=500), V.sample("A002", kind="recorder")]
        rep = ok(V.doc(assets, samples))
        s1, s2 = rep["assets"][0]["score"], rep["assets"][1]["score"]
        f = rep["fleet"]
        n = rep["assets"][0]["coverage"]["evaluated"] + rep["assets"][1]["coverage"]["evaluated"]
        self.assertEqual((f["score_numerator"], f["score_denominator"]), (100 * (3 * n - 3), 3 * n))
        self.assertEqual(f["score"], (100 * (3 * n - 3)) // (3 * n))
        self.assertNotEqual(f["score"], (s1 + s2) // 2)

    def test_h01_excluded_from_score_counted_in_states(self):
        rep = ok(V.single(kind="reader", t=600))
        self.assertEqual(rep["assets"][0]["coverage"]["applicable"], 6)
        # H01 to H11 STALE where applicable (H01, H02, H08, H09, H10, H11) plus H12 LIFECYCLE_NULL.
        self.assertEqual(rep["fleet"]["state_counts"]["UNKNOWN"], 7)


class T23Correlation(unittest.TestCase):
    def test_no_loss_and_grouping(self):
        rep = ok(V.load("mixed"))
        pairs = sorted([a["id"], r["rule_id"]] for a in rep["assets"] for r in a["results"] if r["state"] == "FINDING")
        in_incidents = sorted(p for i in rep["incidents"] for p in i["rules"])
        self.assertEqual(in_incidents, pairs)
        for inc in rep["incidents"]:
            self.assertEqual(inc["key"], [inc["group"], inc["family"]])
            self.assertEqual(inc["members"], sorted({p[0] for p in inc["rules"]}))
            groups = {a["group"] for a in rep["assets"] if a["id"] in inc["members"]}
            self.assertEqual(groups, {inc["group"]})

    def test_priority_and_ties(self):
        rep = ok(V.load("mixed"))
        self.assertEqual([[i["key"], i["severity"], i["members"]] for i in rep["incidents"]],
                         ORACLE["mixed"]["incidents"])

    def test_unknown_never_correlated(self):
        rep = ok(V.load("sparse"))
        self.assertEqual(rep["incidents"], [])


class T24Oracle(unittest.TestCase):
    def test_fixtures_against_literal_oracle(self):
        for name in ("clean", "mixed", "sparse"):
            rep = ok(V.load(name))
            exp = ORACLE[name]
            self.assertEqual(sorted([*k, v] for k, v in evaluation.findings(rep).items()), sorted(exp["findings"]))
            self.assertEqual(sorted([*k, v] for k, v in evaluation.unknowns(rep).items()), sorted(exp["unknown"]))
            self.assertEqual([[i["key"], i["severity"], i["members"]] for i in rep["incidents"]], exp["incidents"])
        clean = ok(V.load("clean"))["fleet"]
        for key in ("state_counts", "coverage_counts", "freshness_counts"):
            self.assertEqual(clean[key], ORACLE["clean"][key])
        self.assertEqual(clean["score"], ORACLE["clean"]["fleet_score"])
        sparse = ok(V.load("sparse"))
        self.assertEqual(sparse["fleet"]["freshness_counts"], ORACLE["sparse"]["freshness_counts"])
        cov = {a["id"]: [a["coverage"]["state"], a["coverage"]["evaluated"], a["coverage"]["applicable"]]
               for a in sparse["assets"]}
        self.assertEqual(cov, ORACLE["sparse"]["coverage"])

    def test_literal_operands(self):
        rep = ok(V.load("mixed"))
        for key, ops in ORACLE["mixed"]["operands"].items():
            aid, rule = key.split("/")
            self.assertEqual(result(rep, rule, aid)["operands"], ops, key)

    def test_metrics(self):
        rep = ok(V.load("mixed"))
        exp = {(a, r): s for a, r, s in ORACLE["mixed"]["findings"]}
        self.assertEqual(evaluation.metrics(exp, evaluation.findings(rep)), ORACLE["mixed"]["metrics"])

    def test_metric_zero_denominators_and_unknown_miss(self):
        self.assertEqual(evaluation.metrics({}, {}),
                         {"tp": 0, "fp": 0, "fn": 0, "precision": None, "recall": None, "severity_mismatch": 0})
        m = evaluation.metrics({("A001", "H03"): "HIGH"}, {})
        self.assertEqual((m["fn"], m["recall"], m["precision"]), (1, [0, 1], None))
        m = evaluation.metrics({("A001", "H03"): "HIGH"}, {("A001", "H03"): "MEDIUM", ("A002", "H08"): "LOW"})
        self.assertEqual(m, {"tp": 1, "fp": 1, "fn": 0, "precision": [1, 2], "recall": [1, 1],
                             "severity_mismatch": 1})
        # An UNKNOWN on a seeded positive is a miss.
        rep = ok(V.single(online=None))
        self.assertEqual(evaluation.metrics({("A001", "H03"): "HIGH"}, evaluation.findings(rep))["fn"], 1)


def wide_document(n_samples):
    """Legal wide-value scenario: recorders, every field at its widest legal value, 10-digit times."""
    as_of = 1000000000
    n_assets = (n_samples + 63) // 64
    assets = [V.asset("A%03d" % i, "G%02d" % (i % 100), "recorder", 100, 1000000000) for i in range(n_assets)]
    samples = []
    for k in range(n_samples):
        samples.append(V.sample("A%03d" % (k // 64), t=as_of - (k % 64) * 1000, kind="recorder", online=False,
                                storage_used_mib=1000000000, storage_total_mib=1000000000,
                                media_error_count=1000000, recording_expected_s=3600, recording_observed_s=3600,
                                retention_target_s=10000000, retention_observed_s=10000000,
                                clock_offset_s=-86400, certificate_remaining_s=-10000000, firmware=100))
    return V.doc(assets, samples, as_of=as_of)


class T25Bounds(unittest.TestCase):
    MAX_WIDE = 3152

    def test_largest_feasible_wide_fixture(self):
        fit = V.dump(wide_document(self.MAX_WIDE))
        over = V.dump(wide_document(self.MAX_WIDE + 1))
        self.assertLessEqual(len(fit), strictjson.MAX_BYTES)
        self.assertGreater(len(over), strictjson.MAX_BYTES)
        code, rep, out = analyze(fit)
        self.assertEqual(code, 0)
        self.assertEqual(len(rep["assets"]), 50)
        self.assertEqual(err(over), ("INPUT_TOO_LARGE", []))

    def test_maximum_output(self):
        # 128 fresh recorders with two samples each: all 1536 results carry evidence and operands.
        as_of = 1000000000
        assets, samples = [], []
        for i in range(128):
            aid = "A%03d" % i
            assets.append(V.asset(aid, "G%02d" % (i % 100), "recorder", 100, 1000000000))
            for t, used in ((as_of - 3600, 1), (as_of, 1000000000)):
                samples.append(V.sample(aid, t=t, kind="recorder", storage_used_mib=used,
                                        storage_total_mib=1000000000, media_error_count=999999 if t < as_of else 1000000,
                                        recording_expected_s=3600, recording_observed_s=0,
                                        retention_target_s=10000000, retention_observed_s=0,
                                        clock_offset_s=-86400, certificate_remaining_s=-10000000, firmware=1 + i % 99))
        code, rep, out = analyze(V.doc(assets, samples, as_of=as_of))
        self.assertEqual(code, 0)
        self.assertEqual(sum(len(a["results"]) for a in rep["assets"]), 1536)
        self.assertLessEqual(len(out), report.MAX_OUTPUT)
        widest = max(len(report.dumps(r)) - 1 for a in rep["assets"] for r in a["results"])
        self.assertLessEqual(widest, 1024)
        self.assertLessEqual(sum(len(c["members"]) for c in rep["cohorts"]), 128)
        self.assertLessEqual(len(rep["incidents"]), 768)

    def test_analytical_result_bound(self):
        # Over-approximation: every key a rule can emit, every integer wider than any legal value,
        # the longest enums and every contract field name in the evidence list.
        operand_keys = {
            "H01": ["age_s"], "H02": [], "H03": ["used_mib", "total_mib"],
            "H04": ["used_mib", "previous_used_mib", "total_mib", "previous_total_mib", "elapsed_s", "delta_mib",
                    "remaining_mib", "horizon_numerator", "horizon_denominator"],
            "H05": ["count", "previous_count", "elapsed_s", "delta"], "H06": ["observed_s", "expected_s"],
            "H07": ["observed_s", "target_s"], "H08": ["offset_s", "absolute_s"], "H09": ["remaining_s"],
            "H10": ["expected", "observed"], "H11": ["eligible_count", "distinct_count"],
            "H12": ["lifecycle_end", "as_of", "remaining_s"],
        }
        wide = -10 ** 14
        fields = sorted(set(contract.SAMPLE_FIELDS) | {"as_of", "firmware_expected", "lifecycle_end"})
        for rule in rules.RULE_IDS:
            r = {"rule_id": rule, "state": "NOT_APPLICABLE", "severity": "MEDIUM", "reason": "INTERVAL_OUT_OF_RANGE",
                 "evidence": {"sample": ["A999", wide], "previous_sample": ["A999", wide], "fields": fields,
                              "cohort_key": ["G99", "controller"]},
                 "operands": dict.fromkeys(operand_keys[rule], wide),
                 "thresholds": dict.fromkeys(rules.THRESHOLDS[rule], wide)}
            self.assertLessEqual(len(report.dumps(r)) - 1, 1024, rule)

    def test_output_limit_exit_3(self):
        data = V.dump(V.load("mixed"))
        code, out = report.analyze(data, output_limit=1000)
        self.assertEqual(code, 3)
        self.assertEqual(out, b'{"analyzer_version":"%s","schema_version":"1.0","status":"OUTPUT_LIMIT"}\n'
                         % __version__.encode())
        full = report.analyze(data)[1]
        self.assertEqual(report.analyze(data, output_limit=len(full))[0], 0)
        self.assertEqual(report.analyze(data, output_limit=len(full) - 1)[0], 3)
        stdout = io.BytesIO()
        rc = cli.main([], stdin=io.BytesIO(data), stdout=stdout, stderr=io.BytesIO(),
                      analyzer=functools.partial(report.analyze, output_limit=1000))
        self.assertEqual((rc, stdout.getvalue()), (3, out))

    def test_pathological_inputs_bounded(self):
        t0 = time.monotonic()
        many_keys = b"{" + b",".join(b'"k%d":0' % i for i in range(90000)) + b"}"
        self.assertEqual(err(many_keys), ("UNKNOWN_FIELD", []))
        long_string = b'{"schema_version":"' + b"x" * 1000000 + b'"}'
        self.assertEqual(err(long_string), ("MISSING_FIELD", ["as_of"]))
        wide_array = b"[" + b"0," * 500000 + b"0]"
        self.assertEqual(err(wide_array), ("INVALID_TYPE", []))
        self.assertLess(time.monotonic() - t0, 10)


FORBIDDEN_IMPORTS = {"socket", "subprocess", "http", "urllib", "ftplib", "smtplib", "ssl", "asyncio",
                     "multiprocessing", "ctypes", "shutil", "tempfile", "pickle", "importlib"}


class T26NoEffects(unittest.TestCase):
    def test_guarded_runs(self):
        cases = [V.dump(V.load(n)) for n in ("clean", "mixed", "sparse")]
        cases += [b"\xef\xbb\xbf{}", b"[" * 100, b'{"x":1}']
        with tempfile.TemporaryDirectory() as tmp:
            before = sorted(os.listdir(tmp))
            cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with NoEffects() as g:
                    for data in cases:
                        report.analyze(data)
                        cli.main([], stdin=io.BytesIO(data), stdout=io.BytesIO(), stderr=io.BytesIO())
            finally:
                os.chdir(cwd)
            self.assertEqual((g.socket_attempts, g.subprocess_attempts, g.write_attempts), (0, 0, 0))
            self.assertEqual(sorted(os.listdir(tmp)), before)

    def test_guard_is_live(self):
        import socket as s
        with NoEffects() as g:
            with self.assertRaises(GuardViolation):
                s.socket()
            with self.assertRaises(GuardViolation):
                subprocess.Popen(["true"])
            with self.assertRaises(GuardViolation):
                open(os.devnull, "w")
        self.assertEqual((g.socket_attempts, g.subprocess_attempts, g.write_attempts), (1, 1, 1))

    def test_imports(self):
        found = set()
        for path in sorted((ROOT / "fleethealth").glob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    found |= {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    found.add(node.module.split(".")[0])
                elif isinstance(node, ast.Call) and getattr(node.func, "id", "") in ("eval", "exec", "__import__"):
                    found.add(node.func.id)
        self.assertEqual(found & FORBIDDEN_IMPORTS, set())
        self.assertLessEqual(found, {"hashlib", "json", "re", "sys"})

    def test_closed_output_strings(self):
        allowed = set(rules.RULE_IDS) | set(rules.STATES) | set(rules.SEVERITIES) | set(rules.REASONS)
        allowed |= set(rules.ALL_KINDS) | set(rules.FAMILY.values()) | set(contract.ROOT_FIELDS)
        allowed |= set(contract.ASSET_FIELDS) | set(contract.SAMPLE_FIELDS) | set(contract.ERROR_CODES)
        allowed |= {"OK", "INVALID_INPUT", "INTERNAL_ERROR", "OUTPUT_LIMIT", "1.0", __version__}
        allowed |= {"UNKNOWN", "PARTIAL", "COMPLETE", "FRESH", "STALE", "MISSING"}

        def strings(obj, out):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    out.append(("key", k))
                    strings(v, out)
            elif isinstance(obj, list):
                for v in obj:
                    strings(v, out)
            elif isinstance(obj, str):
                out.append(("value", obj))
            return out

        keys = set()
        for t in rules.THRESHOLDS.values():
            keys |= set(t)
        keys |= {"age_s", "used_mib", "total_mib", "previous_used_mib", "previous_total_mib", "elapsed_s",
                 "delta_mib", "remaining_mib", "horizon_numerator", "horizon_denominator", "count",
                 "previous_count", "delta", "observed_s", "expected_s", "target_s", "offset_s", "absolute_s",
                 "remaining_s", "expected", "observed", "eligible_count", "distinct_count", "lifecycle_end",
                 "as_of", "schema_version", "analyzer_version", "status", "input_sha256", "assets", "cohorts",
                 "incidents", "fleet", "id", "group", "kind", "results", "score", "coverage", "evaluated",
                 "applicable", "state", "rule_id", "severity", "reason", "evidence", "sample", "previous_sample",
                 "fields", "cohort_key", "operands", "thresholds", "key", "members", "ordinals", "family", "rules",
                 "state_counts", "severity_counts", "coverage_counts", "freshness_counts", "score_numerator",
                 "score_denominator", "code", "path"}
        keys |= allowed
        for name in ("clean", "mixed", "sparse"):
            rep = ok(V.load(name))
            ids = {a["id"] for a in rep["assets"]} | {a["group"] for a in rep["assets"]}
            for kind, s in strings(rep, []):
                if kind == "key":
                    self.assertIn(s, keys)
                elif s == rep["input_sha256"]:
                    self.assertRegex(s, r"\A[0-9a-f]{64}\Z")
                else:
                    self.assertIn(s, allowed | ids, s)


def run_cli(data, timeout=60):
    """Run the module in a child interpreter with a minimal environment and an empty working directory."""
    env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT)}
    with tempfile.TemporaryDirectory() as tmp:
        return subprocess.run([sys.executable, "-m", "fleethealth"], input=data, capture_output=True, cwd=tmp,
                              env=env, timeout=timeout, check=False)


class T27Determinism(unittest.TestCase):
    def setUp(self):
        self.data = V.dump(V.load("mixed"))

    def test_parallel_threads(self):
        outs = [None] * 8

        def work(i):
            outs[i] = report.analyze(self.data)[1]

        threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(set(outs)), 1)

    def test_parallel_processes_and_interrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            pkg = Path(tmp) / "run"
            pkg.mkdir()
            env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT)}
            procs = [subprocess.Popen([sys.executable, "-m", "fleethealth"], stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(pkg), env=env)
                     for _ in range(4)]
            results = [p.communicate(self.data, timeout=60) for p in procs]
            self.assertEqual(len({r[0] for r in results}), 1)
            self.assertEqual([p.returncode for p in procs], [0, 0, 0, 0])
            self.assertEqual(results[0][0], report.analyze(self.data)[1])
            # Interrupt a run that is waiting on stdin, then rerun: no state left, identical output.
            p = subprocess.Popen([sys.executable, "-m", "fleethealth"], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(pkg), env=env)
            p.stdin.write(self.data[:1000])
            p.stdin.flush()
            time.sleep(0.2)
            p.send_signal(signal.SIGINT)
            p.communicate(timeout=60)
            self.assertEqual(os.listdir(pkg), [])
            again = subprocess.run([sys.executable, "-m", "fleethealth"], input=self.data, capture_output=True,
                                   cwd=str(pkg), env=env, timeout=60, check=False)
            self.assertEqual((again.returncode, again.stdout), (0, results[0][0]))
            self.assertEqual(os.listdir(pkg), [])

    def test_semantic_digest_vector(self):
        vec = json.loads((ROOT / "contracts" / "digest-vector.json").read_text(encoding="utf-8"))
        example = (ROOT / "contracts" / "input.example.json").read_bytes()
        _, _, by_asset, canon = contract.validate(strictjson.parse(example))
        self.assertEqual(contract.canonical_bytes(canon).decode("ascii"), vec["canonical"])
        self.assertEqual(contract.semantic_digest(canon), vec["sha256"])
        code, out = report.analyze(example)
        self.assertEqual(code, 0)
        self.assertEqual(out, (ROOT / "contracts" / "report.example.json").read_bytes())
        self.assertEqual(json.loads(out)["input_sha256"], vec["sha256"])


class T28ErrorOutput(unittest.TestCase):
    def test_no_raw_content(self):
        s = SENTINEL
        cases = [
            b'{"' + s.encode() + b'":1}',
            V.dump(V.single()).replace(b'"kind":"recorder"', b'"kind":"' + s.encode() + b'"'),
            V.dump(V.single()).replace(b'"id":"A001"', b'"id":"' + s.encode() + b'"'),
            b'{"schema_version":"' + s.encode() + b'"}',
            b"[" + s.encode(),
            s.encode() + b"\xff",
        ]
        for data in cases:
            out, errb = io.BytesIO(), io.BytesIO()
            rc = cli.main([], stdin=io.BytesIO(data), stdout=out, stderr=errb)
            self.assertEqual(rc, 2)
            self.assertNotIn(s.encode(), out.getvalue())
            self.assertEqual(errb.getvalue(), b"")
            self.assertEqual(sorted(json.loads(out.getvalue())), ENV_KEYS)

    def test_internal_error_envelope(self):
        def boom(_):
            raise RuntimeError(SENTINEL)
        out, errb = io.BytesIO(), io.BytesIO()
        rc = cli.main([], stdin=io.BytesIO(b"{}"), stdout=out, stderr=errb, analyzer=boom)
        self.assertEqual(rc, 1)
        self.assertEqual(out.getvalue(), b'{"analyzer_version":"%s","schema_version":"1.0","status":"INTERNAL_ERROR"}\n'
                         % __version__.encode())
        self.assertEqual(errb.getvalue(), b"")

    def test_usage(self):
        out, errb = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main(["--help"], stdin=io.BytesIO(b""), stdout=out, stderr=errb), 64)
        self.assertEqual(out.getvalue(), b"")
        self.assertEqual(errb.getvalue(), cli.USAGE)

    def test_input_read_failure_gives_constant_envelope(self):
        # Review F-01: an OSError while reading stdin must not escape as a traceback.
        class FailingReader:
            def read(self, n=-1):
                raise OSError(SENTINEL)
        out, errb = io.BytesIO(), io.BytesIO()
        rc = cli.main([], stdin=FailingReader(), stdout=out, stderr=errb)
        self.assertEqual(rc, 1)
        self.assertEqual(out.getvalue(), b'{"analyzer_version":"%s","schema_version":"1.0","status":"INTERNAL_ERROR"}\n'
                         % __version__.encode())
        self.assertEqual(errb.getvalue(), b"")

    def test_output_write_failure_returns_1_without_traceback(self):
        # Delivery cannot be promised when stdout itself fails: exit 1, nothing on stderr.
        class FailingWriter:
            def write(self, data):
                raise OSError(SENTINEL)

            def flush(self):
                pass
        errb = io.BytesIO()
        rc = cli.main([], stdin=io.BytesIO(V.dump(V.single())), stdout=FailingWriter(), stderr=errb)
        self.assertEqual(rc, 1)
        self.assertEqual(errb.getvalue(), b"")

    def test_subprocess_error_has_no_traceback(self):
        r = run_cli(b"\xef\xbb\xbf" + SENTINEL.encode())
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stderr, b"")
        self.assertNotIn(SENTINEL.encode(), r.stdout)

    # Review F-03: the three tests below run the real entry point in a child process, with real
    # file descriptors instead of injected streams.

    def _spawn(self, tmp, **kw):
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT)}
        return subprocess.Popen([sys.executable, "-B", "-m", "fleethealth"], cwd=tmp, env=env, **kw)

    @unittest.skipUnless(os.name == "posix", "needs POSIX file descriptors")
    def test_process_with_closed_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._spawn(tmp, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=lambda: os.close(0))
            out, errb = p.communicate(timeout=60)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(out, b'{"analyzer_version":"%s","schema_version":"1.0","status":"INTERNAL_ERROR"}\n'
                         % __version__.encode())
        self.assertEqual(errb, b"")

    @unittest.skipUnless(os.name == "posix", "needs POSIX file descriptors")
    def test_process_with_closed_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = self._spawn(tmp, stdin=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=lambda: os.close(1))
            _, errb = p.communicate(V.dump(V.single()), timeout=60)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(errb, b"")

    @unittest.skipUnless(os.name == "posix", "needs POSIX pipes")
    def test_process_with_broken_stdout_pipe(self):
        for data in (b"{}", V.dump(V.load("mixed"))):
            read_end, write_end = os.pipe()
            os.close(read_end)
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    p = self._spawn(tmp, stdin=subprocess.PIPE, stdout=write_end, stderr=subprocess.PIPE)
                    _, errb = p.communicate(data, timeout=60)
            finally:
                os.close(write_end)
            self.assertEqual(p.returncode, 1)
            self.assertEqual(errb, b"")

    def test_usage_with_unavailable_stderr(self):
        class Broken:
            def write(self, data):
                raise OSError(SENTINEL)
        out = io.BytesIO()
        self.assertEqual(cli.main(["x"], stdin=io.BytesIO(b""), stdout=out, stderr=Broken()), 64)
        self.assertEqual(out.getvalue(), b"")

    def test_short_writes_are_completed(self):
        # An unbuffered stream may accept only part of the data per call.
        class Short:
            def __init__(self):
                self.data = b""

            def write(self, view):
                chunk = bytes(view[:7])
                self.data += chunk
                return len(chunk)

            def flush(self):
                pass
        s = Short()
        data = V.dump(V.single())
        self.assertEqual(cli.main([], stdin=io.BytesIO(data), stdout=s, stderr=io.BytesIO()), 0)
        self.assertEqual(s.data, report.analyze(data)[1])

    def test_invalid_write_counts_fail_at_once(self):
        # Review F-04: a writer that reports no progress, or an impossible count, must not be retried.
        class Once:
            def __init__(self, result):
                self.result, self.calls = result, 0

            def write(self, view):
                self.calls += 1
                if self.calls > 1:
                    raise AssertionError("retried after an invalid count")
                return self.result(len(view)) if callable(self.result) else self.result

            def flush(self):
                pass
        data = V.dump(V.single())
        for result in (0, -1, None, True, 1.0, "1", lambda n: n + 1):
            w, errb = Once(result), io.BytesIO()
            self.assertEqual(cli.main([], stdin=io.BytesIO(data), stdout=w, stderr=errb), 1, result)
            self.assertEqual((w.calls, errb.getvalue()), (1, b""), result)
            w, out = Once(result), io.BytesIO()
            self.assertEqual(cli.main(["x"], stdin=io.BytesIO(b""), stdout=out, stderr=w), 64, result)
            self.assertEqual((w.calls, out.getvalue()), (1, b""), result)

    def test_zero_progress_in_child_process_is_bounded(self):
        # The same case in a child that is killed if it does not finish.
        code = ("import io,sys\nfrom fleethealth import cli\n"
                "class Zero:\n    def write(self, d):\n        return 0\n    def flush(self):\n        pass\n"
                "sys.exit(cli.main([], stdin=io.BytesIO(b'{}'), stdout=Zero(), stderr=io.BytesIO()))\n")
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": str(ROOT)}
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.Popen([sys.executable, "-B", "-c", code], cwd=tmp, env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE)
            try:
                out, errb = p.communicate(timeout=20)
            except subprocess.TimeoutExpired:
                p.kill()
                p.communicate()
                self.fail("zero-progress writer was retried without bound")
        self.assertEqual((p.returncode, out, errb), (1, b"", b""))

    def test_non_bytes_read_is_internal_error(self):
        # A reader that returns None (no data available) or text is a transport fault, not bad input.
        class Odd:
            def __init__(self, value):
                self.value = value

            def read(self, n=-1):
                return self.value
        for value in (None, "{}", 5):
            out = io.BytesIO()
            self.assertEqual(cli.main([], stdin=Odd(value), stdout=out, stderr=io.BytesIO()), 1)
            self.assertEqual(json.loads(out.getvalue())["status"], "INTERNAL_ERROR")


class T29Demo(unittest.TestCase):
    def test_demo_reproducible(self):
        with tempfile.TemporaryDirectory() as tmp:
            outs = []
            for n in (1, 2):
                d = Path(tmp) / ("run%d" % n)
                r = subprocess.run([sys.executable, "-I", str(ROOT / "demo" / "run_demos.py"), str(d)],
                                   capture_output=True, timeout=300, check=False)
                self.assertEqual(r.returncode, 0, r.stderr[-2000:])
                outs.append({p: (d / p).read_bytes() for p in ("results.json", "summary.md")})
            self.assertEqual(outs[0], outs[1])
            for p in ("results.json", "summary.md"):
                self.assertEqual(outs[0][p], (ROOT / "demo" / "results" / p).read_bytes(), p)

    def _demo_module(self):
        sys.path.insert(0, str(ROOT / "demo"))
        import run_demos
        return run_demos

    def _canned(self):
        return json.loads((ROOT / "demo" / "results" / "results.json").read_text(encoding="utf-8"))

    def test_partial_write_is_removed(self):
        # Review F-02: a failure after the exclusive open must not leave a partial file behind.
        run_demos = self._demo_module()
        real_fdopen = os.fdopen
        opened = []

        def fdopen(fd, *a, **k):
            f = real_fdopen(fd, *a, **k)
            opened.append(fd)
            if len(opened) < 2:
                return f

            class Partial:
                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    f.close()
                    return False

                def write(self, text):
                    f.write(text[:10])
                    f.flush()
                    raise OSError("SYNTHETIC_WRITE_FAILURE")
            return Partial()

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out"
            with mock.patch.object(run_demos, "run", self._canned), mock.patch.object(os, "fdopen", fdopen):
                with self.assertRaises(OSError):
                    run_demos.main(["run_demos.py", str(target)])
            self.assertEqual(len(opened), 2)
            self.assertEqual(sorted(os.listdir(target)), [])

    def test_preexisting_target_is_never_removed(self):
        # A file that appears after the empty-directory check belongs to someone else: keep it.
        run_demos = self._demo_module()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out"

            def racing_run():
                (target / "summary.md").write_bytes(b"competitor")
                return self._canned()
            with mock.patch.object(run_demos, "run", racing_run):
                with self.assertRaises(FileExistsError):
                    run_demos.main(["run_demos.py", str(target)])
            self.assertEqual(sorted(os.listdir(target)), ["summary.md"])
            self.assertEqual((target / "summary.md").read_bytes(), b"competitor")

    def test_summary_parity(self):
        sys.path.insert(0, str(ROOT / "demo"))
        import run_demos
        data = json.loads((ROOT / "demo" / "results" / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(run_demos.summary(data), (ROOT / "demo" / "results" / "summary.md").read_text(encoding="utf-8"))
        kinds = [c["kind"] for c in data["checks"]]
        self.assertEqual(data["totals"], {"PASS": kinds.count("PASS"), "LIMITATION": kinds.count("LIMITATION"),
                                          "FINDING": 0, "FAIL": 0})


class T30Scanners(unittest.TestCase):
    def test_privacy_scan_self_test(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tests" / "privacy_scan.py"), "--self-test"],
                           capture_output=True, timeout=120, check=False)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])

    def test_credential_gate_self_test(self):
        if importlib.util.find_spec("detect_secrets") is None:
            self.skipTest("detect-secrets is not installed for this interpreter; CI runs this gate separately")
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tests" / "credential_gate.py"), "--self-test"],
                           capture_output=True, timeout=300, check=False)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])


if __name__ == "__main__":
    unittest.main()
