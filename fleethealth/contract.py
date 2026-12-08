"""Input contract 1.0: validation, duplicate collapse and the semantic input digest.

Validation runs in a fixed order, so the first error reported for a given input never depends on
dictionary or set ordering:

1. bytes and syntax (strictjson): INPUT_TOO_LARGE, BOM_NOT_ALLOWED, INVALID_UTF8, then INVALID_JSON,
   DUPLICATE_KEY, DEPTH_LIMIT or NONFINITE_NUMBER in the order the parser meets them (empty path);
2. shape, starting at the root. In every object, unknown keys are checked first, then missing fields
   in contract field order, then each field's type, range and token in contract field order. The
   assets array is checked whole (count, then each asset in index order) before the samples array
   (count, then each sample);
3. DUPLICATE_ASSET, in asset index order;
4. per sample, in index order: UNKNOWN_ASSET, SAMPLE_IN_FUTURE, SAMPLE_TOO_OLD, FIELD_NOT_APPLICABLE
   (contract field order), UNPAIRED_FIELDS (storage, recording, retention), USED_EXCEEDS_TOTAL,
   OBSERVED_EXCEEDS_EXPECTED;
5. CONFLICTING_DUPLICATE, at the first later sample that repeats an (asset_id, t) with other values;
6. TOO_MANY_SAMPLE_TIMES, after collapse, at the first sample that brings an asset past 64 times.

Paths hold only contract field names and zero-based indices. An unknown key stops the path at the
object that contains it, so a rejected key name is never echoed.
"""
import hashlib
import json
import re

from .strictjson import BIG, FLOAT

SCHEMA_VERSION = "1.0"
MAX_ASSETS = 128
MAX_SAMPLES = 4096
MAX_TIMES_PER_ASSET = 64
WINDOW_S = 86400
CLOCK_MAX = 10 ** 9

KINDS = ("camera", "controller", "reader", "recorder", "server")
STORAGE_KINDS = ("recorder", "server")
RECORDING_KINDS = ("camera", "recorder")
RETENTION_KINDS = ("recorder",)

ROOT_FIELDS = ("schema_version", "as_of", "assets", "samples")
ASSET_FIELDS = ("id", "group", "kind", "firmware_expected", "lifecycle_end")
SAMPLE_FIELDS = (
    "asset_id", "t", "online", "storage_used_mib", "storage_total_mib", "media_error_count",
    "recording_expected_s", "recording_observed_s", "retention_target_s", "retention_observed_s",
    "clock_offset_s", "certificate_remaining_s", "firmware",
)

# (lowest, highest) for each nullable integer sample field.
SAMPLE_RANGES = {
    "storage_used_mib": (0, CLOCK_MAX),
    "storage_total_mib": (1, CLOCK_MAX),
    "media_error_count": (0, 10 ** 6),
    "recording_expected_s": (1, 3600),
    "recording_observed_s": (0, 3600),
    "retention_target_s": (1, 10 ** 7),
    "retention_observed_s": (0, 10 ** 7),
    "clock_offset_s": (-86400, 86400),
    "certificate_remaining_s": (-10 ** 7, 10 ** 7),
    "firmware": (1, 100),
}
APPLICABLE_KINDS = {
    "storage_used_mib": STORAGE_KINDS,
    "storage_total_mib": STORAGE_KINDS,
    "media_error_count": STORAGE_KINDS,
    "recording_expected_s": RECORDING_KINDS,
    "recording_observed_s": RECORDING_KINDS,
    "retention_target_s": RETENTION_KINDS,
    "retention_observed_s": RETENTION_KINDS,
}
PAIRS = (
    ("storage_used_mib", "storage_total_mib"),
    ("recording_expected_s", "recording_observed_s"),
    ("retention_target_s", "retention_observed_s"),
)

ASSET_ID = re.compile(r"A[0-9]{3}\Z")
GROUP_ID = re.compile(r"G[0-9]{2}\Z")

ERROR_CODES = (
    "INPUT_TOO_LARGE", "INVALID_UTF8", "BOM_NOT_ALLOWED", "INVALID_JSON", "DUPLICATE_KEY", "DEPTH_LIMIT",
    "NONFINITE_NUMBER", "INVALID_TYPE", "INTEGER_RANGE", "INVALID_TOKEN", "INVALID_SCHEMA_VERSION",
    "MISSING_FIELD", "UNKNOWN_FIELD", "COUNT_LIMIT", "DUPLICATE_ASSET", "UNKNOWN_ASSET", "SAMPLE_TOO_OLD",
    "SAMPLE_IN_FUTURE", "CONFLICTING_DUPLICATE", "TOO_MANY_SAMPLE_TIMES", "FIELD_NOT_APPLICABLE",
    "UNPAIRED_FIELDS", "USED_EXCEEDS_TOTAL", "OBSERVED_EXCEEDS_EXPECTED",
)


class InvalidInput(Exception):
    """Carries a static code and a structural path; never any input text."""

    def __init__(self, code, path=()):
        super().__init__(code)
        assert code in ERROR_CODES
        self.code = code
        self.path = list(path)


def _is_int(v):
    return type(v) is int


def _int(value, lo, hi, path, nullable=False):
    if value is None and nullable:
        return
    if value is FLOAT or value is None or isinstance(value, (bool, str, list, dict)):
        raise InvalidInput("INVALID_TYPE", path)
    if value is BIG or not (lo <= value <= hi):
        raise InvalidInput("INTEGER_RANGE", path)


def _token(value, pattern, path):
    if type(value) is not str:
        raise InvalidInput("INVALID_TYPE", path)
    if not value.isascii() or not pattern.match(value):
        raise InvalidInput("INVALID_TOKEN", path)


def _object(value, fields, path):
    if type(value) is not dict:
        raise InvalidInput("INVALID_TYPE", path)
    for key in value:
        if key not in fields:
            raise InvalidInput("UNKNOWN_FIELD", path)
    for key in fields:
        if key not in value:
            raise InvalidInput("MISSING_FIELD", path + [key])


def _shape_asset(a, path):
    _object(a, ASSET_FIELDS, path)
    _token(a["id"], ASSET_ID, path + ["id"])
    _token(a["group"], GROUP_ID, path + ["group"])
    kind = a["kind"]
    if type(kind) is not str:
        raise InvalidInput("INVALID_TYPE", path + ["kind"])
    if kind not in KINDS:
        raise InvalidInput("INVALID_TOKEN", path + ["kind"])
    _int(a["firmware_expected"], 1, 100, path + ["firmware_expected"], nullable=True)
    _int(a["lifecycle_end"], 0, CLOCK_MAX, path + ["lifecycle_end"], nullable=True)


def _shape_sample(s, path):
    _object(s, SAMPLE_FIELDS, path)
    _token(s["asset_id"], ASSET_ID, path + ["asset_id"])
    _int(s["t"], 0, CLOCK_MAX, path + ["t"])
    if s["online"] is not None and type(s["online"]) is not bool:
        raise InvalidInput("INVALID_TYPE", path + ["online"])
    for key in SAMPLE_FIELDS[3:]:
        lo, hi = SAMPLE_RANGES[key]
        _int(s[key], lo, hi, path + [key], nullable=True)


def validate(doc):
    """Validate a parsed document. Returns (as_of, assets, samples_by_asset, canonical)."""
    _object(doc, ROOT_FIELDS, [])
    version = doc["schema_version"]
    if type(version) is not str:
        raise InvalidInput("INVALID_TYPE", ["schema_version"])
    if version != SCHEMA_VERSION:
        raise InvalidInput("INVALID_SCHEMA_VERSION", ["schema_version"])
    _int(doc["as_of"], 0, CLOCK_MAX, ["as_of"])
    as_of = doc["as_of"]

    assets = doc["assets"]
    if type(assets) is not list:
        raise InvalidInput("INVALID_TYPE", ["assets"])
    if not 1 <= len(assets) <= MAX_ASSETS:
        raise InvalidInput("COUNT_LIMIT", ["assets"])
    for i, a in enumerate(assets):
        _shape_asset(a, ["assets", i])

    samples = doc["samples"]
    if type(samples) is not list:
        raise InvalidInput("INVALID_TYPE", ["samples"])
    if len(samples) > MAX_SAMPLES:
        raise InvalidInput("COUNT_LIMIT", ["samples"])
    for i, s in enumerate(samples):
        _shape_sample(s, ["samples", i])

    kinds = {}
    for i, a in enumerate(assets):
        if a["id"] in kinds:
            raise InvalidInput("DUPLICATE_ASSET", ["assets", i, "id"])
        kinds[a["id"]] = a["kind"]

    oldest = max(0, as_of - WINDOW_S)
    for i, s in enumerate(samples):
        path = ["samples", i]
        kind = kinds.get(s["asset_id"])
        if kind is None:
            raise InvalidInput("UNKNOWN_ASSET", path + ["asset_id"])
        if s["t"] > as_of:
            raise InvalidInput("SAMPLE_IN_FUTURE", path + ["t"])
        if s["t"] < oldest:
            raise InvalidInput("SAMPLE_TOO_OLD", path + ["t"])
        for key in SAMPLE_FIELDS:
            allowed = APPLICABLE_KINDS.get(key)
            if allowed is not None and kind not in allowed and s[key] is not None:
                raise InvalidInput("FIELD_NOT_APPLICABLE", path + [key])
        for first, second in PAIRS:
            if (s[first] is None) != (s[second] is None):
                raise InvalidInput("UNPAIRED_FIELDS", path + [first])
        if s["storage_used_mib"] is not None and s["storage_used_mib"] > s["storage_total_mib"]:
            raise InvalidInput("USED_EXCEEDS_TOTAL", path + ["storage_used_mib"])
        if s["recording_observed_s"] is not None and s["recording_observed_s"] > s["recording_expected_s"]:
            raise InvalidInput("OBSERVED_EXCEEDS_EXPECTED", path + ["recording_observed_s"])

    seen = {}
    for i, s in enumerate(samples):
        key = (s["asset_id"], s["t"])
        prior = seen.get(key)
        if prior is None:
            seen[key] = s
        elif any(type(prior[f]) is not type(s[f]) or prior[f] != s[f] for f in SAMPLE_FIELDS):
            raise InvalidInput("CONFLICTING_DUPLICATE", ["samples", i])

    times = {}
    counted = set()
    for i, s in enumerate(samples):
        key = (s["asset_id"], s["t"])
        if key in counted:
            continue
        counted.add(key)
        times[s["asset_id"]] = times.get(s["asset_id"], 0) + 1
        if times[s["asset_id"]] > MAX_TIMES_PER_ASSET:
            raise InvalidInput("TOO_MANY_SAMPLE_TIMES", ["samples", i])

    clean_assets = sorted(({k: a[k] for k in ASSET_FIELDS} for a in assets), key=lambda a: a["id"])
    unique = sorted(({k: s[k] for k in SAMPLE_FIELDS} for s in seen.values()),
                    key=lambda s: (s["asset_id"], s["t"]))
    by_asset = {a["id"]: [] for a in clean_assets}
    for s in unique:
        by_asset[s["asset_id"]].append(s)
    canonical = {"as_of": as_of, "assets": clean_assets, "samples": unique, "schema_version": SCHEMA_VERSION}
    return as_of, clean_assets, by_asset, canonical


def canonical_bytes(canonical):
    """Sorted keys, compact separators, ASCII, no trailing newline."""
    return json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def semantic_digest(canonical):
    return hashlib.sha256(canonical_bytes(canonical)).hexdigest()
