"""Helpers that build synthetic documents for tests and demonstrations. Nothing here reads real data."""
import copy
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"

SAMPLE_KEYS = (
    "asset_id", "t", "online", "storage_used_mib", "storage_total_mib", "media_error_count",
    "recording_expected_s", "recording_observed_s", "retention_target_s", "retention_observed_s",
    "clock_offset_s", "certificate_remaining_s", "firmware",
)
STORAGE = ("recorder", "server")
RECORDING = ("camera", "recorder")


def load(name):
    return json.loads((FIXTURES / ("%s.json" % name)).read_text(encoding="utf-8"))


def dump(doc):
    return json.dumps(doc, separators=(",", ":")).encode("utf-8")


def asset(aid="A001", group="G01", kind="recorder", firmware_expected=5, lifecycle_end=None):
    return {"id": aid, "group": group, "kind": kind, "firmware_expected": firmware_expected,
            "lifecycle_end": lifecycle_end}


def sample(aid="A001", t=1000, kind="recorder", **over):
    """A healthy sample for the given kind; keyword arguments override single fields."""
    s = dict.fromkeys(SAMPLE_KEYS)
    s.update(asset_id=aid, t=t, online=True, clock_offset_s=0, certificate_remaining_s=5000000, firmware=5)
    if kind in STORAGE:
        s.update(storage_used_mib=100, storage_total_mib=1000, media_error_count=0)
    if kind in RECORDING:
        s.update(recording_expected_s=600, recording_observed_s=600)
    if kind == "recorder":
        s.update(retention_target_s=1000, retention_observed_s=1000)
    s.update(over)
    return s


def doc(assets, samples, as_of=1000):
    return {"schema_version": "1.0", "as_of": as_of, "assets": assets, "samples": samples}


def single(kind="recorder", as_of=1000, prev=None, **over):
    """One asset with one latest sample at as_of, plus an optional previous sample (dict of overrides)."""
    samples = []
    if prev is not None:
        p = dict(prev)
        t = p.pop("t", as_of - 600)
        samples.append(sample(t=t, kind=kind, **p))
    samples.append(sample(t=over.pop("t", as_of), kind=kind, **over))
    return doc([asset(kind=kind)], samples, as_of=as_of)


def mutate(d, fn):
    d = copy.deepcopy(d)
    fn(d)
    return d
