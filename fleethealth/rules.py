"""Rules H01-H12. Every comparison is exact integer arithmetic; nothing is rounded before a compare.

All constants are invented demonstration parameters. They are not recommendations and are not taken
from any real deployment, product or policy.
"""

FRESH_MAX_AGE_S = 300
RULE_IDS = tuple("H%02d" % i for i in range(1, 13))

THRESHOLDS = {
    "H01": {"max_age_s": FRESH_MAX_AGE_S},
    "H02": {},
    "H03": {"high_pct": 95, "medium_pct": 85},
    "H04": {"min_elapsed_s": 60, "max_elapsed_s": 3600, "high_s": 3600, "medium_s": 14400},
    "H05": {"min_elapsed_s": 60, "max_elapsed_s": 3600, "high_delta": 3, "medium_delta": 1},
    "H06": {"high_pct": 80, "medium_pct": 95},
    "H07": {"high_pct": 75, "medium_pct": 100},
    "H08": {"high_s": 120, "medium_s": 30},
    "H09": {"high_s": 0, "medium_s": 86400, "low_s": 604800},
    "H10": {},
    "H11": {"min_peers": 2},
    "H12": {"medium_s": 0, "low_s": 604800},
}

ALL_KINDS = ("camera", "controller", "reader", "recorder", "server")
APPLICABLE = {
    "H03": ("recorder", "server"),
    "H04": ("recorder", "server"),
    "H05": ("recorder", "server"),
    "H06": ("camera", "recorder"),
    "H07": ("recorder",),
}

FAMILY = {
    "H02": "AVAILABILITY",
    "H03": "STORAGE", "H04": "STORAGE", "H05": "STORAGE", "H07": "STORAGE",
    "H06": "RECORDING",
    "H08": "TIME",
    "H09": "LIFECYCLE", "H12": "LIFECYCLE",
    "H10": "FIRMWARE", "H11": "FIRMWARE",
}

STATES = ("CLEAR", "FINDING", "UNKNOWN", "NOT_APPLICABLE")
SEVERITIES = ("NONE", "LOW", "MEDIUM", "HIGH")
REASONS = (
    "KIND_NOT_APPLICABLE", "LIFECYCLE_NULL", "NO_SAMPLE", "STALE", "ONLINE_UNKNOWN", "OFFLINE",
    "NO_PREVIOUS_SAMPLE", "PREVIOUS_NOT_ONLINE", "INTERVAL_OUT_OF_RANGE", "FIELD_NULL", "CAPACITY_CHANGED",
    "COUNTER_DECREASED", "EXPECTED_NULL", "INSUFFICIENT_PEERS",
)

# Sample fields each rule reads after the freshness and online gates.
RULE_FIELDS = {
    "H03": ("storage_total_mib", "storage_used_mib"),
    "H04": ("storage_total_mib", "storage_used_mib"),
    "H05": ("media_error_count",),
    "H06": ("recording_expected_s", "recording_observed_s"),
    "H07": ("retention_observed_s", "retention_target_s"),
    "H08": ("clock_offset_s",),
    "H09": ("certificate_remaining_s",),
    "H10": ("firmware",),
    "H11": ("firmware",),
}


def _ref(sample):
    return None if sample is None else [sample["asset_id"], sample["t"]]


def _result(rule, state, severity, reason=None, sample=None, previous=None, fields=(), cohort_key=None,
            operands=None):
    return {
        "rule_id": rule,
        "state": state,
        "severity": severity,
        "reason": reason,
        "evidence": {
            "sample": _ref(sample),
            "previous_sample": _ref(previous),
            "fields": sorted(set(fields)),
            "cohort_key": cohort_key,
        },
        "operands": dict(operands or {}),
        "thresholds": dict(THRESHOLDS[rule]),
    }


def not_applicable(rule):
    """Exact form for a rule that does not apply to the asset kind (clarification C-1)."""
    return {
        "rule_id": rule, "state": "NOT_APPLICABLE", "severity": "NONE", "reason": "KIND_NOT_APPLICABLE",
        "evidence": {"sample": None, "previous_sample": None, "fields": [], "cohort_key": None},
        "operands": {}, "thresholds": {},
    }


def unknown(rule, reason, **kw):
    return _result(rule, "UNKNOWN", "NONE", reason, **kw)


def graded(rule, severity, **kw):
    return _result(rule, "CLEAR" if severity == "NONE" else "FINDING", severity, None, **kw)


def freshness(as_of, samples):
    """Return (latest_sample_or_None, FRESH|STALE|MISSING)."""
    if not samples:
        return None, "MISSING"
    latest = samples[-1]
    return latest, ("FRESH" if as_of - latest["t"] <= FRESH_MAX_AGE_S else "STALE")


def h01(as_of, latest, fresh_state):
    if latest is None:
        return unknown("H01", "NO_SAMPLE")
    kw = dict(sample=latest, fields=("as_of", "t"), operands={"age_s": as_of - latest["t"]})
    if fresh_state == "STALE":
        return unknown("H01", "STALE", **kw)
    return graded("H01", "NONE", **kw)


def h02(latest):
    kw = dict(sample=latest, fields=("as_of", "online", "t"))
    if latest["online"] is None:
        return unknown("H02", "ONLINE_UNKNOWN", **kw)
    return graded("H02", "HIGH" if latest["online"] is False else "NONE", **kw)


def h03(s, f):
    used, total = s["storage_used_mib"], s["storage_total_mib"]
    if used is None:
        return unknown("H03", "FIELD_NULL", sample=s, fields=f)
    ops = {"used_mib": used, "total_mib": total}
    if 100 * used >= 95 * total:
        sev = "HIGH"
    elif 100 * used >= 85 * total:
        sev = "MEDIUM"
    else:
        sev = "NONE"
    return graded("H03", sev, sample=s, fields=f, operands=ops)


def _interval(rule, s, prev, f):
    """Shared H04 and H05 eligibility. f holds the gate fields. Returns (early result or None, elapsed)."""
    if prev is None:
        return unknown(rule, "NO_PREVIOUS_SAMPLE", sample=s, fields=f), None
    if prev["online"] is not True:
        return unknown(rule, "PREVIOUS_NOT_ONLINE", sample=s, previous=prev, fields=f), None
    elapsed = s["t"] - prev["t"]
    if not 60 <= elapsed <= 3600:
        return unknown(rule, "INTERVAL_OUT_OF_RANGE", sample=s, previous=prev, fields=f,
                       operands={"elapsed_s": elapsed}), None
    return None, elapsed


def h04(s, prev, f):
    early, elapsed = _interval("H04", s, prev, f)
    if early is not None:
        return early
    f2 = f + RULE_FIELDS["H04"]
    ops = {"elapsed_s": elapsed}
    if s["storage_used_mib"] is not None:
        ops.update(used_mib=s["storage_used_mib"], total_mib=s["storage_total_mib"])
    if prev["storage_used_mib"] is not None:
        ops.update(previous_used_mib=prev["storage_used_mib"], previous_total_mib=prev["storage_total_mib"])
    if s["storage_used_mib"] is None or prev["storage_used_mib"] is None:
        return unknown("H04", "FIELD_NULL", sample=s, previous=prev, fields=f2, operands=ops)
    if s["storage_total_mib"] != prev["storage_total_mib"]:
        return unknown("H04", "CAPACITY_CHANGED", sample=s, previous=prev, fields=f2, operands=ops)
    total = s["storage_total_mib"]
    delta = s["storage_used_mib"] - prev["storage_used_mib"]
    remaining = total - s["storage_used_mib"]
    ops.update(delta_mib=delta, remaining_mib=remaining)
    sev = "NONE"
    if delta > 0:
        numerator = remaining * elapsed
        ops.update(horizon_numerator=numerator, horizon_denominator=delta)
        if numerator <= 3600 * delta:
            sev = "HIGH"
        elif numerator <= 14400 * delta:
            sev = "MEDIUM"
    return graded("H04", sev, sample=s, previous=prev, fields=f2, operands=ops)


def h05(s, prev, f):
    early, elapsed = _interval("H05", s, prev, f)
    if early is not None:
        return early
    f2 = f + RULE_FIELDS["H05"]
    ops = {"elapsed_s": elapsed}
    if s["media_error_count"] is not None:
        ops["count"] = s["media_error_count"]
    if prev["media_error_count"] is not None:
        ops["previous_count"] = prev["media_error_count"]
    if s["media_error_count"] is None or prev["media_error_count"] is None:
        return unknown("H05", "FIELD_NULL", sample=s, previous=prev, fields=f2, operands=ops)
    delta = s["media_error_count"] - prev["media_error_count"]
    if delta < 0:
        return unknown("H05", "COUNTER_DECREASED", sample=s, previous=prev, fields=f2, operands=ops)
    ops["delta"] = delta
    sev = "HIGH" if delta >= 3 else "MEDIUM" if delta >= 1 else "NONE"
    return graded("H05", sev, sample=s, previous=prev, fields=f2, operands=ops)


def h06(s, f):
    observed, expected = s["recording_observed_s"], s["recording_expected_s"]
    if observed is None:
        return unknown("H06", "FIELD_NULL", sample=s, fields=f)
    ops = {"observed_s": observed, "expected_s": expected}
    if 100 * observed <= 80 * expected:
        sev = "HIGH"
    elif 100 * observed < 95 * expected:
        sev = "MEDIUM"
    else:
        sev = "NONE"
    return graded("H06", sev, sample=s, fields=f, operands=ops)


def h07(s, f):
    observed, target = s["retention_observed_s"], s["retention_target_s"]
    if observed is None:
        return unknown("H07", "FIELD_NULL", sample=s, fields=f)
    ops = {"observed_s": observed, "target_s": target}
    if 100 * observed < 75 * target:
        sev = "HIGH"
    elif 100 * observed < 100 * target:
        sev = "MEDIUM"
    else:
        sev = "NONE"
    return graded("H07", sev, sample=s, fields=f, operands=ops)


def h08(s, f):
    offset = s["clock_offset_s"]
    if offset is None:
        return unknown("H08", "FIELD_NULL", sample=s, fields=f)
    a = abs(offset)
    sev = "HIGH" if a >= 120 else "MEDIUM" if a >= 30 else "NONE"
    return graded("H08", sev, sample=s, fields=f, operands={"offset_s": offset, "absolute_s": a})


def h09(s, f):
    r = s["certificate_remaining_s"]
    if r is None:
        return unknown("H09", "FIELD_NULL", sample=s, fields=f)
    sev = "HIGH" if r <= 0 else "MEDIUM" if r <= 86400 else "LOW" if r <= 604800 else "NONE"
    return graded("H09", sev, sample=s, fields=f, operands={"remaining_s": r})


def h10(asset, s, f):
    expected = asset["firmware_expected"]
    if expected is None:
        return unknown("H10", "EXPECTED_NULL", sample=s, fields=f + ("firmware_expected",))
    f2 = f + ("firmware", "firmware_expected")
    if s["firmware"] is None:
        return unknown("H10", "FIELD_NULL", sample=s, fields=f2, operands={"expected": expected})
    ops = {"expected": expected, "observed": s["firmware"]}
    return graded("H10", "MEDIUM" if expected != s["firmware"] else "NONE", sample=s, fields=f2, operands=ops)


def h11(asset, s, f, cohorts):
    if s["firmware"] is None:
        return unknown("H11", "FIELD_NULL", sample=s, fields=f)
    key = (asset["group"], asset["kind"])
    members = cohorts[key]
    distinct = len({fw for _, fw in members})
    ops = {"eligible_count": len(members), "distinct_count": distinct}
    kw = dict(sample=s, fields=f, cohort_key=list(key), operands=ops)
    if len(members) < 2:
        return unknown("H11", "INSUFFICIENT_PEERS", **kw)
    return graded("H11", "LOW" if distinct >= 2 else "NONE", **kw)


def h12(as_of, asset):
    end = asset["lifecycle_end"]
    if end is None:
        return unknown("H12", "LIFECYCLE_NULL", fields=("lifecycle_end",))
    remaining = end - as_of
    sev = "MEDIUM" if end <= as_of else "LOW" if remaining <= 604800 else "NONE"
    return graded("H12", sev, fields=("as_of", "lifecycle_end"),
                  operands={"lifecycle_end": end, "as_of": as_of, "remaining_s": remaining})


def eligible_cohorts(as_of, assets, by_asset):
    """Fresh, online, firmware-reporting members per (group, kind), sorted by asset id."""
    cohorts = {}
    for a in assets:
        latest, state = freshness(as_of, by_asset[a["id"]])
        if state == "FRESH" and latest["online"] is True and latest["firmware"] is not None:
            cohorts.setdefault((a["group"], a["kind"]), []).append((a["id"], latest["firmware"]))
    return cohorts


def evaluate_asset(as_of, asset, samples, cohorts):
    """Return (results H01..H12, freshness state)."""
    latest, state = freshness(as_of, samples)
    previous = samples[-2] if len(samples) >= 2 else None
    out = []
    for rule in RULE_IDS:
        if asset["kind"] not in APPLICABLE.get(rule, ALL_KINDS):
            out.append(not_applicable(rule))
            continue
        if rule == "H12":
            out.append(h12(as_of, asset))
            continue
        if rule == "H01":
            out.append(h01(as_of, latest, state))
            continue
        if latest is None:
            out.append(unknown(rule, "NO_SAMPLE"))
            continue
        if state == "STALE":
            out.append(unknown(rule, "STALE", sample=latest, fields=("as_of", "t")))
            continue
        if rule == "H02":
            out.append(h02(latest))
            continue
        gate = ("as_of", "online", "t")
        if latest["online"] is not True:
            reason = "ONLINE_UNKNOWN" if latest["online"] is None else "OFFLINE"
            out.append(unknown(rule, reason, sample=latest, fields=gate))
            continue
        f = gate + RULE_FIELDS[rule]
        if rule == "H03":
            out.append(h03(latest, f))
        elif rule == "H04":
            out.append(h04(latest, previous, gate))
        elif rule == "H05":
            out.append(h05(latest, previous, gate))
        elif rule == "H06":
            out.append(h06(latest, f))
        elif rule == "H07":
            out.append(h07(latest, f))
        elif rule == "H08":
            out.append(h08(latest, f))
        elif rule == "H09":
            out.append(h09(latest, f))
        elif rule == "H10":
            out.append(h10(asset, latest, gate))
        else:
            out.append(h11(asset, latest, f, cohorts))
    return out, state
