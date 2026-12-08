"""Comparison of analyzer findings with the literal oracle, for the synthetic scenarios only.

Findings are compared as (asset_id, rule_id) pairs. UNKNOWN is never a finding, so an UNKNOWN on a
seeded positive counts as a miss. Severity disagreements on matched pairs are counted separately.
Fractions are reported unreduced as [numerator, denominator], or null when the denominator is zero.
"""


def findings(report):
    return {(a["id"], r["rule_id"]): r["severity"]
            for a in report["assets"] for r in a["results"] if r["state"] == "FINDING"}


def unknowns(report):
    return {(a["id"], r["rule_id"]): r["reason"]
            for a in report["assets"] for r in a["results"] if r["state"] == "UNKNOWN"}


def metrics(expected, predicted):
    """expected and predicted map (asset_id, rule_id) to severity."""
    exp, pred = set(expected), set(predicted)
    tp, fp, fn = len(exp & pred), len(pred - exp), len(exp - pred)
    return {
        "tp": tp, "fp": fp, "fn": fn,
        "precision": [tp, tp + fp] if tp + fp else None,
        "recall": [tp, tp + fn] if tp + fn else None,
        "severity_mismatch": sum(1 for k in exp & pred if expected[k] != predicted[k]),
    }
